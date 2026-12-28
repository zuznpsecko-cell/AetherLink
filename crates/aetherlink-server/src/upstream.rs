//! Transport-only outbound AetherLink client for the A→B bridge.
//!
//! Unlike `aetherlink-client::Client`, this never creates a TUN or changes
//! routes/DNS on server A. It only connects, validates TLS and authenticates.
//! Call it from a dedicated worker, never the inbound single-threaded mux loop.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use aetherlink_core::{session, tls};

use crate::config::UpstreamConfig;
use crate::{Result, ServerError};

const CONNECT_BUDGET: Duration = Duration::from_secs(10);
/// Once TLS is up, a healthy B answers AUTH in one RTT. A wrong PSK makes
/// the real server fall into its static decoy and stay silent, so bound the
/// AUTH wait separately instead of keeping a flow open for the whole dial
/// budget.
const AUTH_BUDGET: Duration = Duration::from_secs(5);

/// Resolve without letting a wedged system resolver pin the worker forever.
///
/// `ToSocketAddrs` has no timeout. The lookup runs on a small helper thread;
/// the caller stops waiting at the shared deadline. A stuck helper may linger
/// until the OS resolver returns, so reconnect is paced by the bridge's
/// exponential backoff instead of spawning one per incoming frame.
pub(crate) fn resolve_until(target: &str, deadline: Instant) -> Result<Vec<SocketAddr>> {
    let (tx, rx) = mpsc::sync_channel(1);
    let lookup = target.to_string();
    std::thread::Builder::new()
        .name("cascade-resolve".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let result = lookup
                .to_socket_addrs()
                .map(|addrs| addrs.collect::<Vec<_>>());
            let _ = tx.send(result);
        })
        .map_err(|e| ServerError::RelayError(format!("cascade resolve worker: {e}")))?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ServerError::RelayError(
            "cascade resolve B: overall deadline exceeded".to_string(),
        ));
    }
    match rx.recv_timeout(remaining) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(ServerError::RelayError(
            "cascade resolve B: no usable address".to_string(),
        )),
        Ok(Err(e)) => Err(ServerError::RelayError(format!(
            "cascade resolve {target}: {e}"
        ))),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(ServerError::RelayError(format!(
            "cascade resolve {target}: overall deadline exceeded"
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(ServerError::RelayError(format!(
            "cascade resolve {target}: resolver worker stopped"
        ))),
    }
}

/// Authenticated, independent mux/TLS connection to B; not shared between
/// incoming client sessions. The eventual bridge owns its I/O and stream ids.
pub struct ConnectedUpstream {
    pub stream: tls::ClientTlsStream,
    pub session: session::ClientSession,
}

/// Establish TCP + TLS 1.3 + AUTH with separate B credentials.
///
/// On failure the caller must NOT try a direct dial for this flow. Errors do
/// not include the PSK or the supplied PEM; no insecure certificate fallback.
pub fn connect(config: &UpstreamConfig) -> Result<ConnectedUpstream> {
    let name = tls::server_name(&config.outer_sni).map_err(ServerError::Core)?;
    let tls_config = Arc::new(
        tls::system_client_config_with_ca(config.ca_pem.as_deref()).map_err(ServerError::Core)?,
    );
    let deadline = Instant::now() + CONNECT_BUDGET;
    let resolved = resolve_until(&config.server_addr, deadline)?;
    let mut last = None;
    for addr in resolved {
        let time_left = deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, time_left) {
            Ok(sock) => {
                sock.set_nodelay(true)
                    .map_err(|e| ServerError::RelayError(format!("cascade nodelay: {e}")))?;
                // A TLS or AUTH failure is definitive: never retry other IPs
                // under a possibly different server identity/PSK.
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ServerError::RelayError(
                        "cascade connect B: overall deadline exceeded".to_string(),
                    ));
                }
                let mut stream =
                    tls::connect_tls_with_timeout(sock, name.clone(), &tls_config, remaining)?;
                let nonce = aetherlink_crypto::auth::generate_nonce();
                let auth_deadline = deadline.min(Instant::now() + AUTH_BUDGET);
                let session = session::handshake_client_with_deadline(
                    &mut stream,
                    config.psk.as_bytes(),
                    &nonce,
                    auth_deadline,
                )?;
                let _ = stream.get_ref().set_read_timeout(None);
                let _ = stream.get_ref().set_write_timeout(None);
                return Ok(ConnectedUpstream { stream, session });
            }
            Err(e) => last = Some(e),
        }
    }
    Err(ServerError::RelayError(format!(
        "cascade connect B failed: {}",
        last.map_or_else(|| "no usable address".to_string(), |e| e.to_string())
    )))
}
