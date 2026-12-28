//! Transport-only outbound AetherLink client for a future A→B bridge.
//!
//! Unlike `aetherlink-client::Client`, this never creates a TUN or changes
//! routes/DNS on server A. It only connects, validates TLS and authenticates.
//! Call it from a dedicated worker, never the inbound single-threaded mux loop.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aetherlink_core::{session, tls};

use crate::config::UpstreamConfig;
use crate::{Result, ServerError};

const CONNECT_BUDGET: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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
    let resolved: Vec<_> = config
        .server_addr
        .to_socket_addrs()
        .map_err(|e| ServerError::RelayError(format!("cascade resolve B: {e}")))?
        .collect();
    let name = tls::server_name(&config.outer_sni).map_err(ServerError::Core)?;
    let tls_config = Arc::new(
        tls::system_client_config_with_ca(config.ca_pem.as_deref())
            .map_err(ServerError::Core)?,
    );
    let deadline = Instant::now() + CONNECT_BUDGET;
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
                sock.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
                    .map_err(|e| ServerError::RelayError(format!("cascade timeout: {e}")))?;
                sock.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
                    .map_err(|e| ServerError::RelayError(format!("cascade timeout: {e}")))?;
                // A TLS or AUTH failure is definitive: never retry other IPs
                // under a possibly different server identity/PSK.
                let mut stream = tls::connect_tls(sock, name.clone(), &tls_config)
                    .map_err(ServerError::Core)?;
                let nonce = aetherlink_crypto::auth::generate_nonce();
                let session = session::handshake_client(
                    &mut stream,
                    config.psk.as_bytes(),
                    &nonce,
                )
                .map_err(ServerError::Core)?;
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
