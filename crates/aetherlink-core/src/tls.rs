//! TLS 1.3 transport (G1): rustls, ALPN `http/1.1`, sync I/O.
//!
//! The server offers TLS 1.3 ONLY; older versions fail the handshake.
//! Async (`tokio-rustls`) migration is a later transport task; the cipher
//! contract (versions, ALPN) is version-agnostic and locked by tests here.
//!
//! The server deliberately does NOT offer `h2`: the static fallback speaks
//! raw HTTP/1.1, and browsers enforce the negotiated framing — an `h2`
//! negotiation followed by HTTP/1.1 bytes is a protocol error, so every
//! modern browser would fail the decoy page. The tunnel treats the TLS
//! stream as an opaque byte pipe and is unaffected by the ALPN choice.

use std::net::TcpStream;
use std::sync::Arc;

use aetherlink_protocol::{ALPN_H2, ALPN_HTTP11};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};

use crate::{CoreError, Result};

/// Server-side TLS stream (owns connection + socket).
pub type ServerTlsStream = StreamOwned<ServerConnection, TcpStream>;

/// Client-side TLS stream (owns connection + socket).
pub type ClientTlsStream = StreamOwned<ClientConnection, TcpStream>;

/// Parse PEM cert chain + private key (server `tls_cert`/`tls_key` files).
pub fn load_cert_key(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<std::result::Result<Vec<_>, std::io::Error>>()
        .map_err(|e| CoreError::TlsError(format!("bad cert pem: {e}")))?;
    if chain.is_empty() {
        return Err(CoreError::TlsError("empty cert chain".to_string()));
    }
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|e| CoreError::TlsError(format!("bad key pem: {e}")))?
        .ok_or_else(|| CoreError::TlsError("no private key found".to_string()))?;
    Ok((chain, key))
}

/// TLS1.3-only server config from a **PKCS#8** DER key (convenience).
///
/// `key_der` is always interpreted as PKCS#8. Keys loaded from PEM files can
/// be PKCS#1 (`BEGIN RSA PRIVATE KEY`) or SEC1 (`BEGIN EC PRIVATE KEY`) too —
/// pass those through [`server_config_with_key`] with the typed
/// [`PrivateKeyDer`] that [`load_cert_key`] returns. Re-labelling a PKCS#1 or
/// SEC1 body as PKCS#8 (what the server used to do) makes rustls reject a
/// perfectly valid key with "bad cert/key".
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: &[u8],
) -> Result<ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
    server_config_with_key(cert_chain, key)
}

/// TLS1.3-only server config with ALPN `http/1.1`, for any key encoding
/// rustls supports (PKCS#8, PKCS#1, SEC1).
///
/// No `h2`: browsers enforce negotiated framing, and the static fallback
/// answers in raw HTTP/1.1 — offering `h2` would break the decoy page in
/// every modern browser while gaining nothing (the tunnel ignores ALPN).
pub fn server_config_with_key(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_protocol_versions(&[&TLS13])
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| CoreError::TlsError(format!("bad cert/key: {e}")))?;
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(cfg)
}

/// TLS1.3-only client config with a caller-provided verifier + ALPN.
pub fn client_config(verifier: Arc<dyn ServerCertVerifier>) -> Result<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&TLS13])
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    Ok(cfg)
}

/// TLS1.2-only client config (negative-test/back-compat hook, never default).
pub fn client_config_tls12(verifier: Arc<dyn ServerCertVerifier>) -> Result<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&TLS12])
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    Ok(cfg)
}

/// TLS1.3-only client config against the platform system roots.
///
/// Platform (Windows/macOS/Linux) trust stores are honored first, with the
/// Mozilla bundle as fallback — private/test CAs installed by the operator
/// (e.g. a smoke-test CA in LocalMachine\Root) verify correctly, and public
/// chains keep working with no platform store involved.
pub fn system_client_config() -> Result<ClientConfig> {
    system_client_config_with_ca(None)
}

/// TLS1.3-only client config: platform roots, webpki roots, plus an optional
/// inline CA PEM.
///
/// Android cannot read the platform trust store from the FFI build, so the
/// app ships the server CA in `client.tls.ca_pem`. The CA is additive: it
/// never replaces the usual roots and never disables verification, so a
/// certificate from any other CA is still rejected. With a CA supplied, an
/// unavailable platform store is not fatal: webpki roots plus the inline CA
/// are enough. Without one this is exactly [`system_client_config`].
pub fn system_client_config_with_ca(ca_pem: Option<&str>) -> Result<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let bundle = rustls_native_certs::load_native_certs();
    if bundle.certs.is_empty() && !bundle.errors.is_empty() && ca_pem.is_none() {
        return Err(CoreError::TlsError(format!(
            "native roots: {:?}",
            bundle.errors.first()
        )));
    }
    for cert in bundle.certs {
        // Duplicates across stores are harmless: keep the first.
        let _ = roots.add(cert);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        add_pem_ca(&mut roots, pem)?;
    }
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    Ok(cfg)
}

/// Add every certificate from an inline PEM bundle as a trust anchor.
///
/// An empty or unparsable bundle is a config error: silently falling back to
/// public roots would turn a typo into an inscrutable handshake failure.
fn add_pem_ca(roots: &mut rustls::RootCertStore, pem: &str) -> Result<()> {
    let certs = rustls_pemfile::certs(&mut pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, std::io::Error>>()
        .map_err(|e| CoreError::ConfigError(format!("bad ca pem: {e}")))?;
    if certs.is_empty() {
        return Err(CoreError::ConfigError(
            "client.tls.ca_pem contains no certificates".to_string(),
        ));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| CoreError::ConfigError(format!("client.tls.ca_pem rejected: {e}")))?;
    }
    Ok(())
}

/// Parse SNI host name.
pub fn server_name(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host)
        .map(|n| n.to_owned())
        .map_err(|e| CoreError::TlsError(format!("bad sni: {e}")))
}

/// Deadline for one server-side TLS handshake.
///
/// Without it a slowloris connection that sends a ClientHello one byte at a
/// time holds its connection slot (thread + rustls buffers) indefinitely.
/// `complete_io` observes `SO_RCVTIMEO`/`SO_SNDTIMEO`, so the timeouts below
/// make `accept_tls` fail closed instead of blocking forever.
pub const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Accept a TCP socket into a server TLS stream (handshake eager), bounded by
/// [`DEFAULT_HANDSHAKE_TIMEOUT`].
pub fn accept_tls(sock: TcpStream, cfg: &Arc<ServerConfig>) -> Result<ServerTlsStream> {
    accept_tls_with_timeout(sock, cfg, DEFAULT_HANDSHAKE_TIMEOUT)
}

/// Accept with an explicit handshake deadline (tests shrink it).
///
/// The deadline is OVERALL: `complete_io` is re-driven with the socket
/// re-armed to whatever time remains before each attempt, so a peer that
/// trickles one byte per read — keeping every per-read timeout satisfied —
/// still hits the wall. The timeout applies only to the handshake: the
/// caller re-arms the socket for its own read/write pattern afterwards
/// (`accept.rs` sets a 5 ms poll).
pub fn accept_tls_with_timeout(
    sock: TcpStream,
    cfg: &Arc<ServerConfig>,
    handshake_timeout: std::time::Duration,
) -> Result<ServerTlsStream> {
    let mut conn =
        ServerConnection::new(Arc::clone(cfg)).map_err(|e| CoreError::TlsError(e.to_string()))?;
    conn.set_buffer_limit(Some(256 * 1024));
    let deadline = std::time::Instant::now() + handshake_timeout;
    let mut stream = StreamOwned::new(conn, sock);
    let handshake = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break Err(CoreError::TlsError(format!(
                "server handshake: overall deadline {handshake_timeout:?} exceeded"
            )));
        }
        // Short poll slice: a per-syscall timeout of the whole remaining
        // budget would never fire while the peer keeps trickling bytes
        // faster than it. The loop re-arms and checks the deadline itself.
        let poll = remaining.min(std::time::Duration::from_millis(100));
        let _ = stream.get_ref().set_read_timeout(Some(poll));
        let _ = stream.get_ref().set_write_timeout(Some(poll));
        match stream.conn.complete_io(&mut stream.sock) {
            // rustls returns Ok as soon as it made progress and the socket
            // blocked — only a finished handshake ends the drive.
            Ok(_) => {
                if stream.conn.is_handshaking() {
                    continue;
                }
                break Ok(());
            }
            Err(e) => {
                if std::time::Instant::now() >= deadline {
                    break Err(CoreError::TlsError(format!(
                        "server handshake: overall deadline {handshake_timeout:?} exceeded"
                    )));
                }
                let transient = matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                );
                if !transient {
                    break Err(CoreError::TlsError(format!("server handshake: {e}")));
                }
                // Partial records already sit in rustls' buffers: resume
                // with the remaining time budget.
            }
        }
    };
    // Reset before handing the socket over: a leftover handshake timeout
    // would shorten (or resurrect) later reads in the tunnel loop.
    let _ = stream.get_ref().set_read_timeout(None);
    let _ = stream.get_ref().set_write_timeout(None);
    handshake?;
    Ok(stream)
}

/// Connect a TCP socket into a client TLS stream (handshake eager).
///
/// The caller has already armed `connect`/`read`/`write` timeouts on the
/// socket (`lifecycle::connect_inner`), so a peer that accepts TCP and then
/// goes silent fails the handshake instead of blocking forever.
pub fn connect_tls(
    sock: TcpStream,
    name: ServerName<'static>,
    cfg: &Arc<ClientConfig>,
) -> Result<ClientTlsStream> {
    let mut conn = ClientConnection::new(Arc::clone(cfg), name)
        .map_err(|e| CoreError::TlsError(e.to_string()))?;
    conn.set_buffer_limit(Some(256 * 1024));
    let mut stream = StreamOwned::new(conn, sock);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| CoreError::TlsError(format!("client handshake: {e}")))?;
    Ok(stream)
}

/// Client TLS handshake with an overall deadline.
///
/// `connect_tls` relies on the socket timeouts armed by the caller; a peer
/// that trickles one byte per timeout can stretch that per-syscall bound
/// indefinitely. This variant re-arms short poll slices and checks one total
/// deadline, and always clears the handshake timeouts before returning.
pub fn connect_tls_with_timeout(
    sock: TcpStream,
    name: ServerName<'static>,
    cfg: &Arc<ClientConfig>,
    handshake_timeout: std::time::Duration,
) -> Result<ClientTlsStream> {
    let mut conn = ClientConnection::new(Arc::clone(cfg), name)
        .map_err(|e| CoreError::TlsError(e.to_string()))?;
    conn.set_buffer_limit(Some(256 * 1024));
    let deadline = std::time::Instant::now() + handshake_timeout;
    let mut stream = StreamOwned::new(conn, sock);
    let outcome = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break Err(CoreError::TlsError(format!(
                "client handshake: overall deadline {handshake_timeout:?} exceeded"
            )));
        }
        let poll = remaining.min(std::time::Duration::from_millis(100));
        let _ = stream.get_ref().set_read_timeout(Some(poll));
        let _ = stream.get_ref().set_write_timeout(Some(poll));
        match stream.conn.complete_io(&mut stream.sock) {
            Ok(_) => {
                if !stream.conn.is_handshaking() {
                    break Ok(());
                }
            }
            Err(e) => {
                if std::time::Instant::now() >= deadline {
                    break Err(CoreError::TlsError(format!(
                        "client handshake: overall deadline {handshake_timeout:?} exceeded"
                    )));
                }
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) {
                    break Err(CoreError::TlsError(format!("client handshake: {e}")));
                }
            }
        }
    };
    let _ = stream.get_ref().set_read_timeout(None);
    let _ = stream.get_ref().set_write_timeout(None);
    outcome?;
    Ok(stream)
}
