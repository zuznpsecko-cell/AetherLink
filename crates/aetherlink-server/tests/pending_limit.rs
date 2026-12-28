//! TDD RED: one IP must not hold every pending-handshake slot.
//!
//! The handshake deadline bounds how long a single peer may take; without a
//! per-IP limit one address can still open hundreds of connections at once
//! and spend the whole deadline in each, denying everybody else the
//! connection slots. Pending handshakes (TLS + AUTH, nothing served yet)
//! are capped per source address; connections that reached the tunnel or
//! the static site do not count against it.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aetherlink_crypto::auth::NonceCache;
use aetherlink_server::accept::{
    pending_handshakes, serve_connection, ServerCtx, MAX_PENDING_PER_IP,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

const PSK: &[u8] = b"pending-limit-test-psk-32-bytes!!!";

/// Accept-any verifier: test-only (self-signed localhost cert).
#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

fn tls_pair() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let chain = vec![CertificateDer::from(key.cert.der().to_vec())];
    let key_der = key.key_pair.serialize_der();
    let server =
        Arc::new(aetherlink_core::tls::server_config(chain, &key_der).expect("server cfg"));
    let client =
        Arc::new(aetherlink_core::tls::client_config(Arc::new(AcceptAll)).expect("client cfg"));
    (server, client)
}

fn test_site() -> aetherlink_server::static_site::Site {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/linux/fallback");
    aetherlink_server::static_site::Site::load(
        dir,
        aetherlink_server::static_site::SiteSettings::default(),
    )
    .expect("fixture site")
}

fn ctx_with(max_connections: usize) -> ServerCtx {
    let (server_cfg, _) = tls_pair();
    ServerCtx {
        tls: server_cfg,
        psk: PSK.to_vec(),
        cache: NonceCache::new(),
        site: Arc::new(test_site()),
        dns_upstream: vec!["1.1.1.1:53".to_string()],
        blocklist: aetherlink_server::blocklist::Blocklist::default(),
        egress: aetherlink_server::egress::EgressPolicy::permissive(),
        live_connections: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        max_connections,
        max_connections_per_ip: 0,
        live_per_ip: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        max_streams: aetherlink_server::accept::DEFAULT_MAX_STREAMS,
        cascade: None,
    }
}

#[test]
fn one_ip_cannot_hog_every_pending_handshake() {
    // Given: a normally capped server whose new sockets never speak
    let ctx = Arc::new(ctx_with(512));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || loop {
        let Ok((sock, _)) = listener.accept() else {
            break;
        };
        let ctx = Arc::clone(&ctx);
        std::thread::spawn(move || {
            let mut routes = HashMap::new();
            let _ = serve_connection(sock, &ctx, &mut routes);
        });
    });

    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    // When: more silent connections than the per-IP pending cap arrive
    let mut held: Vec<TcpStream> = (0..MAX_PENDING_PER_IP + 2)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).expect("connect"))
        .collect();

    let saturate = Instant::now() + Duration::from_secs(10);
    while pending_handshakes(&ip) < MAX_PENDING_PER_IP && Instant::now() < saturate {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Then: the cap saturates at exactly the limit...
    assert_eq!(
        pending_handshakes(&ip),
        MAX_PENDING_PER_IP,
        "pending handshakes must stop at the per-IP cap"
    );

    // ...and the surplus connection is shed (EOF), not queued behind them.
    let mut surplus = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    surplus
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let mut buf = [0u8; 8];
    match surplus.read(&mut buf) {
        Ok(0) => {} // shed: clean EOF
        other => panic!("surplus connection was not shed: {other:?}"),
    }

    // And: dropping held connections frees capacity — a new peer is then
    // held in its handshake (read times out) instead of shed (EOF).
    held.truncate(8);
    let release = Instant::now() + Duration::from_secs(5);
    while pending_handshakes(&ip) >= MAX_PENDING_PER_IP && Instant::now() < release {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        pending_handshakes(&ip) < MAX_PENDING_PER_IP,
        "dropped connections must release their pending slot"
    );
    let mut late = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    late.set_read_timeout(Some(Duration::from_millis(500)))
        .expect("timeout");
    match late.read(&mut buf) {
        Err(_) => {} // held in its handshake: no bytes yet
        Ok(n) => panic!("late connection was shed after capacity freed: {n} bytes"),
    }

    drop(held);
    drop(surplus);
    drop(late);
}

// --- Established (post-AUTH) per-IP cap -----------------------------------
//
// The pending cap above only guards handshakes; once AUTH passes the
// connection moves to `max_connections_per_ip`. One authenticated peer
// must not be able to fill every global slot with long-lived tunnels.

fn client_tls(cfg: &Arc<rustls::ClientConfig>, port: u16) -> aetherlink_core::tls::ClientTlsStream {
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let name = aetherlink_core::tls::server_name("localhost").expect("sni");
    aetherlink_core::tls::connect_tls(sock, name, cfg).expect("client tls")
}

#[test]
fn established_slots_cap_per_ip_and_release_on_drop() {
    // Given: a ctx allowing one established connection per IP
    let mut c = ctx_with(512);
    c.max_connections_per_ip = 1;
    let ctx = Arc::new(c);
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");

    // When: the slot is claimed twice for the same IP
    let first = ctx.try_acquire_established(ip);
    // Then: the second claim is refused while the first lives...
    assert!(first.is_some());
    assert!(
        ctx.try_acquire_established(ip).is_none(),
        "per-IP established cap must shed"
    );

    // And: the v4-mapped form shares the counter; another IP is unaffected.
    let mapped: IpAddr = "::ffff:127.0.0.1".parse().expect("mapped");
    assert!(ctx.try_acquire_established(mapped).is_none());
    assert!(ctx
        .try_acquire_established("10.0.0.7".parse().expect("other ip"))
        .is_some());

    // When: the holder drops
    drop(first);
    // Then: the slot is free again
    assert!(
        ctx.try_acquire_established(ip).is_some(),
        "drop must free the established slot"
    );
}

#[test]
fn established_cap_zero_is_unlimited() {
    // Given: the helper default (0 = unlimited, historical behaviour)
    let ctx = Arc::new(ctx_with(512));
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    // Then: any number of same-IP claims pass
    let _a = ctx.try_acquire_established(ip).expect("first");
    let _b = ctx.try_acquire_established(ip).expect("second");
    let _c = ctx.try_acquire_established(ip).expect("third");
}

#[test]
fn second_tunnel_from_same_ip_is_shed_at_established_cap() {
    use aetherlink_server::accept::Path;

    // Given: a server allowing one established tunnel per IP
    let mut c = ctx_with(512);
    c.max_connections_per_ip = 1;
    let ctx = Arc::new(c);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (_server_cfg, client_cfg) = tls_pair();
    let (path_tx, path_rx) = std::sync::mpsc::channel();
    let accept_ctx = Arc::clone(&ctx);
    std::thread::spawn(move || loop {
        let Ok((sock, _)) = listener.accept() else {
            break;
        };
        let ctx = Arc::clone(&accept_ctx);
        let path_tx = path_tx.clone();
        std::thread::spawn(move || {
            let mut routes = HashMap::new();
            let path = serve_connection(sock, &ctx, &mut routes);
            let _ = path_tx.send(path);
        });
    });

    let ip: IpAddr = "127.0.0.1".parse().expect("ip");

    // When: client A completes AUTH and holds its tunnel open
    let mut a_stream = client_tls(&client_cfg, port);
    a_stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let _a_sess = aetherlink_core::session::handshake_client(&mut a_stream, PSK, &[0xA1; 32])
        .expect("client A handshake");
    // Wait until A's pending slot handed over to established.
    let deadline = Instant::now() + Duration::from_secs(10);
    while pending_handshakes(&ip) > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(200));

    // When: client B (same IP) also completes AUTH
    let mut b_stream = client_tls(&client_cfg, port);
    b_stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let b_sess = aetherlink_core::session::handshake_client(&mut b_stream, PSK, &[0xB2; 32]);
    // Then: the server sheds B right after AUTH (Closed), while A lives on.
    let shed = path_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("B served-path decision");
    assert_eq!(
        shed,
        Path::Closed,
        "second tunnel from same IP must be shed"
    );
    assert!(
        path_rx.try_recv().is_err(),
        "A's tunnel must still be serving (no path decided)"
    );
    if b_sess.is_ok() {
        // Handshake raced the shed: the transport must now be at EOF/reset,
        // not silently usable — a read timeout would mean B was served.
        let mut buf = [0u8; 16];
        match b_stream.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("shed tunnel delivered {n} bytes"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                ) => {}
            Err(e) => panic!("shed tunnel read failed unexpectedly: {e}"),
        }
    }
    drop(b_stream);

    // When: A goes away (transport drop ends its tunnel loop)
    drop(a_stream);
    // Then: A served as a tunnel to the end, and its slot is freed.
    let ended = path_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("A served-path decision");
    assert_eq!(ended, Path::Tunnel);
    let deadline = Instant::now() + Duration::from_secs(10);
    while ctx.try_acquire_established(ip).is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ctx.try_acquire_established(ip).is_some(),
        "dropping A must free the established slot"
    );
}
