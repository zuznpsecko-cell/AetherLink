//! E2E: one session, two TCP streams + one UDP flow + DNS resolve (Phase G1).
//!
//! Assembled path with no privileges: handshake → mux → accept-loop →
//! local echo targets + fake DNS upstream.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use aetherlink_crypto::auth::NonceCache;

use aetherlink_frame::codec::FrameHeader;
use aetherlink_protocol::{FrameType, DATA_FLOW_CONTROL};

use aetherlink_server::accept::{serve_connection, Path, ServerCtx};

mod wire_help;

const PSK: &[u8] = b"phase-g-test-psk-32-bytes-long!!!!!";

/// The fallback site every `ServerCtx` in this file shares: the real fixture
/// pages from `deploy/linux/fallback/` (a tiny parking page would hide
/// routing bugs), loaded once per process.
fn test_site() -> aetherlink_server::static_site::Site {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/linux/fallback");
    aetherlink_server::static_site::Site::load(
        dir,
        aetherlink_server::static_site::SiteSettings::default(),
    )
    .expect("fixture site")
}

fn ctx() -> ServerCtx {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let chain = vec![rustls::pki_types::CertificateDer::from(
        key.cert.der().to_vec(),
    )];
    let key_der = key.key_pair.serialize_der();
    let tls_cfg = Arc::new(aetherlink_core::tls::server_config(chain, &key_der).expect("tls cfg"));
    ServerCtx {
        tls: tls_cfg,
        psk: PSK.to_vec(),
        cache: NonceCache::new(),
        site: std::sync::Arc::new(test_site()),
        dns_upstream: vec!["1.1.1.1:53".to_string()],
        blocklist: aetherlink_server::blocklist::Blocklist::default(),
        // Tests relay to 127.0.0.1 on purpose; the policy itself is
        // covered by `egress_policy.rs` / `egress_tests.rs` (DEC-021).
        egress: aetherlink_server::egress::EgressPolicy::permissive(),
        live_connections: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        max_connections: aetherlink_server::accept::DEFAULT_MAX_CONNECTIONS,
        max_connections_per_ip: 0,
        live_per_ip: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        max_streams: aetherlink_server::accept::DEFAULT_MAX_STREAMS,
        cascade: None,
    }
}

fn client_tls(port: u16) -> aetherlink_core::tls::ClientTlsStream {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAll;
    impl ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end: &CertificateDer<'_>,
            _mid: &[CertificateDer<'_>],
            _name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    let cfg =
        Arc::new(aetherlink_core::tls::client_config(Arc::new(AcceptAll)).expect("client cfg"));
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let name = aetherlink_core::tls::server_name("localhost").expect("sni");
    aetherlink_core::tls::connect_tls(sock, name, &cfg).expect("client tls")
}

#[test]
fn oversized_reply_arrives_chunked_loop_survives() {
    // Given: a target replying 200KB at once (past the 64KB+1K wire cap)
    // plus a normal echo target, routes pre-registered like production
    let big_listener = TcpListener::bind("127.0.0.1:0").expect("big bind");
    let big_port = big_listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut s, _) = big_listener.accept().expect("big accept");
        let mut buf = [0u8; 64];
        let _ = s.read(&mut buf);
        s.write_all(&vec![0xABu8; 200_000]).expect("big reply");
        std::thread::sleep(Duration::from_secs(20));
    });
    let echo = tcp_echo();
    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), big_port));
    routes.insert(3u16, ("127.0.0.1".to_string(), echo));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        // No read timeout games: the loop must stay alive past the big reply.
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: handshake, both streams open, small request to the big target
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let nonce = [0xEBu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let s1 = sess.mux.open_tcp("127.0.0.1", big_port).expect("open big");
    let s2 = sess.mux.open_tcp("127.0.0.1", echo).expect("open echo");
    assert_eq!((s1, s2), (1, 3));
    for (id, host, p) in [(s1, "127.0.0.1", big_port), (s2, "127.0.0.1", echo)] {
        let sealed = sess
            .mux
            .seal_open_tcp(sess.keys.tx_key(), id, 128)
            .expect("seal open");
        let _ = (host, p);
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    }
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s1, b"get", 128)
        .expect("seal");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    // Then: the full 200KB arrives across frames, each within the wire cap
    let mut got = Vec::new();
    while got.len() < 200_000 {
        let (h, c) = wire_help::read_frame(&mut stream);
        assert!(
            h.frame_type == FrameType::Data,
            "data frame, got {:?}",
            h.frame_type
        );
        // IP-carriable: one frame must become one TCP segment well under 64KiB.
        // (A 64KB frame once built a >65535B IP packet and panicked the peer.)
        assert!((h.length as usize) <= 17000, "frame IP-carriable");
        got.extend_from_slice(
            &sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("open"),
        );
    }
    assert_eq!(got.len(), 200_000);
    assert!(got.iter().all(|&b| b == 0xAB));

    // And: the loop is still alive for the healthy stream afterwards
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s2, b"hi", 128)
        .expect("seal hi");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let (h, c) = wire_help::read_frame(&mut stream);
    let echo_back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open echo");
    assert_eq!(echo_back, b"hi");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn giant_udp_reply_dropped_loop_survives() {
    // Given: a UDP target answering one 65500B datagram (legal UDP, but no
    // single IP packet can carry it back: 65500+28 > 65535) plus echo
    let big_udp = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
    let big_port = big_udp.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 70000];
        let (n, from) = big_udp.recv_from(&mut buf).expect("recv");
        assert!(n > 0);
        big_udp
            .send_to(&vec![0xCDu8; 65500], from)
            .expect("giant reply");
    });
    let echo = tcp_echo();
    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), big_port));
    routes.insert(3u16, ("127.0.0.1".to_string(), echo));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let nonce = [0xECu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let f1 = sess.mux.open_udp("127.0.0.1", big_port).expect("open udp");
    let s2 = sess.mux.open_tcp("127.0.0.1", echo).expect("open tcp");
    assert_eq!((f1, s2), (1, 3));
    let sealed = sess
        .mux
        .seal_open_udp(sess.keys.tx_key(), f1, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), s2, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    // When: small datagram (giant answer must be dropped, not delivered),
    // then a normal TCP echo on the other stream
    let sealed = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), f1, b"q", 128)
        .expect("seal");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s2, b"hi", 128)
        .expect("seal hi");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    // Then: only the TCP echo arrives (no giant datagram), loop alive
    let (h, c) = wire_help::read_frame(&mut stream);
    assert!(
        h.frame_type == FrameType::Data,
        "tcp echo, got {:?}",
        h.frame_type
    );
    let echo_back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open echo");
    assert_eq!(echo_back, b"hi");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn bursty_stream_stays_on_one_connection_in_order() {
    // Given: a target counting connections and capturing bytes per conn
    use std::sync::{Arc, Mutex};
    let conns: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    {
        let conns = Arc::clone(&conns);
        std::thread::spawn(move || {
            for _ in 0..8 {
                let (mut s, _) = listener.accept().expect("accept");
                let slot = {
                    conns.lock().expect("lock").push(Vec::new());
                    conns.lock().expect("lock").len() - 1
                };
                s.set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("timeout");
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            s.write_all(&buf[..n]).expect("echo");
                            conns.lock().expect("lock")[slot].extend_from_slice(&buf[..n]);
                        }
                    }
                }
            }
        });
    }
    let mut routes = HashMap::new();
    let srv_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv_port = srv_listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = srv_listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: handshake + OPEN + three payloads back-to-back on one stream
    let mut stream = client_tls(srv_port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let nonce = [0xEDu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let s1 = sess.mux.open_tcp("127.0.0.1", port).expect("open");
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), s1, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    for chunk in [b"aaa".as_slice(), b"bb".as_slice(), b"c".as_slice()] {
        let sealed = sess
            .mux
            .seal_data(sess.keys.tx_key(), s1, chunk, 128)
            .expect("seal");
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    }

    // Then: all bytes arrive (batched into fewer replies) and the target
    // saw ONE connection with the bytes in order (no split dials)
    let mut got = Vec::new();
    while got.len() < 6 {
        let (h, c) = wire_help::read_frame(&mut stream);
        assert!(
            h.frame_type == FrameType::Data,
            "data, got {:?}",
            h.frame_type
        );
        got.extend_from_slice(
            &sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("open"),
        );
    }
    assert_eq!(got, b"aaabbc");
    drop(stream);
    server.join().expect("server thread");
    let conns = conns.lock().expect("lock");
    let total: Vec<u8> = conns.iter().flat_map(|v| v.iter().copied()).collect();
    assert_eq!(total, b"aaabbc", "bytes in order across conns: {conns:?}");
    assert_eq!(conns.len(), 1, "single connection, got {}", conns.len());
}

#[test]
fn dribbled_frame_body_still_processed() {
    // Given: echo target + pre-registered route (production shape)
    let echo = tcp_echo();
    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), echo));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let nonce = [0xEEu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let s1 = sess.mux.open_tcp("127.0.0.1", echo).expect("open");
    assert_eq!(s1, 1);
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), s1, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    // When: DATA header now, body 300ms later (past the 50ms read quantum)
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s1, b"slow", 128)
        .expect("seal");
    {
        let mut hb = bytes::BytesMut::new();
        sealed.header.encode(&mut hb);
        stream.write_all(&hb).expect("header now");
    }
    std::thread::sleep(Duration::from_millis(300));
    stream.write_all(&sealed.ciphertext).expect("body later");

    // Then: echo arrives (a timeout-killed loop would answer nothing)
    let (h, c) = wire_help::read_frame(&mut stream);
    assert!(
        h.frame_type == FrameType::Data,
        "data, got {:?}",
        h.frame_type
    );
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open echo");
    assert_eq!(back, b"slow");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn slow_stream_does_not_stall_fast_stream() {
    // Given: a tar-pit target (accepts, reads, never answers) plus echo
    let pit = TcpListener::bind("127.0.0.1:0").expect("pit bind");
    let pit_port = pit.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut s, _) = pit.accept().expect("pit accept");
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        std::thread::sleep(Duration::from_secs(10));
    });
    let echo = tcp_echo();
    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), pit_port));
    routes.insert(3u16, ("127.0.0.1".to_string(), echo));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: slow stream first, then fast echo on another stream
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let nonce = [0xEFu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let s1 = sess.mux.open_tcp("127.0.0.1", pit_port).expect("open pit");
    let s2 = sess.mux.open_tcp("127.0.0.1", echo).expect("open echo");
    assert_eq!((s1, s2), (1, 3));
    for (id, open) in [(s1, true), (s2, true)] {
        let _ = open;
        let sealed = sess
            .mux
            .seal_open_tcp(sess.keys.tx_key(), id, 128)
            .expect("seal open");
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    }
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s1, b"into-pit", 128)
        .expect("seal");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s2, b"hi", 128)
        .expect("seal hi");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    // Then: fast echo arrives while the pit is still digesting (no HOL block)
    let (h, c) = wire_help::read_frame(&mut stream);
    assert!(
        h.frame_type == FrameType::Data,
        "data, got {:?}",
        h.frame_type
    );
    assert_eq!(h.stream_id, s2, "fast stream answers first");
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open echo");
    assert_eq!(back, b"hi");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn egress_policy_refuses_loopback_and_keeps_the_session_alive() {
    // Given: default policy (deny_private) plus one operator allow entry for
    // the healthy target, and a *separate* loopback address left denied.
    // 127.0.0.0/8 is entirely local on Linux, so both addresses are bindable.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let refused = TcpListener::bind("127.0.0.2:0").expect("refused target bind");
    let refused_port = refused.local_addr().expect("addr").port();
    let dials = Arc::new(AtomicUsize::new(0));
    {
        let dials = Arc::clone(&dials);
        std::thread::spawn(move || loop {
            let (sock, _) = match refused.accept() {
                Ok(s) => s,
                Err(_) => break,
            };
            dials.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        });
    }
    let echo = tcp_echo();

    let mut base = ctx();
    // Allow only `127.0.0.1`; `127.0.0.2` stays private and must be refused.
    base.egress = aetherlink_server::egress::EgressPolicy::new(
        true,
        vec![aetherlink_server::egress::Cidr::parse("127.0.0.1/32").expect("cidr")],
        Vec::new(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &base, &mut routes), Path::Tunnel);
    });

    // When: OPEN + DATA to the denied loopback address, then a healthy flow
    // on the allowed one, in the same session.
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let nonce = [0xE9u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let denied = sess
        .mux
        .open_tcp("127.0.0.2", refused_port)
        .expect("open denied");
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), denied, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), denied, b"probe", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    let allowed = sess.mux.open_tcp("127.0.0.1", echo).expect("open allowed");
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), allowed, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), allowed, b"alive", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    // Then: the session survives the refusal. The server closes the denied
    // flow with an empty DATA (its close notification), and the healthy flow
    // still answers afterwards.
    let mut back = Vec::new();
    let mut got = 0usize;
    let mut closed_denied = false;
    while got < b"alive".len() {
        let (h, c) = wire_help::read_frame(&mut stream);
        if h.stream_id == denied {
            // The denied flow may be announced first; it must never carry
            // payload, and closing it locally also retires its window.
            let payload = sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("denied frame opens");
            assert!(payload.is_empty(), "refused flow must not carry data");
            closed_denied = true;
            let _ = sess.mux.close(denied);
            continue;
        }
        assert_eq!(h.stream_id, allowed, "only the healthy flow carries data");
        let chunk = sess
            .mux
            .open_data(sess.keys.rx_key(), &h, &c)
            .expect("healthy echo");
        got += chunk.len();
        back.extend_from_slice(&chunk);
    }
    assert_eq!(back, b"alive");
    // The close notification may be ordered before or after the healthy
    // echo (independent flows), so read until it arrives rather than
    // assuming a position.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !closed_denied && std::time::Instant::now() < deadline {
        let (h, c) = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wire_help::read_frame(&mut stream)
        })) {
            Ok(frame) => frame,
            // Read timed out: the server never announced the refusal.
            Err(_) => break,
        };
        if h.stream_id == denied {
            let payload = sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("denied frame opens");
            assert!(payload.is_empty(), "refused flow must not carry data");
            closed_denied = true;
            let _ = sess.mux.close(denied);
        }
    }
    assert!(
        closed_denied,
        "the refused flow must be closed, not silently left open"
    );

    // ...and the denied target was never dialed at all.
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "egress policy must refuse before dialing"
    );

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn blocked_dns_gets_empty_answer_without_upstream() {
    // Given: blocklist holding the queried name; upstream is a blackhole
    // port (any relay attempt would fail, not answer)
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead_port = probe.local_addr().expect("addr").port();
    drop(probe);
    let mut base = ctx();
    base.dns_upstream = vec![format!("127.0.0.1:{dead_port}")];
    base.blocklist = aetherlink_server::blocklist::Blocklist::from_entries(["blocked.test"]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &base, &mut routes), Path::Tunnel);
    });

    // When: handshake, OPEN_UDP to the virtual resolver, A query for the
    // blocked name (txid 0x1234, example.com shape)
    let mut stream = client_tls(port);
    let nonce = [0xE3u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let id = sess
        .mux
        .open_udp("10.255.0.1", 53)
        .expect("open virtual dns");
    let open = sess
        .mux
        .seal_open_udp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let mut q = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    q.extend_from_slice(b"\x07blocked\x04test\x00\x00\x01\x00\x01");
    let sealed = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), id, &q, 128)
        .expect("seal query");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    // Then: immediate empty NOERROR (same txid, zero answers) — no upstream
    // round trip (which would fail against the blackhole).
    let (h, c) = wire_help::read_frame(&mut stream);
    let answer = sess
        .mux
        .open_datagram(sess.keys.rx_key(), &h, &c)
        .expect("open answer");
    assert!(answer.len() >= 12, "dns header present");
    assert_eq!(&answer[0..2], b"\x12\x34", "txid mirrored");
    assert_eq!(answer[2] & 0x80, 0x80, "QR set");
    assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 0, "no answers");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn blocked_open_tcp_is_skipped_loop_lives() {
    // Given: echo target counting dials; "localhost" blocked (it resolves
    // locally, so a dial would land — counting proves it never happens)
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dials = std::sync::Arc::new(AtomicUsize::new(0));
    let echo = TcpListener::bind("127.0.0.1:0").expect("bind");
    let echo_port = echo.local_addr().expect("addr").port();
    {
        let dials = std::sync::Arc::clone(&dials);
        std::thread::spawn(move || loop {
            let (sock, _) = match echo.accept() {
                Ok(s) => s,
                Err(_) => break,
            };
            dials.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut sock = sock;
                let mut buf = [0u8; 4096];
                use std::io::{Read, Write};
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        });
    }
    let mut base = ctx();
    base.blocklist = aetherlink_server::blocklist::Blocklist::from_entries(["localhost"]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &base, &mut routes), Path::Tunnel);
    });

    // When: OPEN_TCP to the blocked name, then a healthy echo flow
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let nonce = [0xE4u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let b = sess
        .mux
        .open_tcp("localhost", echo_port)
        .expect("open blocked");
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), b, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    // Payload on the blocked stream too: without the block this dials.
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), b, b"probe", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let g = sess
        .mux
        .open_tcp("127.0.0.1", echo_port)
        .expect("open good");
    let sealed = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), g, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), g, b"hi", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    // Then: echo answers on the healthy flow; the blocked name caused no dial.
    let (h, c) = wire_help::read_frame(&mut stream);
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open echo");
    assert_eq!(back, b"hi");
    assert_eq!(
        dials.load(Ordering::SeqCst),
        1,
        "only the healthy flow dialed"
    );
    drop(stream);
    server.join().expect("server thread");
}

fn tcp_echo() -> u16 {
    let echo = TcpListener::bind("127.0.0.1:0").expect("echo bind");
    let port = echo.local_addr().expect("addr").port();
    std::thread::spawn(move || loop {
        let (mut sock, _) = match echo.accept() {
            Ok(s) => s,
            Err(_) => break,
        };
        // Per-connection thread: relays hold sockets open for the whole
        // session, so a single-threaded echo would serialize (and stall)
        // every flow behind the first.
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let mut n = match sock.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            while n > 0 {
                if sock.write_all(&buf[..n]).is_err() {
                    break;
                }
                n = match sock.read(&mut buf) {
                    Ok(n) => n,
                    Err(_) => break,
                };
            }
        });
    });
    port
}

#[test]
fn e2e_two_streams_one_flow_plus_dns() {
    // Given: two TCP echo targets, one UDP echo target, one fake DNS upstream
    let echo1 = tcp_echo();
    let echo2 = tcp_echo();
    let udp = UdpSocket::bind("127.0.0.1:0").expect("udp echo bind");
    let udp_port = udp.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, from) = udp.recv_from(&mut buf).expect("udp recv");
        udp.send_to(&buf[..n], from).expect("udp send");
    });
    let dns_sock = UdpSocket::bind("127.0.0.1:0").expect("dns bind");
    let dns_port = dns_sock.local_addr().expect("addr").port();
    let dns_answer = b"\xab\xcd\x81\x80\x00\x01\x00\x01".to_vec();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (_, from) = dns_sock.recv_from(&mut buf).expect("dns recv");
        dns_sock.send_to(&dns_answer, from).expect("dns send");
    });

    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), echo1));
    routes.insert(3u16, ("127.0.0.1".to_string(), echo2));
    routes.insert(5u16, ("127.0.0.1".to_string(), udp_port));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: one handshake, two streams, one flow, all at once
    let mut stream = client_tls(port);
    let nonce = [0xE1u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let s1 = sess.mux.open_tcp("127.0.0.1", echo1).expect("open s1");
    let s2 = sess.mux.open_tcp("127.0.0.1", echo2).expect("open s2");
    let f5 = sess.mux.open_udp("127.0.0.1", udp_port).expect("open f5");
    assert_eq!((s1, s2, f5), (1, 3, 5));
    for (id, payload) in [(s1, b"one".as_slice()), (s2, b"two".as_slice())] {
        let sealed = sess
            .mux
            .seal_data(sess.keys.tx_key(), id, payload, 128)
            .expect("seal");
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
    }
    let sealed = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), f5, b"datagram", 128)
        .expect("seal dgram");
    wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);

    // Then: all three replies arrive. Completion order is NOT guaranteed
    // (relay runs on a worker pool), so open each reply by its frame type.
    let mut got = Vec::new();
    for _ in 0..3 {
        let (h, c) = wire_help::read_frame(&mut stream);
        got.push(match h.frame_type {
            aetherlink_protocol::FrameType::Data => sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("open data"),
            aetherlink_protocol::FrameType::UdpDatagram => sess
                .mux
                .open_datagram(sess.keys.rx_key(), &h, &c)
                .expect("open dgram"),
            other => panic!("unexpected reply type: {other:?}"),
        });
    }
    got.sort();
    assert_eq!(
        got,
        vec![b"datagram".to_vec(), b"one".to_vec(), b"two".to_vec()]
    );

    // And: DNS resolves through the fake upstream on the server policy path.
    let answer = aetherlink_server::dns::resolve(
        b"\xab\xcd\x01\x00",
        &format!("127.0.0.1:{dns_port}"),
        Duration::from_secs(2),
    )
    .expect("dns resolve");
    assert_eq!(answer, b"\xab\xcd\x81\x80\x00\x01\x00\x01");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn virtual_dns_open_resolves_via_upstream() {
    // Given: fake DNS upstream answering canned bytes + server learning
    // routes from OPEN frames (no pre-registered routes, like production)
    let dns_sock = UdpSocket::bind("127.0.0.1:0").expect("dns bind");
    let dns_port = dns_sock.local_addr().expect("addr").port();
    let dns_answer = b"\xab\xcd\x81\x80\x00\x01\x00\x01".to_vec();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (_, from) = dns_sock.recv_from(&mut buf).expect("dns recv");
        dns_sock.send_to(&dns_answer, from).expect("dns send");
    });

    let mut base = ctx();
    base.dns_upstream = vec![format!("127.0.0.1:{dns_port}")];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &base, &mut routes), Path::Tunnel);
    });

    // When: handshake, OPEN_UDP to the virtual resolver, one query
    let mut stream = client_tls(port);
    let nonce = [0xE2u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let id = sess
        .mux
        .open_udp("10.255.0.1", 53)
        .expect("open virtual dns");
    let open = sess
        .mux
        .seal_open_udp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let query = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), id, b"\xab\xcd\x01\x00", 128)
        .expect("seal query");
    wire_help::write_frame(&mut stream, &query.header, &query.ciphertext);
    // Then: the upstream answer comes back on the same flow.
    let (h, c) = wire_help::read_frame(&mut stream);
    let answer = sess
        .mux
        .open_datagram(sess.keys.rx_key(), &h, &c)
        .expect("open answer");
    assert_eq!(answer, b"\xab\xcd\x81\x80\x00\x01\x00\x01");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn dead_flow_does_not_kill_healthy_flows() {
    // Given: one TCP echo target + one certainly-closed port
    let echo = tcp_echo();
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: handshake, OPEN+DATA to the dead port first, then a healthy flow
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .expect("timeout");
    let nonce = [0xE3u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let dead = sess
        .mux
        .open_tcp("127.0.0.1", dead_port)
        .expect("open dead");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), dead, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), dead, b"void", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);

    let live = sess.mux.open_tcp("127.0.0.1", echo).expect("open live");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), live, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), live, b"alive", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);
    // Then: the healthy flow still answers (dead flow isolated, loop
    // lives). The dead flow announces itself with an empty DATA, so skip
    // those while looking for the live answer.
    let mut answered: Option<Vec<u8>> = None;
    while answered.is_none() {
        let (h, c) = wire_help::read_frame(&mut stream);
        if h.stream_id == live {
            answered = Some(
                sess.mux
                    .open_data(sess.keys.rx_key(), &h, &c)
                    .expect("open answer"),
            );
        }
    }
    assert_eq!(answered.expect("healthy flow answered"), b"alive");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn multicast_datagram_skipped_loop_lives() {
    // Given: one TCP echo target
    let echo = tcp_echo();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: multicast datagram first (would stall 5s on relay), then healthy flow
    let mut stream = client_tls(port);
    let nonce = [0xE4u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let noise = sess.mux.open_udp("224.0.0.251", 5353).expect("open noise");
    let sealed_open = sess
        .mux
        .seal_open_udp(sess.keys.tx_key(), noise, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), noise, b"mdns?", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);

    let live = sess.mux.open_tcp("127.0.0.1", echo).expect("open live");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), live, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), live, b"alive", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);
    // Then: healthy flow answers promptly (no 5s multicast stall in the way).
    let started = std::time::Instant::now();
    let (h, c) = wire_help::read_frame(&mut stream);
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open answer");
    assert_eq!(back, b"alive");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "multicast must not stall the loop"
    );

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn virtual_dns_falls_back_to_secondary_upstream() {
    // Given: primary upstream is a closed port (fast fail), secondary answers
    let dead = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let dead_port = dead.local_addr().expect("addr").port();
    drop(dead);
    let dns_sock = UdpSocket::bind("127.0.0.1:0").expect("dns bind");
    let dns_port = dns_sock.local_addr().expect("addr").port();
    let dns_answer = b"\xab\xcd\x81\x80\x00\x01\x00\x02".to_vec();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (_, from) = dns_sock.recv_from(&mut buf).expect("dns recv");
        dns_sock.send_to(&dns_answer, from).expect("dns send");
    });

    let mut base = ctx();
    base.dns_upstream = vec![
        format!("127.0.0.1:{dead_port}"),
        format!("127.0.0.1:{dns_port}"),
    ];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &base, &mut routes), Path::Tunnel);
    });

    // When: query to the virtual resolver
    let mut stream = client_tls(port);
    let nonce = [0xE5u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let id = sess
        .mux
        .open_udp("10.255.0.1", 53)
        .expect("open virtual dns");
    let open = sess
        .mux
        .seal_open_udp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let query = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), id, b"\xab\xcd\x01\x00", 128)
        .expect("seal query");
    wire_help::write_frame(&mut stream, &query.header, &query.ciphertext);
    // Then: secondary answer arrives despite the dead primary.
    let (h, c) = wire_help::read_frame(&mut stream);
    let answer = sess
        .mux
        .open_datagram(sess.keys.rx_key(), &h, &c)
        .expect("open answer");
    assert_eq!(answer, b"\xab\xcd\x81\x80\x00\x01\x00\x02");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn empty_data_dials_without_read_stall() {
    // Given: TCP echo target, routes learned from OPEN (production path)
    let echo = tcp_echo();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: OPEN + empty DATA (bare SYN) + payload DATA back-to-back
    let mut stream = client_tls(port);
    let nonce = [0xE6u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let id = sess.mux.open_tcp("127.0.0.1", echo).expect("open");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_empty = sess
        .mux
        .seal_data(sess.keys.tx_key(), id, b"", 128)
        .expect("seal empty");
    wire_help::write_frame(&mut stream, &sealed_empty.header, &sealed_empty.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), id, b"hi", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);
    // Then: echo arrives without the 5s empty-read stall in the way.
    let started = std::time::Instant::now();
    let (h, c) = wire_help::read_frame(&mut stream);
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open answer");
    assert_eq!(back, b"hi");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "empty DATA must not cost a read timeout"
    );

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn burst_and_edge_traffic_keeps_server_alive() {
    // Given: echo targets serving continuously + server learning from OPEN
    let echo = tcp_echo();
    let udp = UdpSocket::bind("127.0.0.1:0").expect("udp echo bind");
    let udp_port = udp.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 9000];
        loop {
            match udp.recv_from(&mut buf) {
                Ok((0, _)) | Err(_) => continue,
                Ok((n, from)) => {
                    if udp.send_to(&buf[..n], from).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    // When: handshake + burst (120 TCP + 60 UDP flows, mixed sizes, empty
    // DATAs, duplicate OPENs, one tampered frame), then read every echo.
    // A server crash (e.g. stack overflow) aborts this process loudly.
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .expect("timeout");
    let nonce = [0xE7u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    // When: 120 TCP + 60 UDP flows, conversing with each in turn
    // (mixed sizes, empty DATAs, duplicate OPENs, one tampered frame).
    // Strictly sequential: a duplex server answers while requests still
    // flow, but this single-threaded harness must bound outstanding bytes
    // (write-then-read of the whole burst deadlocks once replies fill the
    // socket buffers — as would any client that never reads; our pump
    // always reads). All 180 streams stay open till the end (the soak),
    // every edge preserved. Byte-exact asserts (framing may split).
    let mut want_tcp: Vec<u8> = Vec::new();
    let mut got_tcp: Vec<u8> = Vec::new();
    for i in 0..120u16 {
        let id = sess.mux.open_tcp("127.0.0.1", echo).expect("open");
        let sealed_open = sess
            .mux
            .seal_open_tcp(sess.keys.tx_key(), id, 128)
            .expect("seal open");
        wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
        // Duplicate OPEN on every 10th flow (retransmit-style).
        if i % 10 == 0 {
            wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
        }
        // Empty DATA (bare SYN) then sized payload.
        let size = match i % 4 {
            0 => 0,
            1 => 1,
            2 => 1400,
            _ => 8000,
        };
        let payload = vec![(i & 0xFF) as u8; size];
        let sealed = sess
            .mux
            .seal_data(sess.keys.tx_key(), id, &payload, 128)
            .expect("seal data");
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
        // One tampered frame mid-burst (must not kill the loop).
        if i == 60 {
            let mut bad = sealed.ciphertext.clone();
            bad[0] ^= 0xFF;
            wire_help::write_frame(&mut stream, &sealed.header, &bad);
        }
        if size > 0 {
            want_tcp.extend_from_slice(&payload);
            let mut got = 0;
            while got < size {
                let (h, c) = wire_help::read_frame(&mut stream);
                assert!(h.length as usize == c.len());
                assert!(
                    h.frame_type == FrameType::Data,
                    "only this flow outstanding, got {:?}",
                    h.frame_type
                );
                let b = sess
                    .mux
                    .open_data(sess.keys.rx_key(), &h, &c)
                    .expect("echo opens");
                if b.is_empty() {
                    continue;
                }
                got += b.len();
                got_tcp.extend_from_slice(&b);
            }
        }
    }
    let mut want_udp: Vec<u8> = Vec::new();
    let mut got_udp: Vec<u8> = Vec::new();
    for i in 0..60u16 {
        let id = sess.mux.open_udp("127.0.0.1", udp_port).expect("open");
        let sealed_open = sess
            .mux
            .seal_open_udp(sess.keys.tx_key(), id, 128)
            .expect("seal open");
        wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
        let size = if i % 3 == 0 { 0 } else { 500 };
        let payload = vec![(i & 0xFF) as u8; size];
        let sealed = sess
            .mux
            .seal_datagram(sess.keys.tx_key(), id, &payload, 128)
            .expect("seal dgram");
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
        if size > 0 {
            want_udp.extend_from_slice(&payload);
            let mut got = 0;
            while got < size {
                let (h, c) = wire_help::read_frame(&mut stream);
                assert!(h.length as usize == c.len());
                assert!(
                    h.frame_type == FrameType::UdpDatagram,
                    "only this flow outstanding, got {:?}",
                    h.frame_type
                );
                let b = sess
                    .mux
                    .open_datagram(sess.keys.rx_key(), &h, &c)
                    .expect("echo opens");
                if b.is_empty() {
                    continue;
                }
                got += b.len();
                got_udp.extend_from_slice(&b);
            }
        }
    }
    // Then: every non-empty payload echoed back, byte-exact.
    assert_eq!(got_tcp, want_tcp, "every TCP payload echoes");
    assert_eq!(got_udp, want_udp, "every UDP payload echoes");

    drop(stream);
    server.join().expect("server thread");
}

/// Bulk-upload target: drains the stream to EOF, then answers with the
/// exact byte count (8B BE). A measuring server (speedtest, a file sink)
/// behaves the same, so a chunk lost on the way up shows up as a short
/// count instead of a silent hang.
fn tcp_sink() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("sink bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("sink accept");
        let mut buf = vec![0u8; 65535];
        let mut total: u64 = 0;
        while let Ok(n) = sock.read(&mut buf) {
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        let _ = sock.write_all(&total.to_be_bytes());
    });
    port
}

#[test]
fn bulk_upload_arrives_intact_and_closes() {
    // Given: a counting sink behind the tunnel
    let sink = tcp_sink();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("timeout");
    let nonce = [0xE9u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    // When: 320KB in 8KB chunks, then the app's half-close.
    let id = sess.mux.open_tcp("127.0.0.1", sink).expect("open");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let chunk = vec![0x5Au8; 8192];
    let mut sent: u64 = 0;
    for _ in 0..40 {
        let sealed = sess
            .mux
            .seal_data(sess.keys.tx_key(), id, &chunk, 128)
            .expect("seal data");
        wire_help::write_frame(&mut stream, &sealed.header, &sealed.ciphertext);
        sent += chunk.len() as u64;
    }
    let sealed_fin = sess
        .mux
        .seal_data(sess.keys.tx_key(), id, b"", 128)
        .expect("seal half-close");
    wire_help::write_frame(&mut stream, &sealed_fin.header, &sealed_fin.ciphertext);

    // Then: the sink counted every byte — no chunk was dropped on the way
    // up, and the half-close reached the target so it could answer.
    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, id);
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open count");
    assert_eq!(back.len(), 8, "the sink answers with its byte count");
    let counted = u64::from_be_bytes(back.try_into().expect("8 bytes"));
    assert_eq!(counted, sent, "upload must arrive intact");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn failed_relay_closes_the_stream_instead_of_hanging() {
    // Given: a certainly-closed port plus a healthy echo target
    let echo = tcp_echo();
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let nonce = [0xEAu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    // When: a payload for a target that cannot be dialed
    let dead = sess
        .mux
        .open_tcp("127.0.0.1", dead_port)
        .expect("open dead");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), dead, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), dead, b"void", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);

    // Then: the peer is told the stream is over (one empty DATA) instead
    // of waiting on bytes nothing will ever deliver.
    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, dead, "close signal for the dead stream");
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open close");
    assert!(back.is_empty(), "empty DATA = stream closed");

    // And: the session is intact — a healthy flow still answers.
    let live = sess.mux.open_tcp("127.0.0.1", echo).expect("open live");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), live, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), live, b"alive", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);
    let mut answered: Option<Vec<u8>> = None;
    while answered.is_none() {
        let (h, c) = wire_help::read_frame(&mut stream);
        if h.stream_id == live {
            answered = Some(
                sess.mux
                    .open_data(sess.keys.rx_key(), &h, &c)
                    .expect("open answer"),
            );
        }
    }
    assert_eq!(answered.expect("live answered"), b"alive");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn stray_udp_datagram_without_route_does_not_kill_session() {
    let echo = tcp_echo();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let nonce = [0xEBu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    // Send a UDP datagram on an un-opened stream ID (e.g. skipped blocked QUIC OPEN).
    let unrouted = sess.mux.open_udp("127.0.0.1", 9999).expect("open local");
    let stray = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), unrouted, b"quic-chlo", 128)
        .expect("seal stray");
    wire_help::write_frame(&mut stream, &stray.header, &stray.ciphertext);

    // Session MUST remain alive for active TCP streams!
    let live = sess.mux.open_tcp("127.0.0.1", echo).expect("open tcp");
    let open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), live, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let data = sess
        .mux
        .seal_data(sess.keys.tx_key(), live, b"still-alive", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &data.header, &data.ciphertext);

    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, live);
    let reply = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open reply");
    assert_eq!(reply, b"still-alive");

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn closed_stream_ignores_trailing_frames_without_redial() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("target bind");
    let target_port = target_listener.local_addr().expect("addr").port();
    {
        let accepts = Arc::clone(&accepts);
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = target_listener.accept() {
                accepts.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf);
                // Immediately close target socket (simulating early server response/close).
                drop(s);
            }
        });
    }

    let echo = tcp_echo();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let nonce = [0xEDu8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    let s1 = sess
        .mux
        .open_tcp("127.0.0.1", target_port)
        .expect("open s1");
    let open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), s1, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let d1 = sess
        .mux
        .seal_data(sess.keys.tx_key(), s1, b"head", 128)
        .expect("seal d1");
    wire_help::write_frame(&mut stream, &d1.header, &d1.ciphertext);

    // Wait for server to send the empty-DATA close notification for s1.
    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, s1);
    assert!(sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open close")
        .is_empty());

    // Now send trailing mid-body frames that were already queued in flight for s1!
    for _ in 0..4 {
        let trailing = sess
            .mux
            .seal_data(sess.keys.tx_key(), s1, b"mid-body-tail", 128)
            .expect("seal trailing");
        wire_help::write_frame(&mut stream, &trailing.header, &trailing.ciphertext);
    }

    // Verify healthy traffic completes AND target only saw ONE TCP connection!
    let live = sess.mux.open_tcp("127.0.0.1", echo).expect("open live");
    let open_live = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), live, 128)
        .expect("seal open live");
    wire_help::write_frame(&mut stream, &open_live.header, &open_live.ciphertext);
    let data_live = sess
        .mux
        .seal_data(sess.keys.tx_key(), live, b"ok", 128)
        .expect("seal data live");
    wire_help::write_frame(&mut stream, &data_live.header, &data_live.ciphertext);

    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, live);
    assert_eq!(
        sess.mux.open_data(sess.keys.rx_key(), &h, &c).expect("ok"),
        b"ok"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "closed stream must never redial mid-body"
    );

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn retransmitted_open_keeps_the_live_flow() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Given: a target that counts how many connections it sees
    let accepts = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("target bind");
    let target_port = target_listener.local_addr().expect("addr").port();
    {
        let accepts = Arc::clone(&accepts);
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = target_listener.accept() {
                accepts.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 64];
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let nonce = [0xF1u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    // When: OPEN, payload, then the OPEN again (a retransmit whose ACK was
    // lost) followed by more payload on the same incarnation.
    let id = sess
        .mux
        .open_tcp("127.0.0.1", target_port)
        .expect("open tcp");
    let open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let first = sess
        .mux
        .seal_data(sess.keys.tx_key(), id, b"before", 128)
        .expect("seal first");
    wire_help::write_frame(&mut stream, &first.header, &first.ciphertext);

    // Then: the first echo proves the flow is up before the duplicate lands.
    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, id);
    assert_eq!(
        sess.mux
            .open_data(sess.keys.rx_key(), &h, &c)
            .expect("first echo"),
        b"before"
    );

    // Duplicate OPEN with the *same* generation (identical bytes, as a
    // retransmit would be): it must not reset the live flow. A reset would
    // bump the server's generation, tag every later echo with it and make
    // the client reject the reply (stale generation) — the old hang.
    wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
    let second = sess
        .mux
        .seal_data(sess.keys.tx_key(), id, b"after", 128)
        .expect("seal second");
    wire_help::write_frame(&mut stream, &second.header, &second.ciphertext);

    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.stream_id, id);
    assert_eq!(
        h.generation, open.header.generation,
        "retransmitted OPEN must not restart the stream's nonce generation"
    );
    assert_eq!(
        sess.mux
            .open_data(sess.keys.rx_key(), &h, &c)
            .expect("echo after duplicate open"),
        b"after"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "a retransmitted OPEN must not re-dial the target"
    );

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn dribbled_frame_header_still_processed() {
    let echo = tcp_echo();
    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), echo));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let nonce = [0xF1u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");
    let s1 = sess.mux.open_tcp("127.0.0.1", echo).expect("open");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), s1, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);

    // Split the 24-byte FrameHeader across two separate TLS records separated
    // by 200ms (4x past the server's 50ms READ_TIMEOUT).
    let sealed = sess
        .mux
        .seal_data(sess.keys.tx_key(), s1, b"split-header", 128)
        .expect("seal");
    let mut hb = bytes::BytesMut::new();
    sealed.header.encode(&mut hb);
    stream.write_all(&hb[..7]).expect("header part 1");
    stream.flush().expect("flush part 1");
    std::thread::sleep(Duration::from_millis(200));
    stream.write_all(&hb[7..]).expect("header part 2");
    stream.write_all(&sealed.ciphertext).expect("body");
    stream.flush().expect("flush part 2");

    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.frame_type, FrameType::Data);
    let back = sess
        .mux
        .open_data(sess.keys.rx_key(), &h, &c)
        .expect("open echo");
    assert_eq!(back, b"split-header");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn zero_and_padded_ping_keep_tunnel_alive() {
    let echo = tcp_echo();
    let mut routes = HashMap::new();
    routes.insert(1u16, ("127.0.0.1".to_string(), echo));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let nonce = [0xF2u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    // 1. Zero-length Ping must NOT be treated as EOF (`read(&mut []) -> Ok(0)`).
    let ping0 = FrameHeader {
        length: 0,
        frame_type: FrameType::Ping,
        flags: 0,
        stream_id: 0,
        sequence: 0,
        generation: 0,
    };
    wire_help::write_frame(&mut stream, &ping0, &[]);
    // ...and is echoed back verbatim: the client's dead-peer detection
    // counts on that reply.
    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(
        (h.frame_type, h.length, h.stream_id),
        (FrameType::Ping, 0, 0)
    );
    assert!(c.is_empty());

    // 2. 16-byte padded Ping (sent by non-blocking TLS keepalive) also succeeds.
    let ping16 = FrameHeader {
        length: 16,
        frame_type: FrameType::Ping,
        flags: 0,
        stream_id: 0,
        sequence: 0,
        generation: 0,
    };
    wire_help::write_frame(&mut stream, &ping16, &[0u8; 16]);
    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(
        (h.frame_type, h.length, h.stream_id),
        (FrameType::Ping, 16, 0)
    );
    assert_eq!(c, [0u8; 16]);

    // 3. Subsequent stream open + data still succeeds on the same tunnel session.
    let s1 = sess.mux.open_tcp("127.0.0.1", echo).expect("open");
    let sealed_open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), s1, 128)
        .expect("seal open");
    wire_help::write_frame(&mut stream, &sealed_open.header, &sealed_open.ciphertext);
    let sealed_data = sess
        .mux
        .seal_data(sess.keys.tx_key(), s1, b"alive-after-pings", 128)
        .expect("seal data");
    wire_help::write_frame(&mut stream, &sealed_data.header, &sealed_data.ciphertext);

    let (h, c) = wire_help::read_frame(&mut stream);
    assert_eq!(h.frame_type, FrameType::Data);
    assert_eq!(
        sess.mux
            .open_data(sess.keys.rx_key(), &h, &c)
            .expect("open echo"),
        b"alive-after-pings"
    );
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn concurrent_upload_close_race_and_stream_rst_keep_session_alive() {
    // Reproduces the exact high-speed Speedtest upload race that caused
    // intermittent Windows `os error 10054` (TCP RST from server):
    // 1. Target HTTP server replies `HTTP/1.1 200 OK` and immediately closes
    //    its socket while the client simultaneously sends stream half-close
    //    (`DATA([])`) across >5ms `READ_TIMEOUT` gaps.
    // 2. Client resets an individual stream (`FrameType::Rst` with stream_id != 0).
    // Neither must abort `tunnel_loop` or tear down sibling streams.
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind target");
    let target_port = target_listener.local_addr().expect("addr").port();
    let target_srv = std::thread::spawn(move || {
        let big_reply = vec![0x5Au8; 80_000];
        for _ in 0..4 {
            if let Ok((mut s, _)) = target_listener.accept() {
                let reply = big_reply.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    // Send an 80 KB burst (> 65,536B rustls default
                    // sendable_tls limit) AND close immediately so every
                    // `stream_worker` read pushes a 65,535B chunk (`66,255B`
                    // sealed batch) while racing client half-close/RST.
                    let _ = s.write_all(&reply);
                });
            }
        }
    });

    let echo = tcp_echo();
    let mut routes = HashMap::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let nonce = [0xF3u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    for round in 0..4 {
        let id = sess.mux.open_tcp("127.0.0.1", target_port).expect("open");
        let open = sess
            .mux
            .seal_open_tcp(sess.keys.tx_key(), id, 128)
            .expect("seal open");
        wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);

        let body = vec![0x61u8; 8192];
        let data = sess
            .mux
            .seal_data(sess.keys.tx_key(), id, &body, 128)
            .expect("seal upload");
        wire_help::write_frame(&mut stream, &data.header, &data.ciphertext);

        // Exceed server's 5ms `READ_TIMEOUT` so server flushes replies while
        // `SO_RCVTIMEO` would fire if writes touched `read_tls`, then race the
        // client's half-close / stream RST right against worker exit.
        std::thread::sleep(Duration::from_millis(12));
        if round % 2 == 0 {
            let eof = sess
                .mux
                .seal_data(sess.keys.tx_key(), id, &[], 128)
                .expect("seal eof");
            wire_help::write_frame(&mut stream, &eof.header, &eof.ciphertext);
        } else {
            let rst = FrameHeader {
                length: 0,
                frame_type: FrameType::Rst,
                flags: 0,
                stream_id: id,
                sequence: 0,
                generation: 0,
            };
            wire_help::write_frame(&mut stream, &rst, &[]);
        }

        // Send a ping/echo sync after every round so localhost CI sockets with
        // small `rmem_max` never fill their send buffer across rounds.
        let sync_id = sess.mux.open_tcp("127.0.0.1", echo).expect("open sync");
        let open_s = sess
            .mux
            .seal_open_tcp(sess.keys.tx_key(), sync_id, 128)
            .expect("seal open sync");
        wire_help::write_frame(&mut stream, &open_s.header, &open_s.ciphertext);
        let msg = sess
            .mux
            .seal_data(sess.keys.tx_key(), sync_id, b"ok", 128)
            .expect("seal sync");
        wire_help::write_frame(&mut stream, &msg.header, &msg.ciphertext);
        loop {
            let (h, c) = wire_help::read_frame(&mut stream);
            if h.stream_id == sync_id && h.frame_type == FrameType::Data {
                let p = sess
                    .mux
                    .open_data(sess.keys.rx_key(), &h, &c)
                    .expect("open sync");
                assert_eq!(p, b"ok");
                break;
            }
        }
    }

    // Drain any queued stream replies and verify a brand-new sibling stream
    // still echoes cleanly over the exact same outer TLS session.
    let keep = sess.mux.open_tcp("127.0.0.1", echo).expect("open echo");
    let open_keep = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), keep, 128)
        .expect("seal open keep");
    wire_help::write_frame(&mut stream, &open_keep.header, &open_keep.ciphertext);
    let probe = sess
        .mux
        .seal_data(sess.keys.tx_key(), keep, b"still-alive-10054-fixed", 128)
        .expect("seal probe");
    wire_help::write_frame(&mut stream, &probe.header, &probe.ciphertext);

    loop {
        let (h, c) = wire_help::read_frame(&mut stream);
        if h.stream_id == keep && h.frame_type == FrameType::Data {
            let plain = sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("open keep echo");
            assert_eq!(plain, b"still-alive-10054-fixed");
            break;
        }
    }

    drop(stream);
    let _ = target_srv.join();
    server.join().expect("server thread");
}

#[test]
fn infinite_fast_download_aborted_by_rst_immediately_allows_upload() {
    // Reproduces the exact live Speedtest `Download fast / Upload = 0` bug:
    // 1. Multiple upstream servers blast infinite nonstop 64 KiB download chunks
    //    into `stream_worker`s faster than the outer link drains them.
    // 2. Client aborts those download streams via per-stream `FrameType::Rst`
    //    and immediately opens parallel Upload streams (`POST /upload`).
    // 3. Previously, `drain_completions` never yielded while `stream_rx` stayed
    //    non-empty, starving `read_tls_step` so Upload = 0 forever. Now both
    //    the `Rst` aborts and all parallel Upload streams complete promptly.
    let dl_listener = TcpListener::bind("127.0.0.1:0").expect("bind dl");
    let dl_port = dl_listener.local_addr().expect("dl addr").port();
    let stop_dl = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_dl_srv = Arc::clone(&stop_dl);
    let dl_srv = std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut s, _)) = dl_listener.accept() {
                let stop_c = Arc::clone(&stop_dl_srv);
                std::thread::spawn(move || {
                    let mut req = [0u8; 64];
                    let _ = s.read(&mut req);
                    let chunk = vec![0x5Au8; 65535];
                    while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
                        if s.write_all(&chunk).is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });

    let ul_listener = TcpListener::bind("127.0.0.1:0").expect("bind ul");
    let ul_port = ul_listener.local_addr().expect("ul addr").port();
    let ul_srv = std::thread::spawn(move || {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let (mut s, _) = ul_listener.accept().expect("accept upload");
            handles.push(std::thread::spawn(move || {
                let mut total = 0usize;
                let mut buf = vec![0u8; 32768];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(_) => break,
                    }
                }
                let _ = s.write_all(&total.to_be_bytes());
                let _ = s.shutdown(std::net::Shutdown::Write);
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });

    let mut routes = HashMap::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tunnel");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        assert_eq!(serve_connection(sock, &ctx(), &mut routes), Path::Tunnel);
    });

    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let nonce = [0xF4u8; 32];
    let mut sess =
        aetherlink_core::session::handshake_client(&mut stream, PSK, &nonce).expect("client hs");

    // 1. Start 4 simultaneous infinite downloads and read >= 512 KiB so all 4
    //    server workers are actively flooding `stream_rx`.
    let mut dl_ids = Vec::new();
    for _ in 0..4 {
        let id = sess.mux.open_tcp("127.0.0.1", dl_port).expect("open dl");
        let open = sess
            .mux
            .seal_open_tcp(sess.keys.tx_key(), id, 128)
            .expect("seal open dl");
        wire_help::write_frame(&mut stream, &open.header, &open.ciphertext);
        let req = sess
            .mux
            .seal_data(sess.keys.tx_key(), id, b"GET /infinite\r\n\r\n", 128)
            .expect("seal get");
        wire_help::write_frame(&mut stream, &req.header, &req.ciphertext);
        dl_ids.push(id);
    }

    let mut received_dl = 0usize;
    while received_dl < 512 * 1024 {
        let (h, c) = wire_help::read_frame(&mut stream);
        if h.frame_type == FrameType::Data {
            let pt = sess
                .mux
                .open_data(sess.keys.rx_key(), &h, &c)
                .expect("open dl data");
            received_dl += pt.len();
        }
    }

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};

    struct Peer {
        stream: aetherlink_core::tls::ClientTlsStream,
        sess: aetherlink_core::session::ClientSession,
    }

    #[derive(Default)]
    struct UploadState {
        ids: Vec<u16>,
        done: usize,
        completed: HashMap<u16, Vec<u8>>,
        error: Option<String>,
    }

    // A real client pump is full duplex: it keeps draining the outer TLS
    // connection while its writer sends uploads. This raw test client must do
    // the same, otherwise on Windows (smaller default socket buffers) the
    // server blocks writing the still-queued old download batches while this
    // thread blocks writing uploads before it ever reads again. Keep the
    // original assertion: RST aborts and all four uploads must complete.
    let peer = Arc::new(Mutex::new(Peer { stream, sess }));
    {
        let mut p = peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for &id in &dl_ids {
            let rst_hdr = FrameHeader {
                length: 16,
                frame_type: FrameType::Rst,
                flags: 0,
                stream_id: id,
                sequence: 0,
                generation: 0,
            };
            wire_help::write_frame(&mut p.stream, &rst_hdr, &[0u8; 16]);
            let _ = p.sess.mux.close(id);
        }
    }

    let upload_state = Arc::new((Mutex::new(UploadState::default()), Condvar::new()));
    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader = {
        let peer = Arc::clone(&peer);
        let state = Arc::clone(&upload_state);
        let stop = Arc::clone(&stop_reader);
        std::thread::spawn(move || {
            let (state_lock, ready) = &*state;
            let mut raw: Vec<u8> = Vec::new();
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let mut p = peer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = p
                    .stream
                    .get_ref()
                    .set_read_timeout(Some(Duration::from_millis(2)));
                let mut tmp = [0u8; 64 * 1024];
                match p.stream.read(&mut tmp) {
                    Ok(0) => {
                        let mut st = state_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        st.error = Some("outer connection EOF".to_string());
                        ready.notify_all();
                        break;
                    }
                    Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => {
                        let mut st = state_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        st.error = Some(format!("outer read failed: {e}"));
                        ready.notify_all();
                        break;
                    }
                }
                let mut changed = false;
                let mut parse_error = None;
                loop {
                    if raw.len() < aetherlink_frame::FRAME_HEADER_SIZE {
                        break;
                    }
                    let mut hb = bytes::BytesMut::from(&raw[..aetherlink_frame::FRAME_HEADER_SIZE]);
                    let header = match FrameHeader::decode(&mut hb) {
                        Ok(header) => header,
                        Err(e) => {
                            parse_error = Some(format!("bad outer frame header: {e}"));
                            break;
                        }
                    };
                    let total = aetherlink_frame::FRAME_HEADER_SIZE + header.length as usize;
                    if raw.len() < total {
                        break;
                    }
                    let ct = raw[aetherlink_frame::FRAME_HEADER_SIZE..total].to_vec();
                    raw.drain(..total);
                    if header.frame_type != FrameType::Data {
                        continue;
                    }
                    let is_upload = state_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .ids
                        .contains(&header.stream_id);
                    if !is_upload {
                        // Old download frames belong to ids already closed on
                        // RST: draining them is enough, their AEAD windows are
                        // retired with the old incarnation.
                        continue;
                    }
                    let rx_key = p.sess.keys.rx_key().to_vec();
                    match p.sess.mux.open_data(&rx_key, &header, &ct) {
                        Ok(pt) => {
                            let mut st = state_lock
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if pt.is_empty() {
                                st.done += 1;
                            } else {
                                st.completed
                                    .entry(header.stream_id)
                                    .or_default()
                                    .extend_from_slice(&pt);
                            }
                            changed = true;
                        }
                        Err(e) => {
                            parse_error =
                                Some(format!("open upload reply id={}: {e}", header.stream_id));
                            break;
                        }
                    }
                }
                drop(p);
                std::thread::yield_now();
                if let Some(error) = parse_error {
                    let mut st = state_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.error = Some(error);
                    ready.notify_all();
                    break;
                }
                if changed {
                    ready.notify_all();
                }
            }
        })
    };

    // 2. Abort all 4 active downloads with `FrameType::Rst` and immediately
    //    launch 4 parallel 128 KiB uploads over the SAME tunnel connection.
    let mut ul_ids = Vec::new();
    let chunk = vec![0xA7u8; 16_000];
    for _ in 0..4 {
        let id = {
            let mut p = peer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            p.sess.mux.open_tcp("127.0.0.1", ul_port).expect("open ul")
        };
        upload_state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ids
            .push(id);
        ul_ids.push(id);
        let mut p = peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx_key = p.sess.keys.tx_key().to_vec();
        let open = p
            .sess
            .mux
            .seal_open_tcp(&tx_key, id, 128)
            .expect("seal open ul");
        wire_help::write_frame(&mut p.stream, &open.header, &open.ciphertext);
        drop(p);
        std::thread::sleep(Duration::from_millis(1));
        for _ in 0..8 {
            let mut p = peer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx_key = p.sess.keys.tx_key().to_vec();
            let d = p
                .sess
                .mux
                .seal_data(&tx_key, id, &chunk, 128)
                .expect("seal ul chunk");
            wire_help::write_frame(&mut p.stream, &d.header, &d.ciphertext);
            drop(p);
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut p = peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx_key = p.sess.keys.tx_key().to_vec();
        let fin = p
            .sess
            .mux
            .seal_data(&tx_key, id, &[], 128)
            .expect("seal ul fin");
        wire_help::write_frame(&mut p.stream, &fin.header, &fin.ciphertext);
        drop(p);
        std::thread::sleep(Duration::from_millis(1));
    }

    // 3. Collect all 4 upload byte-count responses promptly (bounded wait).
    let (state_lock, ready) = &*upload_state;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut st = state_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while st.done < 4 && st.error.is_none() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let (next, _) = ready
            .wait_timeout(st, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st = next;
    }
    let done_count = st.done;
    let error = st.error.clone();
    let completed_uploads = st.completed.clone();
    drop(st);
    stop_reader.store(true, Ordering::Relaxed);
    reader.join().expect("upload reader thread");
    assert!(error.is_none(), "upload reader failed: {error:?}");
    assert_eq!(
        done_count, 4,
        "all four uploads must complete after RST aborts"
    );

    for &id in &ul_ids {
        let reply = completed_uploads.get(&id).expect("upload reply present");
        let echoed = usize::from_be_bytes(reply.as_slice().try_into().expect("usize bytes"));
        assert_eq!(
            echoed,
            8 * 16_000,
            "upload stream {id} delivered 100% intact"
        );
    }

    stop_dl.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(peer);
    let _ = ul_srv.join();
    let _ = dl_srv.join();
    server.join().expect("server thread");
}

/// Tunnel to a server running with `ctx`: client stream, session, server thread.
fn open_tunnel(
    ctx: ServerCtx,
) -> (
    aetherlink_core::tls::ClientTlsStream,
    aetherlink_core::session::ClientSession,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut routes = HashMap::new();
        assert_eq!(serve_connection(sock, &ctx, &mut routes), Path::Tunnel);
    });
    let mut stream = client_tls(port);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let sess = aetherlink_core::session::handshake_client(&mut stream, PSK, &[0xE7u8; 32])
        .expect("client hs");
    (stream, sess, server)
}

/// Announce the TCP stream `id` and send its first payload.
fn send_tcp(
    stream: &mut aetherlink_core::tls::ClientTlsStream,
    sess: &mut aetherlink_core::session::ClientSession,
    id: u16,
    payload: &[u8],
) {
    let open = sess
        .mux
        .seal_open_tcp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(stream, &open.header, &open.ciphertext);
    let data = sess
        .mux
        .seal_data(sess.keys.tx_key(), id, payload, 128)
        .expect("seal data");
    wire_help::write_frame(stream, &data.header, &data.ciphertext);
}

/// Announce the UDP flow `id` to the virtual resolver.
fn send_open_dns(
    stream: &mut aetherlink_core::tls::ClientTlsStream,
    sess: &mut aetherlink_core::session::ClientSession,
    id: u16,
) {
    let open = sess
        .mux
        .seal_open_udp(sess.keys.tx_key(), id, 128)
        .expect("seal open");
    wire_help::write_frame(stream, &open.header, &open.ciphertext);
}

/// Ask for `blocked.test` over the UDP flow `id`. With that name on the
/// blocklist the tunnel loop answers by itself, without a network.
fn assert_dns_answered(
    stream: &mut aetherlink_core::tls::ClientTlsStream,
    sess: &mut aetherlink_core::session::ClientSession,
    id: u16,
    txid: u16,
) {
    let mut query = txid.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07blocked\x04test\x00\x00\x01\x00\x01");
    let sealed = sess
        .mux
        .seal_datagram(sess.keys.tx_key(), id, &query, 128)
        .expect("seal query");
    wire_help::write_frame(stream, &sealed.header, &sealed.ciphertext);
    let (h, c) = wire_help::read_frame(stream);
    let answer = sess
        .mux
        .open_datagram(sess.keys.rx_key(), &h, &c)
        .expect("open answer");
    assert_eq!(answer[..2], txid.to_be_bytes(), "answer to this query");
}

fn ctx_blocking(name: &str) -> ServerCtx {
    let mut base = ctx();
    base.blocklist = aetherlink_server::blocklist::Blocklist::from_entries([name]);
    base
}

#[test]
fn forgotten_udp_flows_do_not_block_new_ones() {
    // Given: a stream table for 8 and a client that never says when a UDP
    // flow is over, like every version before the RST for idle flows
    let mut base = ctx_blocking("blocked.test");
    base.max_streams = 8;
    let (mut stream, mut sess, server) = open_tunnel(base);
    // When: it opens many more, one per DNS query -> Then: all are served
    for txid in 0..50 {
        let id = sess.mux.open_udp("10.255.0.1", 53).expect("open udp");
        send_open_dns(&mut stream, &mut sess, id);
        assert_dns_answered(&mut stream, &mut sess, id, txid);
    }
    // And: so is a TCP connection
    let id = sess.mux.open_tcp("127.0.0.1", tcp_echo()).expect("open");
    send_tcp(&mut stream, &mut sess, id, b"hello");
    let (h, c) = wire_help::read_frame(&mut stream);
    let echoed = sess.mux.open_data(sess.keys.rx_key(), &h, &c);
    assert_eq!(echoed.expect("echo"), b"hello");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn a_skipped_open_does_not_spoil_its_id() {
    // Given: an OPEN the server skips because the name is blocked
    let echo = tcp_echo();
    let (mut stream, mut sess, server) = open_tunnel(ctx_blocking("localhost"));
    let id = sess.mux.open_tcp("localhost", echo).expect("open");
    send_tcp(&mut stream, &mut sess, id, b"never dialled");
    // When: the client uses the id again, in its next generation
    sess.mux.close(id).expect("close");
    sess.mux
        .register_inbound(id, "127.0.0.1", echo, false)
        .expect("reuse the id");
    send_tcp(&mut stream, &mut sess, id, b"hello");
    // Then: the server has not lost count, and the new stream works
    let (h, c) = wire_help::read_frame(&mut stream);
    let echoed = sess.mux.open_data(sess.keys.rx_key(), &h, &c);
    assert_eq!(echoed.expect("echo"), b"hello");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn the_relay_of_a_forgotten_stream_does_not_end_the_udp_flow_after_it() {
    // Given: a TCP stream whose target hangs up a little later
    let target = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = target.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut sock, _) = target.accept().expect("accept");
        let _ = sock.read(&mut [0u8; 16]);
        std::thread::sleep(Duration::from_millis(500));
    });
    let (mut stream, mut sess, server) = open_tunnel(ctx_blocking("blocked.test"));
    let id = sess.mux.open_tcp("127.0.0.1", port).expect("open");
    send_tcp(&mut stream, &mut sess, id, b"x");
    // When: the client forgets the stream without a word (half-close grace)
    // and its id comes round for a DNS flow
    sess.mux.close(id).expect("close");
    sess.mux
        .register_inbound(id, "10.255.0.1", 53, true)
        .expect("reuse the id");
    send_open_dns(&mut stream, &mut sess, id);
    assert_dns_answered(&mut stream, &mut sess, id, 1);
    // Then: the end of the old target leaves the new flow alone
    std::thread::sleep(Duration::from_millis(1_000));
    assert_dns_answered(&mut stream, &mut sess, id, 2);
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn a_download_goes_exactly_as_far_as_window_update_lets_it() {
    /// Payload bytes that arrive until there are `enough` or a second passes
    /// in silence.
    fn receive(
        stream: &mut aetherlink_core::tls::ClientTlsStream,
        sess: &mut aetherlink_core::session::ClientSession,
        enough: usize,
    ) -> usize {
        let mut total = 0;
        let mut header = [0u8; aetherlink_frame::FRAME_HEADER_SIZE];
        while total < enough && stream.read_exact(&mut header).is_ok() {
            let mut buf = bytes::BytesMut::from(&header[..]);
            let header = FrameHeader::decode(&mut buf).expect("header");
            assert_eq!(header.flags, DATA_FLOW_CONTROL, "the server says so");
            let mut body = vec![0u8; header.length as usize];
            stream.read_exact(&mut body).expect("body");
            let payload = sess.mux.open_data(sess.keys.rx_key(), &header, &body);
            total += payload.expect("open data").len();
        }
        total
    }
    const MIB: usize = 1024 * 1024;
    // Given: a target that sends without end, and no limit
    let target = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = target.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut sock, _) = target.accept().expect("accept");
        while sock.write_all(&[0x5A; 16_384]).is_ok() {}
    });
    let (mut stream, mut sess, server) = open_tunnel(ctx());
    let id = sess.mux.open_tcp("127.0.0.1", port).expect("open");
    send_tcp(&mut stream, &mut sess, id, b"GET");
    let window_update = |total: usize| {
        let mut body = [0u8; 16];
        body[..4].copy_from_slice(&(total as u32).to_be_bytes());
        let header = FrameHeader {
            length: 16,
            frame_type: FrameType::WindowUpdate,
            flags: 0,
            stream_id: id,
            sequence: 0,
            generation: 0,
        };
        (header, body)
    };
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("timeout");
    let mut got = receive(&mut stream, &mut sess, MIB);
    assert!(got >= MIB, "the download runs");
    // When: the client sets a limit the download has long passed -> Then: only
    // what was on its way still arrives (reply queue and socket buffers)
    let (header, body) = window_update(1);
    wire_help::write_frame(&mut stream, &header, &body);
    let on_its_way = receive(&mut stream, &mut sess, 64 * MIB);
    assert!(on_its_way < 64 * MIB, "the server did not stop");
    got += on_its_way;
    // When: the limit moves ahead -> Then: the server sends that much, no more
    let more = 1_000_001;
    let (header, body) = window_update(got + more);
    wire_help::write_frame(&mut stream, &header, &body);
    assert_eq!(receive(&mut stream, &mut sess, 64 * MIB), more);
    drop(stream);
    server.join().expect("server thread");
}
