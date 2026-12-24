//! TDD RED: TLS 1.3-only transport with ALPN (G1).
//!
//! Localhost handshake over `aetherlink_core::tls`: version must be TLS 1.3,
//! ALPN must negotiate `http/1.1` (the server offers no `h2`: browsers
//! enforce negotiated framing and the static fallback speaks raw HTTP/1.1),
//! bytes must flow. Negative paths (TLS 1.2-only client, plaintext probe)
//! must fail the handshake, never yield a tunnel.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aetherlink_core::tls;

mod tls_common;
use tls_common::{localhost_cert, AcceptAll};

#[test]
fn tls13_handshake_negotiates_http11_and_echoes() {
    // Given: TLS1.3-only server + accepting client
    let (chain, key_der) = localhost_cert();
    let server_cfg = Arc::new(tls::server_config(chain, &key_der).expect("server cfg"));
    let client_cfg = Arc::new(tls::client_config(Arc::new(AcceptAll)).expect("client cfg"));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut tls = tls::accept_tls(sock, &server_cfg).expect("server handshake");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).expect("server read");
        tls.write_all(&buf).expect("server echo");
    });

    // When: client connects with SNI localhost
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let name = tls::server_name("localhost").expect("sni");
    let mut tls = tls::connect_tls(sock, name, &client_cfg).expect("client handshake");

    // Then: TLS 1.3, ALPN http/1.1, transparent bytes
    assert_eq!(
        tls.conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    tls.write_all(b"ping").expect("write");
    let mut back = [0u8; 4];
    tls.read_exact(&mut back).expect("read");
    assert_eq!(&back, b"ping");
    server.join().expect("server thread");
}

#[test]
fn slow_client_hello_hits_the_overall_handshake_deadline() {
    // Given: a 700 ms handshake deadline and a peer that trickles a
    // ClientHello one byte at a time. Every individual read completes well
    // inside any per-read timeout, so only an *overall* deadline stops it.
    let server_cfg = tls_common::server_tls_config();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let started = Instant::now();
        let outcome =
            tls::accept_tls_with_timeout(sock, &server_cfg, Duration::from_millis(700));
        (outcome, started.elapsed())
    });

    // When: a TLS record header claiming 512 payload bytes, then one byte
    // every 150 ms until the server gives up or three seconds pass.
    let mut sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    sock.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00])
        .expect("record header");
    let trickle = Instant::now();
    for _ in 0..40 {
        if trickle.elapsed() > Duration::from_secs(3) {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
        if sock.write_all(&[0xAA]).is_err() {
            break; // server closed on its deadline
        }
    }

    // Then: the handshake failed on the deadline (measured server-side, so
    // the client's own loop cannot mask it), not after the peer stopped.
    let (outcome, elapsed) = server.join().expect("server thread");
    assert!(
        outcome.is_err(),
        "a trickling peer must not complete a handshake"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "the deadline must be overall, not per read: took {elapsed:?}"
    );
}

#[test]
fn tls12_only_client_is_rejected() {
    // Given: TLS1.3-only server
    let (chain, key_der) = localhost_cert();
    let server_cfg = Arc::new(tls::server_config(chain, &key_der).expect("server cfg"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        // When: TLS1.2-only client offers handshake
        // Then: server must fail it (TLS 1.3 ONLY)
        assert!(tls::accept_tls(sock, &server_cfg).is_err());
    });

    let legacy_cfg =
        Arc::new(tls::client_config_tls12(Arc::new(AcceptAll)).expect("legacy client cfg"));
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let name = tls::server_name("localhost").expect("sni");
    assert!(tls::connect_tls(sock, name, &legacy_cfg).is_err());
    server.join().expect("server thread");
}

#[test]
fn plaintext_probe_is_rejected() {
    // Given: TLS server
    let (chain, key_der) = localhost_cert();
    let server_cfg = Arc::new(tls::server_config(chain, &key_der).expect("server cfg"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        // When: browser-lookalike plaintext arrives instead of ClientHello
        // Then: handshake fails, no tunnel is ever yielded
        assert!(tls::accept_tls(sock, &server_cfg).is_err());
    });

    let mut raw = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    raw.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("probe");
    server.join().expect("server thread");
}
