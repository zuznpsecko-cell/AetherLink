//! TDD RED: the AUTH exchange gets an overall deadline, not per-read ones.
//!
//! A peer that completes TLS and then trickles the preface bytes used to
//! hold its connection slot for as long as it kept sending: every read
//! finished inside the per-read timeout, so the timeout never fired.
//! `handshake_server_with_preface` now takes a deadline and re-arms the
//! socket to whatever time remains before each read.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aetherlink_core::session;
use aetherlink_core::tls;
use aetherlink_crypto::auth::NonceCache;

mod tls_common;
use tls_common::{localhost_cert, AcceptAll};

const PSK: &[u8] = b"auth-deadline-test-psk-32-bytes!!!";

#[test]
fn slow_auth_bytes_hit_the_overall_deadline() {
    // Given: a fast TLS handshake on both sides
    let (chain, key_der) = localhost_cert();
    let server_cfg = Arc::new(tls::server_config(chain, &key_der).expect("server cfg"));
    let client_cfg = Arc::new(tls::client_config(Arc::new(AcceptAll)).expect("client cfg"));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut stream = tls::accept_tls(sock, &server_cfg).expect("server tls");
        let mut consumed: Vec<u8> = Vec::new();
        let started = Instant::now();
        let outcome = session::handshake_server_with_preface(
            &mut stream,
            PSK,
            &NonceCache::new(),
            &mut consumed,
            Instant::now() + Duration::from_millis(700),
        );
        (outcome, started.elapsed())
    });

    // When: the client sends the version byte, then one byte of the AUTH
    // header every 150 ms for up to three seconds.
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let name = tls::server_name("localhost").expect("sni");
    let mut client = tls::connect_tls(sock, name, &client_cfg).expect("client tls");
    client
        .write_all(&[aetherlink_protocol::PROTOCOL_VERSION])
        .expect("preface");
    let trickle = Instant::now();
    for _ in 0..40 {
        if trickle.elapsed() > Duration::from_secs(3) {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
        if client.write_all(&[0xAA]).is_err() {
            break; // server closed on its deadline
        }
    }

    // Then: the server gave up on its deadline (measured server-side), not
    // when the peer stopped sending.
    let (outcome, elapsed) = server.join().expect("server thread");
    assert!(outcome.is_err(), "a trickling peer must not finish AUTH");
    assert!(
        elapsed < Duration::from_secs(2),
        "AUTH deadline must be overall, not per read: took {elapsed:?}"
    );
}
