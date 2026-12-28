//! P3: outbound transport-only A→B with verified TLS and independent AUTH.

use std::net::TcpListener;
use std::sync::Arc;

use aetherlink_core::{session, tls};
use aetherlink_crypto::auth::NonceCache;
use aetherlink_server::config::UpstreamConfig;

const PSK: &str = "secret-for-outbound-A-to-B-test-123";

fn roundtrip(sni: &str, psk: &str, ca: Option<String>) -> bool {
    let identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("test identity");
    let pem = identity.cert.pem();
    let cert = rustls::pki_types::CertificateDer::from(identity.cert.der().to_vec());
    let cfg = Arc::new(
        tls::server_config(vec![cert], &identity.key_pair.serialize_der())
            .expect("test tls config"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        if let Ok(mut stream) = tls::accept_tls(sock, &cfg) {
            let _ = session::handshake_server(&mut stream, PSK.as_bytes(), &NonceCache::new());
        }
    });
    let upstream = UpstreamConfig {
        server_addr: format!("127.0.0.1:{port}"),
        outer_sni: sni.to_string(),
        psk: psk.to_string(),
        ca_pem: ca.or(Some(pem)),
    };
    let result = aetherlink_server::upstream::connect(&upstream).is_ok();
    server.join().expect("server finished");
    result
}

#[test]
fn verified_tls_and_correct_psk_establish_independent_session() {
    assert!(roundtrip("localhost", PSK, None));
}

#[test]
fn wrong_psk_fails_even_when_tls_is_trusted() {
    assert!(!roundtrip(
        "localhost",
        "this-psk-is-wrong-but-long-enough",
        None
    ));
}

#[test]
fn wrong_sni_fails_even_when_psk_is_correct() {
    assert!(!roundtrip("other.example", PSK, None));
}

#[test]
fn wrong_ca_fails_even_when_psk_and_sni_are_correct() {
    let other =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("other CA");
    assert!(!roundtrip("localhost", PSK, Some(other.cert.pem())));
}
