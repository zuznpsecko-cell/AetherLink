//! The self-signed certificate `install-remote.sh` generates must be usable
//! by a modern TLS client (rustls). The installer's flag set is part of the
//! contract (grep), the flags themselves are exercised for real: with them
//! rustls completes a handshake against the generated leaf, without them
//! (the old line, which defaulted to CA:TRUE) it refuses the certificate as
//! an end entity.

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use aetherlink_core::tls;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_openssl(dir: &Path, args: &[String]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl spawn");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Generate a certificate with `extra` `-addext` arguments and convert both
/// files to DER (the key as PKCS#8, which `tls::server_config` takes —
/// `openssl pkey -outform DER` emits PKCS#1 on OpenSSL 3, so the key goes
/// through `pkcs8 -topk8` to keep the promised encoding).
fn generate(dir: &Path, cn: &str, extra: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let mut args: Vec<String> = vec![
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "key.pem", "-out", "cert.pem",
        "-days", "825", "-subj",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(format!("/CN={cn}"));
    for e in extra {
        args.push("-addext".to_string());
        args.push(e.to_string());
    }
    run_openssl(dir, &args);
    run_openssl(
        dir,
        &["x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der"]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    );
    run_openssl(
        dir,
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "key.pem",
            "-outform",
            "DER",
            "-out",
            "key.der",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>(),
    );
    (
        std::fs::read(dir.join("cert.der")).expect("cert.der"),
        std::fs::read(dir.join("key.der")).expect("key.der"),
    )
}

/// True when a trusting rustls client completes a handshake with a server
/// presenting this certificate under `sni`.
fn handshake(cert_der: &[u8], key_der: &[u8], sni: &str) -> bool {
    let chain = vec![CertificateDer::from(cert_der.to_vec())];
    let server_cfg = Arc::new(tls::server_config(chain, key_der).expect("server cfg"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        tls::accept_tls(sock, &server_cfg).is_ok()
    });

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert_der.to_vec()))
        .expect("trust anchor");
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );

    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let name = tls::server_name(sni).expect("sni");
    let client_ok = tls::connect_tls(sock, name, &client_cfg).is_ok();
    let server_ok = server.join().expect("server thread");
    client_ok && server_ok
}

#[test]
fn installer_keeps_the_leaf_flag_set() {
    let script = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/linux/install-remote.sh"
    ))
    .expect("installer script");
    assert!(
        script.contains("basicConstraints=critical,CA:FALSE"),
        "installer must pin CA:FALSE (rustls refuses a CA leaf)"
    );
    assert!(
        script.contains("keyUsage=critical,digitalSignature,keyEncipherment"),
        "installer must pin keyUsage"
    );
    assert!(
        script.contains("extendedKeyUsage=serverAuth"),
        "installer must pin serverAuth"
    );
    assert!(
        script.contains("subjectAltName=DNS:"),
        "installer must carry a DNS SAN"
    );
    assert!(
        script.contains("IP:$IP"),
        "installer must carry an IP SAN (the printed config uses outer_sni=IP)"
    );
}

#[test]
fn installer_flags_handshake_with_rustls() {
    if !openssl_available() {
        eprintln!("skip: openssl not available");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "aetherlink-leaf-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");

    // The installer's flags (DOMAIN unset, printed IP fixed here).
    let (cert, key) = generate(
        &dir,
        "aetherlink.local",
        &[
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "extendedKeyUsage=serverAuth",
            "subjectAltName=DNS:aetherlink.local,IP:203.0.113.7",
        ],
    );

    // Then: a trusting client reaches the server by name and by IP.
    assert!(
        handshake(&cert, &key, "aetherlink.local"),
        "rustls must accept the leaf by DNS name"
    );
    assert!(
        handshake(&cert, &key, "203.0.113.7"),
        "rustls must accept the leaf by IP SAN"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn old_flags_without_leaf_extensions_are_rejected() {
    if !openssl_available() {
        eprintln!("skip: openssl not available");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "aetherlink-oldleaf-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");

    // The pre-fix line: CN + DNS SAN only, which `openssl req -x509`
    // defaults to CA:TRUE — the exact certificate rustls refuses.
    let (cert, key) = generate(
        &dir,
        "aetherlink.local",
        &["subjectAltName=DNS:aetherlink.local"],
    );

    assert!(
        !handshake(&cert, &key, "aetherlink.local"),
        "rustls must refuse a CA:TRUE certificate used as a leaf"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
