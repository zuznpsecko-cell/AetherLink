//! TDD: the G2 fallback is a real static site, not one canned page.
//!
//! Drives the shipped site (`deploy/linux/fallback/`) over a live TLS
//! connection, from a browser-shaped request (`'G'` first, like any HTTPS
//! client, which the AUTH gate correctly rejects as a non-tunnel peer). What
//! is asserted here is what a crawler, a browser and a prober each see:
//!
//! * every page of the site is reachable and carries its own metadata;
//! * a miss is a real `404` with no `index.html` body (no soft-404);
//! * assets get their own content types, not `text/html`;
//! * `HEAD` has headers and no body; a write is refused with `405`;
//! * validators work (`ETag` → `304`) and every response carries `Date`;
//! * keep-alive reuses one connection for several requests;
//! * traversal and non-tunnel surfaces are refused;
//! * nothing anywhere says tunnel/proxy/vpn (G2).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use aetherlink_server::accept::Path;
use aetherlink_server::static_site::{Site, SiteSettings};

const PSK: &[u8] = b"static-site-test-psk-32-bytes-ok!!";

/// The site as deployed, straight from the repository.
fn fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/linux/fallback")
}

/// Client TLS stream trusting anything (test-only, self-signed localhost).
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
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }

    let cfg =
        Arc::new(aetherlink_core::tls::client_config(Arc::new(AcceptAll)).expect("client cfg"));
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    let name = aetherlink_core::tls::server_name("localhost").expect("sni");
    aetherlink_core::tls::connect_tls(sock, name, &cfg).expect("client tls")
}

/// Self-signed cert/key files for the duration of one bound server.
fn test_cert_files() -> (std::path::PathBuf, std::path::PathBuf) {
    static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "aether-site-tls-{}-{}",
        std::process::id(),
        CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("tls dir");
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let cert = dir.join("cert.pem");
    let key_pem = dir.join("key.pem");
    std::fs::write(&cert, key.cert.pem()).expect("cert");
    std::fs::write(&key_pem, key.key_pair.serialize_pem()).expect("key");
    (cert, key_pem)
}

/// Serve exactly `served` connections and collect how each one ended.
fn serve_in_background(served: usize) -> (u16, std::thread::JoinHandle<Vec<Path>>) {
    let (cert, key_pem) = test_cert_files();
    let server = aetherlink_server::Server::new(serde_json::json!({
        "listen": "127.0.0.1:0",
        "psk": String::from_utf8_lossy(PSK),
        "local_static_root": fixture_dir().to_str().expect("utf8"),
        "tls_cert": cert.to_str().expect("utf8"),
        "tls_key": key_pem.to_str().expect("utf8"),
    }))
    .expect("server new");
    let bound = server.bind().expect("bind");
    let port = bound.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        let mut paths = Vec::new();
        for _ in 0..served {
            paths.push(bound.serve_once());
        }
        paths
    });
    (port, handle)
}

/// One response read off the wire: head (as text) and body (as bytes).
struct Response {
    head: String,
    body: Vec<u8>,
}

impl Response {
    fn status(&self) -> u16 {
        self.head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("status line")
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Read one response given its headers (parses `Content-Length` itself).
fn read_response(stream: &mut aetherlink_core::tls::ClientTlsStream) -> Response {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let read = stream.read(&mut byte).expect("read head");
        assert_ne!(
            read,
            0,
            "connection closed mid-head: {:?}",
            String::from_utf8_lossy(&head)
        );
        head.push(byte[0]);
        assert!(head.len() < 64 * 1024, "head too long");
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut body).expect("read body");
    }
    Response { head, body }
}

fn http_request(stream: &mut aetherlink_core::tls::ClientTlsStream, request: &str) -> Response {
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    read_response(stream)
}

/// One request that asks the server to close: `serve_once` serves exactly one
/// connection, so every test ends with one of these.
fn close_connection(stream: &mut aetherlink_core::tls::ClientTlsStream) -> Response {
    http_request(
        stream,
        "GET /robots.txt HTTP/1.1\r\nHost: selmedia.ru\r\nConnection: close\r\n\r\n",
    )
}

fn get(stream: &mut aetherlink_core::tls::ClientTlsStream, path: &str) -> Response {
    http_request(
        stream,
        &format!("GET {path} HTTP/1.1\r\nHost: selmedia.ru\r\n\r\n"),
    )
}

#[test]
fn every_page_is_reachable_with_its_own_metadata() {
    let (port, server) = serve_in_background(1);
    let mut stream = client_tls(port);
    // The site's pages, one keep-alive connection (`Connection: close` only
    // on the last request, so `serve_once` serves this one connection).
    let pages = [
        "/",
        "/services",
        "/cases",
        "/process",
        "/about",
        "/contacts",
        "/privacy",
    ];
    let mut titles = std::collections::HashSet::new();
    for (index, path) in pages.iter().enumerate() {
        let last = index + 1 == pages.len();
        let response = http_request(
            &mut stream,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: selmedia.ru\r\nConnection: {}\r\n\r\n",
                if last { "close" } else { "keep-alive" }
            ),
        );
        assert_eq!(response.status(), 200, "{path}: {}", response.head);
        assert!(
            response
                .header("content-type")
                .unwrap_or_default()
                .contains("text/html"),
            "{path}: content type"
        );
        assert!(response.header("date").is_some(), "{path}: no Date");
        let body = response.text();
        assert!(body.contains("<title>"), "{path}: no title");
        assert!(
            body.contains("name=\"description\""),
            "{path}: no description"
        );
        let title = body
            .split("<title>")
            .nth(1)
            .and_then(|rest| rest.split("</title>").next())
            .unwrap_or_default()
            .to_string();
        assert!(titles.insert(title), "duplicate <title> across pages");
    }
    drop(stream);
    assert_eq!(server.join().expect("server thread"), vec![Path::Static]);
}

#[test]
fn home_is_served_exactly_like_the_file_except_metadata() {
    let (port, server) = serve_in_background(1);
    let mut stream = client_tls(port);
    let response = http_request(
        &mut stream,
        "GET / HTTP/1.1\r\nHost: selmedia.ru\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(response.status(), 200);
    let body = response.text();
    // The served page is the file plus nothing but its own metadata: exactly
    // one title/description, and the rest of the markup untouched.
    assert_eq!(body.matches("<title>").count(), 1, "duplicate title");
    assert_eq!(
        body.matches("name=\"description\"").count(),
        1,
        "duplicate description"
    );
    assert!(body.contains("СелМедиа"));
    assert!(body.contains("/style.css"), "stylesheet link lost");
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn assets_are_typed_and_real_404s_are_not_soft() {
    let (port, server) = serve_in_background(1);
    let mut stream = client_tls(port);

    let css = get(&mut stream, "/style.css");
    assert_eq!(css.status(), 200);
    assert_eq!(
        css.header("content-type").as_deref(),
        Some("text/css; charset=utf-8")
    );
    assert!(css.text().contains("--acc"));

    let robots = get(&mut stream, "/robots.txt");
    assert_eq!(robots.status(), 200);
    assert_eq!(
        robots.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert!(robots.text().contains("Sitemap:"));

    let sitemap = get(&mut stream, "/sitemap.xml");
    assert_eq!(sitemap.status(), 200);
    assert_eq!(
        sitemap.header("content-type").as_deref(),
        Some("application/xml; charset=utf-8")
    );

    let icon = get(&mut stream, "/favicon.ico");
    assert_eq!(icon.status(), 200);
    assert_eq!(
        icon.header("content-type").as_deref(),
        Some("image/vnd.microsoft.icon")
    );

    // A miss must not return the home page with `200` (soft-404).
    let miss = get(&mut stream, "/nope");
    assert_eq!(miss.status(), 404, "{}", miss.head);
    assert!(miss.body.len() < 4096, "404 body is the home page");
    assert!(miss.text().contains("Такой страницы нет"));

    // Traversal never leaves the root.
    let escape = get(&mut stream, "/../../etc/passwd");
    assert!(
        matches!(escape.status(), 403 | 404),
        "traversal answered {}",
        escape.status()
    );
    assert!(!escape.text().contains("root:"));

    // The 404 template is a template, not a page.
    assert_eq!(get(&mut stream, "/404").status(), 404);

    close_connection(&mut stream);
    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn head_has_no_body_and_writes_are_refused() {
    // Two connections: one `HEAD`, one write (each closes after its request).
    let (port, server) = serve_in_background(2);
    let mut stream = client_tls(port);

    let head = http_request(
        &mut stream,
        "HEAD /services HTTP/1.1\r\nHost: selmedia.ru\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(head.status(), 200);
    // `HEAD` advertises the length of the body it would have sent.
    assert!(head
        .header("content-length")
        .and_then(|len| len.parse::<usize>().ok())
        .is_some_and(|len| len > 0));
    assert!(head.body.is_empty(), "HEAD returned a body");

    // A write gets `405` (not an error page with `200`, not a proxy error).
    let mut stream = client_tls(port);
    let post = http_request(
        &mut stream,
        "POST / HTTP/1.1\r\nHost: selmedia.ru\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(post.status(), 405);
    assert_eq!(post.header("allow").as_deref(), Some("GET, HEAD, OPTIONS"));

    drop(stream);
    assert_eq!(
        server.join().expect("server thread"),
        vec![Path::Static, Path::Static]
    );
}

#[test]
fn validators_and_keep_alive_work() {
    let (port, server) = serve_in_background(1);
    let mut stream = client_tls(port);

    let first = get(&mut stream, "/style.css");
    assert_eq!(first.status(), 200);
    let etag = first.header("etag").expect("etag");
    assert!(first.header("last-modified").is_some(), "no Last-Modified");
    assert!(
        first.header("connection").as_deref() == Some("keep-alive"),
        "connection not reused: {}",
        first.head
    );

    let second = http_request(
        &mut stream,
        &format!("GET /style.css HTTP/1.1\r\nHost: selmedia.ru\r\nIf-None-Match: {etag}\r\n\r\n"),
    );
    assert_eq!(second.status(), 304, "{}", second.head);
    assert!(second.body.is_empty());
    // A 304 carries no representation headers, exactly like nginx.
    assert!(second.header("content-type").is_none());

    // HTTP/1.0 without keep-alive closes after one response. Sent last: it is
    // the request that ends the connection, so this is one `serve_once`.
    let closing = http_request(&mut stream, "GET / HTTP/1.0\r\nHost: selmedia.ru\r\n\r\n");
    assert_eq!(closing.status(), 200);
    assert_eq!(closing.header("connection").as_deref(), Some("close"));

    drop(stream);
    server.join().expect("server thread");
}

#[test]
fn nothing_in_the_site_mentions_the_tunnel() {
    // G2: the whole served tree, not just one page. Read the files directly:
    // this is a content assertion, not a transport one.
    let root = fixture_dir();
    let mut checked = 0usize;
    for entry in std::fs::read_dir(&root).expect("read fixture dir") {
        let path = entry.expect("entry").path();
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_string();
        let text_file = matches!(
            extension.as_str(),
            "html" | "txt" | "xml" | "css" | "webmanifest" | "svg"
        );
        if !text_file {
            continue;
        }
        let lower = std::fs::read_to_string(&path)
            .expect("read page")
            .to_lowercase();
        for banned in ["tunnel", "proxy", "vpn", "aetherlink"] {
            assert!(
                !lower.contains(banned),
                "{}: banner leak: {banned}",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(checked >= 10, "site is too thin: {checked} files");
}

#[test]
fn missing_site_root_still_fails_at_startup() {
    // Real cert files, so the failure can only be the static root.
    let (cert, key_pem) = test_cert_files();
    let server = aetherlink_server::Server::new(serde_json::json!({
        "listen": "127.0.0.1:0",
        "psk": String::from_utf8_lossy(PSK),
        "local_static_root": "/nonexistent-aether-site",
        "tls_cert": cert.to_str().expect("utf8"),
        "tls_key": key_pem.to_str().expect("utf8"),
    }))
    .expect("config parses");
    let err = server.bind().err().expect("bind must fail");
    assert!(
        err.to_string().contains("static root"),
        "unexpected failure: {err}"
    );
}

#[test]
fn direct_path_allows_probing_the_static_path() {
    // Guard against the test above passing for the wrong reason: the site
    // itself must load cleanly, so a bind failure is about the root only.
    let site = Site::load(fixture_dir(), SiteSettings::default()).expect("site loads");
    assert!(site.root().ends_with("fallback"));
}
