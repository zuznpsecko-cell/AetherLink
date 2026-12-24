//! Blocklist matcher: suffix/exact domain blocking for the server.
//!
//! The client forwards tunneled targets by IP, so the robust server-side
//! choke point is DNS (QNAMEs arrive in plaintext) plus OPEN-time checks
//! for the rare unresolved domain target.

use aetherlink_server::blocklist::Blocklist;

#[test]
fn suffix_blocks_subdomains_but_not_parents_or_lookalikes() {
    let b = Blocklist::from_entries(["doubleclick.net"]);
    assert!(b.is_blocked("doubleclick.net"));
    assert!(b.is_blocked("www.doubleclick.net"));
    assert!(b.is_blocked("a.b.doubleclick.net"));
    assert!(!b.is_blocked("notdoubleclick.net"));
    assert!(!b.is_blocked("doubleclick.net.evil.com"));
    assert!(!b.is_blocked("doubleclick.com"));
}

#[test]
fn matching_is_case_insensitive_and_dot_tolerant() {
    let b = Blocklist::from_entries(["GoogleAds.COM"]);
    assert!(b.is_blocked("googleads.com"));
    assert!(b.is_blocked("GOOGLEADS.COM."));
    assert!(b.is_blocked("x.GoogleAds.Com"));
}

#[test]
fn full_prefix_is_exact_only() {
    let b = Blocklist::from_entries(["full:ads.example.com"]);
    assert!(b.is_blocked("ads.example.com"));
    assert!(!b.is_blocked("www.ads.example.com"));
}

#[test]
fn file_format_skips_comments_blanks_and_normalizes() {
    let text = "# comment\n\ndoubleclick.net\n  .GOOGLEADS.COM.  \nfull:ads.example.com\n";
    let b = Blocklist::parse_list(text);
    assert!(b.is_blocked("www.doubleclick.net"));
    assert!(b.is_blocked("googleads.com"));
    assert!(b.is_blocked("ads.example.com"));
    assert!(!b.is_blocked("www.ads.example.com"));
    assert!(!b.is_blocked("example.org"));
}

/// Real lines of the list `scripts/fetch-blocklist.*` download: a header
/// comment, then ~103k entries, every one of them prefixed with `+.`.
const DOWNLOADED_LIST: &str = "# clash rules in text format, require clash permium 1.15.0+\n\
     +.000webhostapp.com\n\
     +.google-analytics.com\n\
     +.mc.yandex.ru\n";

/// The zones of [`DOWNLOADED_LIST`] match, and nothing around them does.
fn assert_downloaded_list_is_enforced(b: &Blocklist) {
    assert_eq!(b.len(), 3);
    assert!(b.is_blocked("google-analytics.com"));
    assert!(b.is_blocked("www.google-analytics.com"));
    assert!(b.is_blocked("mc.yandex.ru"));
    assert!(b.is_blocked("site.000webhostapp.com"));
    assert!(!b.is_blocked("yandex.ru"));
    assert!(!b.is_blocked("notgoogle-analytics.com"));
}

#[test]
fn clash_plus_prefix_is_a_suffix_rule() {
    // The prefix used to stay in the stored key ("+.google-analytics.com"),
    // so a server with the full list blocked nothing beyond the seed.
    assert_downloaded_list_is_enforced(&Blocklist::parse_list(DOWNLOADED_LIST));
}

/// The fetch script itself, from download to a file the server loads.
#[cfg(target_os = "linux")]
#[test]
fn fetch_script_writes_a_list_the_server_enforces() {
    let dir = std::env::temp_dir().join(format!("aetherlink-blocklist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let upstream = dir.join("category-ads-all.txt");
    std::fs::write(&upstream, DOWNLOADED_LIST).expect("upstream list");
    let out = dir.join("blocklist-ads.txt");
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/fetch-blocklist.sh"
    );

    let run = std::process::Command::new("bash")
        .arg(script)
        .arg(&out)
        .env("BLOCKLIST_URL", format!("file://{}", upstream.display()))
        .output()
        .expect("run fetch-blocklist.sh");
    assert!(
        run.status.success(),
        "fetch-blocklist.sh failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let written = std::fs::read_to_string(&out).expect("fetched list");
    let list = Blocklist::load_file(out.to_str().expect("utf-8 path")).expect("list loads");
    let _ = std::fs::remove_dir_all(&dir);

    // Plain suffixes on disk: servers older than the `+.` support read them too.
    assert!(!written.contains('+'), "{written}");
    assert_downloaded_list_is_enforced(&list);
}

#[test]
fn empty_blocklist_blocks_nothing() {
    let b = Blocklist::default();
    assert!(!b.is_blocked("doubleclick.net"));
    assert!(!b.is_blocked("example.com"));
}

#[test]
fn dns_query_name_extracts_qname() {
    // example.com A query, txid 0x1234.
    let q = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    assert_eq!(
        aetherlink_server::blocklist::dns_query_name(&q),
        Some("example.com".to_string())
    );
    assert_eq!(aetherlink_server::blocklist::dns_query_name(&[]), None);
    assert_eq!(
        aetherlink_server::blocklist::dns_query_name(&[0u8; 5]),
        None
    );
}
