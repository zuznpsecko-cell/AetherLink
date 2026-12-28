//! P2: opt-in cascade config, strict validation and lazy startup.

use aetherlink_server::config::ServerConfig;
use serde_json::{json, Value};

const INBOUND_PSK: &str = "this-is-a-test-inbound-secret-123";
const OUTBOUND_PSK: &str = "this-is-a-different-outbound-secret-456";

fn doc() -> Value {
    json!({"server": {
        "listen": "0.0.0.0:443",
        "local_static_root": ".",
        "psk": INBOUND_PSK,
    }})
}

fn cascade() -> Value {
    json!({"mode": "ru_direct_other_upstream", "upstream": {
        "server_addr": "b.example:4443",
        "outer_sni": "b.example",
        "psk": OUTBOUND_PSK,
    }, "direct_cidrs": ["203.0.113.0/24"], "upstream_cidrs": ["198.51.100.0/24"]})
}

#[test]
fn optional_block_does_not_change_old_configs() {
    let parsed = ServerConfig::parse(&doc()).unwrap();
    assert!(parsed.cascade.is_none());
}

#[test]
fn block_is_typed_and_secrets_never_appear_in_debug() {
    let mut doc = doc();
    doc["server"]["cascade"] = cascade();
    let parsed = ServerConfig::parse(&doc).unwrap();
    let cascade = parsed.cascade.as_ref().unwrap();
    assert_eq!(cascade.upstream.server_addr, "b.example:4443");
    assert_eq!(cascade.upstream.outer_sni, "b.example");
    assert_eq!(cascade.overrides.direct_cidrs.len(), 1);
    let debug = format!("{parsed:?}");
    assert!(!debug.contains(OUTBOUND_PSK));
    assert!(!debug.contains(INBOUND_PSK));
}

#[test]
fn valid_cascade_binds_lazily_and_keeps_direct_configs_unchanged() {
    let dir = std::env::temp_dir().join(format!(
        "aetherlink-cascade-config-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, key.cert.pem()).expect("write cert");
    std::fs::write(&key_path, key.key_pair.serialize_pem()).expect("write key");
    let site = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/linux/fallback")
        .canonicalize()
        .expect("fallback site");

    let mut d = doc();
    d["server"]["listen"] = json!("127.0.0.1:0");
    d["server"]["tls_cert"] = json!(cert_path.to_string_lossy());
    d["server"]["tls_key"] = json!(key_path.to_string_lossy());
    d["server"]["local_static_root"] = json!(site.to_string_lossy());
    d["server"]["cascade"] = cascade();
    let server = aetherlink_server::Server::new(d).expect("valid config");
    // Binding must not require B to be reachable: the A->B session is lazy.
    let listener = server.bind().expect("working cascade binds");
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);

    let direct = aetherlink_server::Server::new(doc()).expect("old direct config");
    assert!(direct.config.cascade.is_none());
}

#[test]
fn invalid_or_partial_cascade_fails_closed() {
    let invalid = [
        json!(null),
        json!({}),
        json!({"mode": "direct", "upstream": cascade()["upstream"]}),
        json!({"mode": "ru_direct_other_upstream"}),
        json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "b.example:443"}}),
        json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "b.example:443", "outer_sni": "b.example", "psk": "short"}}),
        json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "b.example:443", "outer_sni": "bad host", "psk": OUTBOUND_PSK}}),
    ];
    for block in invalid {
        let mut d = doc();
        d["server"]["cascade"] = block;
        assert!(ServerConfig::parse(&d).is_err(), "must reject {d}");
    }
}

#[test]
fn rejects_typos_bad_cidrs_bad_ca_and_self_hop() {
    for (path, bad) in [
        (
            "cascade",
            json!({"mode": "ru_direct_other_upstream", "upstream": cascade()["upstream"], "typo": true}),
        ),
        (
            "cascade",
            json!({"mode": "ru_direct_other_upstream", "upstream": cascade()["upstream"], "direct_cidrs": ["10.0.0.0/33"]}),
        ),
        (
            "cascade",
            json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "0.0.0.0:443", "outer_sni": "localhost", "psk": OUTBOUND_PSK}}),
        ),
        (
            "cascade",
            json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "127.0.0.1:443", "outer_sni": "localhost", "psk": OUTBOUND_PSK}}),
        ),
        (
            "cascade",
            json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "b.example:443", "outer_sni": "b.example", "psk": OUTBOUND_PSK, "ca_pem": "bad"}}),
        ),
    ] {
        let mut d = doc();
        d["server"][path] = bad;
        assert!(ServerConfig::parse(&d).is_err(), "must reject {d}");
    }
}

#[test]
fn rejects_self_hop_aliases_ipv6_and_placeholder_outbound_psk() {
    for (listen, upstream) in [
        ("127.0.0.1:443", "localhost:443"),
        ("localhost:443", "127.0.0.1:443"),
        ("[::1]:443", "[::1]:443"),
        ("[::1]:443", "localhost:443"),
        ("0.0.0.0:443", "[::]:443"),
    ] {
        let mut d = doc();
        d["server"]["listen"] = json!(listen);
        d["server"]["cascade"] = json!({
            "mode": "ru_direct_other_upstream",
            "upstream": {
                "server_addr": upstream,
                "outer_sni": "b.example",
                "psk": OUTBOUND_PSK,
            },
        });
        assert!(
            ServerConfig::parse(&d).is_err(),
            "self-hop alias must be rejected: listen={listen} upstream={upstream}"
        );
    }

    let mut placeholder = doc();
    placeholder["server"]["cascade"] = json!({
        "mode": "ru_direct_other_upstream",
        "upstream": {
            "server_addr": "b.example:443",
            "outer_sni": "b.example",
            "psk": "change-me-high-entropy",
        },
    });
    assert!(ServerConfig::parse(&placeholder).is_err());

    let mut ipv6_upstream = doc();
    ipv6_upstream["server"]["listen"] = json!("127.0.0.1:443");
    ipv6_upstream["server"]["cascade"] = json!({
        "mode": "ru_direct_other_upstream",
        "upstream": {
            "server_addr": "[2001:db8::1]:4443",
            "outer_sni": "b.example",
            "psk": OUTBOUND_PSK,
        },
    });
    assert!(ServerConfig::parse(&ipv6_upstream).is_ok());
}
