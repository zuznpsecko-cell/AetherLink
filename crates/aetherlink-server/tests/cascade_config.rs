//! P2: opt-in config must never silently enable an unimplemented data path.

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
fn opt_in_cannot_serve_as_direct_only_before_bridge_is_ready() {
    let mut d = doc();
    d["server"]["cascade"] = cascade();
    let server = aetherlink_server::Server::new(d).expect("valid config");
    // Never quietly fall back to A's direct egress while A-B is incomplete.
    assert!(server.bind().is_err());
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
        ("cascade", json!({"mode": "ru_direct_other_upstream", "upstream": cascade()["upstream"], "typo": true})),
        ("cascade", json!({"mode": "ru_direct_other_upstream", "upstream": cascade()["upstream"], "direct_cidrs": ["10.0.0.0/33"]})),
        ("cascade", json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "0.0.0.0:443", "outer_sni": "localhost", "psk": OUTBOUND_PSK}})),
        ("cascade", json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "127.0.0.1:443", "outer_sni": "localhost", "psk": OUTBOUND_PSK}})),
        ("cascade", json!({"mode": "ru_direct_other_upstream", "upstream": {"server_addr": "b.example:443", "outer_sni": "b.example", "psk": OUTBOUND_PSK, "ca_pem": "bad"}})),
    ] {
        let mut d = doc();
        d["server"][path] = bad;
        assert!(ServerConfig::parse(&d).is_err(), "must reject {d}");
    }
}
