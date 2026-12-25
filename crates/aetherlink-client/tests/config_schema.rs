//! TDD RED: golden example configs validate against the real schemas.
//!
//! `configs/*.example.yaml` are the user-facing contract (§8): they must
//! parse through the same code the hosts use, nested shape included.

#[test]
fn client_example_parses() {
    // Given: shipped client example. Its PSK is the public placeholder,
    // which the parser now refuses -- swap in a test secret to validate
    // the rest of the shipped shape.
    let raw = std::fs::read_to_string("../../configs/client.example.yaml")
        .expect("example")
        .replace("change-me-high-entropy", "test-psk-32-bytes-long-exactly!!");
    let doc: serde_json::Value = serde_yaml::from_str(&raw).expect("yaml");
    // When: validated → Then: accepted with tunnel DNS and example server.
    let cfg = aetherlink_client::config::ClientConfig::parse(&doc).expect("valid");
    assert_eq!(cfg.dns_mode, "tunnel");
    assert!(cfg.server_addr.contains("server.example.com"));
    assert!(!cfg.psk.is_empty());
}

/// Characterization guard for the Windows GUI multi-endpoint document: the
/// list is host-only state, and the core must keep reading the mirrored
/// active server from `server_addr`/`outer_sni`/`psk`.
#[test]
fn gui_endpoint_list_is_ignored_by_core() {
    let doc: serde_json::Value = serde_json::json!({
        "client": {
            "active_endpoint": "backup",
            "endpoints": [
                {"name": "home", "server_addr": "home.example.com:443", "psk": "psk-home-0123456789"},
                {"name": "backup", "server_addr": "backup.example.com:8443", "psk": "psk-backup-0123456789"}
            ],
            "server_addr": "backup.example.com:8443",
            "outer_sni": "backup.example.com",
            "psk": "psk-backup-0123456789"
        }
    });
    let cfg = aetherlink_client::config::ClientConfig::parse(&doc).expect("valid");
    assert_eq!(cfg.server_addr, "backup.example.com:8443");
    assert_eq!(cfg.outer_sni, "backup.example.com");
    assert_eq!(cfg.psk, "psk-backup-0123456789");
}

#[test]
fn nested_file_inherits_root_routing_and_tunnel() {
    // Given: example layout (client: section + root-level sections)
    let doc: serde_json::Value = serde_json::json!({
        "client": {"server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!"},
        "full_tunnel": {"mtu": 1350},
        "routing": {"rules": [
            {"name": "up1", "action": "direct", "priority": 40, "when": {"ip": "1.1.1.1"}}
        ]}
    });
    // When: validated -> Then: root sections apply (not silently dropped).
    let cfg = aetherlink_client::config::ClientConfig::parse(&doc).expect("valid");
    assert_eq!(cfg.mtu, 1350);
    assert!(cfg.rules.rules().iter().any(|r| r.name == "up1"));
}

#[test]
fn reuse_adapter_is_opt_in() {
    let parse = |full: serde_json::Value| {
        aetherlink_client::config::ClientConfig::parse(&serde_json::json!({
            "client": {"server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!"},
            "full_tunnel": full
        }))
        .expect("valid")
    };
    // Given: no key -> off (the default: adapter deleted as before).
    assert!(!parse(serde_json::json!({})).reuse_adapter);
    // ...explicit false stays off...
    assert!(!parse(serde_json::json!({"reuse_adapter": false})).reuse_adapter);
    // ...and true is the only way to keep the adapter across sessions.
    assert!(parse(serde_json::json!({"reuse_adapter": true})).reuse_adapter);
}

#[test]
fn routing_presets_are_validated_by_name() {
    let parse = |presets: serde_json::Value| {
        aetherlink_client::config::ClientConfig::parse(&serde_json::json!({
            "client": {"server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!"},
            "routing": {"presets": presets}
        }))
    };
    // Given: no presets -> off; `ru` -> on.
    assert!(!parse(serde_json::json!([])).expect("empty").ru_preset);
    assert!(parse(serde_json::json!(["ru"])).expect("ru").ru_preset);
    // Unknown or non-string presets fail closed at the boundary.
    let err = parse(serde_json::json!(["xx"])).expect_err("unknown preset");
    assert!(err.to_string().contains("unknown routing preset"), "{err}");
    assert!(parse(serde_json::json!([7])).is_err());
    assert!(parse(serde_json::json!("ru")).is_err());
}

/// The PSK is the only secret behind auth and the session keys: anything
/// under `MIN_PSK_LEN` bytes is refused at parse time. Length is measured in
/// bytes (what HMAC/HKDF consume), not characters.
#[test]
fn short_psk_is_rejected_in_bytes() {
    let parse = |psk: &str| {
        aetherlink_client::config::ClientConfig::parse(&serde_json::json!({
            "client": {"server_addr": "example.com:443", "psk": psk}
        }))
    };
    let min = aetherlink_crypto::MIN_PSK_LEN;
    // Given: one byte short -> rejected without echoing the secret.
    let short = "k".repeat(min - 1);
    let err = parse(&short).expect_err("short psk must be rejected");
    assert!(err.to_string().contains("psk too short"), "{err}");
    assert!(
        !err.to_string().contains(&short),
        "error must not echo the psk"
    );
    // Exactly the minimum is accepted.
    parse(&"k".repeat(min)).expect("minimum-length psk");
    // Two-byte UTF-8 characters count as two bytes each.
    parse(&"ж".repeat(min / 2)).expect("16 bytes of Cyrillic");
    assert!(parse(&"ж".repeat(min / 2 - 1)).is_err());
}

#[test]
fn unknown_client_keys_are_refused() {
    use aetherlink_client::config::ClientConfig;
    fn doc(raw: &str) -> serde_json::Value {
        serde_yaml::from_str(raw).expect("yaml")
    }
    // Given: a typo'd protective flag and a key in the wrong section
    for raw in [
        "client:\n  server_addr: 127.0.0.1:443\n  psk: test-psk-32-bytes-long-exactly!!\n  kill_swich: true\n",
        "client:\n  server_addr: 127.0.0.1:443\n  psk: test-psk-32-bytes-long-exactly!!\n  mtu: 9000\n",
        "clien:\n  server_addr: 127.0.0.1:443\n  psk: test-psk-32-bytes-long-exactly!!\n",
    ] {
        // When: parsed
        let result = ClientConfig::parse(&doc(raw));
        // Then: refused, naming the mistake, instead of silently ignored
        assert!(result.is_err(), "must refuse typo config: {raw:?}");
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("unknown"), "error must say unknown: {msg}");
    }
}

#[test]
fn unimplemented_full_tunnel_options_are_refused_not_ignored() {
    use aetherlink_client::config::ClientConfig;
    fn doc(raw: &str) -> serde_json::Value {
        serde_yaml::from_str(raw).expect("yaml")
    }
    // Given: options the core reads from the file but cannot honour in v1.5
    for (extra, needle) in [
        ("full_tunnel:\n    kill_switch: true\n", "kill_switch"),
        (
            "full_tunnel:\n    restore_on_exit: false\n",
            "restore_on_exit",
        ),
        ("full_tunnel:\n    enabled: false\n", "enabled"),
        ("full_tunnel:\n    dns_mode: leak\n", "dns_mode"),
        ("full_tunnel:\n    dns_mode: tunnel\n    mtu: 500\n", "mtu"),
        (
            "full_tunnel:\n    dns_mode: tunnel\n    mtu: 65535\n",
            "mtu",
        ),
    ] {
        let raw = format!(
            "client:\n  server_addr: 127.0.0.1:443\n  psk: test-psk-32-bytes-long-exactly!!\n  {extra}"
        );
        // When: parsed
        let result = ClientConfig::parse(&doc(&raw));
        // Then: refused loudly (the user believes the protection exists)
        assert!(result.is_err(), "must refuse: {raw:?}");
        assert!(
            format!("{}", result.unwrap_err()).contains(needle),
            "error must mention {needle}"
        );
    }
}

#[test]
fn placeholder_psk_is_refused() {
    use aetherlink_client::config::ClientConfig;
    fn doc(raw: &str) -> serde_json::Value {
        serde_yaml::from_str(raw).expect("yaml")
    }
    // Given: the shipped example secret, verbatim (passes the length floor)
    for psk in [
        "change-me-high-entropy",
        "CHANGE-ME-HIGH-ENTROPY",
        "replace-with-a-real-psk-32-bytes!",
    ] {
        let raw = format!("client:\n  server_addr: 127.0.0.1:443\n  psk: {psk}\n");
        // When: parsed
        let result = ClientConfig::parse(&doc(&raw));
        // Then: refused -- a public secret must never start a tunnel
        assert!(result.is_err(), "must refuse placeholder: {psk}");
    }
}

#[test]
fn routing_default_action_is_honoured() {
    use aetherlink_client::config::ClientConfig;
    use aetherlink_client::routing::Action;
    fn doc(raw: &str) -> serde_json::Value {
        serde_yaml::from_str(raw).expect("yaml")
    }
    // Given: GUI-written default_action=direct (was silently ignored)
    let raw = "client:\n  server_addr: 127.0.0.1:443\n  psk: test-psk-32-bytes-long-exactly!!\n  routing:\n    default_action: direct\n";
    // When: parsed
    let cfg = ClientConfig::parse(&doc(raw)).expect("parses");
    // Then: the ruleset carries it
    assert_eq!(cfg.rules.default_action, Action::Direct);
}

#[test]
fn config_debug_never_prints_secrets() {
    use aetherlink_client::config::ClientConfig;
    fn doc(raw: &str) -> serde_json::Value {
        serde_yaml::from_str(raw).expect("yaml")
    }
    // Given: a config with PSK and hotspot password
    let raw = "client:\n  server_addr: 127.0.0.1:443\n  psk: test-psk-32-bytes-long-exactly!!\n  hotspot:\n    enabled: true\n    ssid: test-net\n    password: hotspot-secret-42\n";
    let cfg = ClientConfig::parse(&doc(raw)).expect("parses");
    // When: Debug-formatted (any log line, any bug report paste)
    let dbg = format!("{cfg:?}");
    // Then: no secret in the output
    assert!(
        !dbg.contains("test-psk-32-bytes"),
        "PSK leaked into Debug: {dbg}"
    );
    assert!(
        !dbg.contains("hotspot-secret"),
        "hotspot password leaked: {dbg}"
    );
    assert!(dbg.contains("***"));
}

/// `hotspot` section: off by default, validated only while enabled, and
/// inherited from the root like `full_tunnel`/`routing` in nested files.
#[test]
fn hotspot_section_parses_and_validates() {
    use aetherlink_client::config::ClientConfig;
    let base = serde_json::json!({
        "server_addr": "example.com:443",
        "psk": "test-psk-32-bytes-long-exactly!!",
    });
    let parse = |hotspot: serde_json::Value| {
        let mut doc = base.clone();
        doc["hotspot"] = hotspot;
        ClientConfig::parse(&doc)
    };
    // Absent section: default off, no password required.
    let cfg = ClientConfig::parse(&base).expect("no hotspot section");
    assert!(!cfg.hotspot.enabled);
    assert_eq!(cfg.hotspot.ssid, "AetherLink");
    assert_eq!(cfg.hotspot.password, "");
    assert_eq!(cfg.hotspot.iface, "");

    // Enabled with a valid PSK parses.
    let cfg = parse(serde_json::json!({
        "enabled": true, "ssid": "Cafe", "password": "coffee123"
    }))
    .expect("valid hotspot");
    assert!(cfg.hotspot.enabled);
    assert_eq!(cfg.hotspot.ssid, "Cafe");
    assert_eq!(cfg.hotspot.password, "coffee123");

    // Disabled ignores a missing password.
    parse(serde_json::json!({"enabled": false, "ssid": "x"})).expect("disabled");

    // Enabled requires an 8..=63 character password.
    let err = parse(serde_json::json!({"enabled": true, "ssid": "Cafe", "password": "short"}))
        .expect_err("short password");
    assert!(err.to_string().contains("hotspot.password"), "{err}");

    // SSID bounds apply only while enabled.
    let err = parse(serde_json::json!({"enabled": true, "ssid": "", "password": "coffee123"}))
        .expect_err("empty ssid");
    assert!(err.to_string().contains("hotspot.ssid"), "{err}");
    parse(serde_json::json!({"enabled": false, "ssid": ""})).expect("empty ssid while off");

    // `enabled` must be a boolean, not a string.
    let err = parse(serde_json::json!({"enabled": "yes"})).expect_err("string flag");
    assert!(err.to_string().contains("hotspot.enabled"), "{err}");

    // Nested files inherit the root section (same as full_tunnel/routing).
    let doc = serde_json::json!({
        "client": {"server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!"},
        "hotspot": {"enabled": true, "ssid": "Root", "password": "rootpass1"}
    });
    let cfg = ClientConfig::parse(&doc).expect("root hotspot");
    assert!(cfg.hotspot.enabled);
    assert_eq!(cfg.hotspot.ssid, "Root");
}
