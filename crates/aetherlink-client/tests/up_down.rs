//! TDD RED: full client `up` over a fake platform (Phase C).
//!
//! No privileges needed: the fake backend records every mutation, so tests
//! prove ordering (pin → default → DNS), rollback-on-error, idempotency and
//! crash-recovery file handling at the policy level. Real ioctls stay behind
//! the `Platform` trait for the platform task.

use aetherlink_client::cleanup;
use aetherlink_client::config::ClientConfig;
use aetherlink_client::lifecycle;
use aetherlink_client::platform::{FakePlatform, Step};

fn test_config() -> ClientConfig {
    ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443",
        "psk": "test-psk-32-bytes-long-exactly!!",
        "dns_mode": "tunnel",
    }))
    .expect("test config")
}

fn temp_state(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("aether-{name}-state.json"))
}

#[test]
fn up_without_privilege_fails_without_traces() {
    // Given: platform whose TUN open fails (no privileges)
    let path = temp_state("no-privs");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::no_privilege(path.clone());
    // When: bringing up
    // Then: clean Err, routing/DNS tables untouched, no state file left
    assert!(lifecycle::up(&mut plat, &test_config()).is_err());
    assert_eq!(
        plat.routes().get("default").map(String::as_str),
        Some("192.168.1.1")
    );
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    assert!(!path.exists(), "failed up must leave no snapshot behind");
}

#[test]
fn down_after_failed_up_is_safe() {
    // Given: failed up (no privileges)
    let mut plat = FakePlatform::no_privilege(temp_state("down-safe"));
    assert!(lifecycle::up(&mut plat, &test_config()).is_err());
    // When: tearing down → Then: safe no-op Ok.
    lifecycle::down(&mut plat).expect("down after failed up");
    assert!(!plat.tun_exists());
}

#[test]
fn repeated_up_is_noop_when_up() {
    // Given: working platform, client already up
    let _ = std::fs::remove_file(temp_state("repeat"));
    let mut plat = FakePlatform::working(temp_state("repeat"));
    let mut client = aetherlink_client::Client::new_config(test_config());
    client.up_on(&mut plat).expect("first up");
    let calls = plat.applied_count();
    // When: bringing up again → Then: Ok, no duplicate changes applied.
    client.up_on(&mut plat).expect("second up");
    assert_eq!(plat.applied_count(), calls);
    assert!(client.is_up());
}

#[test]
fn rollback_restores_on_midway_failure() {
    // Given: platform failing exactly at the default-route step
    let mut plat = FakePlatform::failing_at(Step::DefaultViaTun, temp_state("rollback"));
    // When: bringing up → Then: Err, tables back to pre-up, no state file.
    assert!(lifecycle::up(&mut plat, &test_config()).is_err());
    assert_eq!(
        plat.routes().get("default").map(String::as_str),
        Some("192.168.1.1")
    );
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    assert!(!plat.tun_exists());
    assert!(!temp_state("rollback").exists());
}

#[test]
fn server_ip_pinned_via_previous_gateway() {
    // Given: working platform, server name resolving to a fixed IP
    let _ = std::fs::remove_file(temp_state("pin"));
    let mut plat = FakePlatform::working(temp_state("pin"));
    // When: up succeeds
    lifecycle::up(&mut plat, &test_config()).expect("up");
    // Then: pin route for the resolved server IP via the old gateway,
    // installed BEFORE the default switch (ordering proved by the log).
    let log = plat.call_log();
    let pin = log
        .iter()
        .position(|c| c.starts_with("apply:pin_route"))
        .expect("pin logged");
    let def = log
        .iter()
        .position(|c| c == "apply:default_via_tun")
        .expect("default logged");
    assert!(pin < def, "pin must precede default switch");
    assert!(plat.has_pinned("93.184.216.34"), "server IP pinned");
}

#[test]
fn dns_forced_to_virtual_resolver_on_up() {
    // Given: working platform
    let _ = std::fs::remove_file(temp_state("dns"));
    let mut plat = FakePlatform::working(temp_state("dns"));
    // When: up succeeds → Then: system DNS is the virtual resolver only.
    lifecycle::up(&mut plat, &test_config()).expect("up");
    assert_eq!(plat.dns(), &vec!["10.255.0.1".to_string()]);
}

#[test]
fn successful_up_writes_snapshot_down_removes_it() {
    // Given: working platform
    let path = temp_state("snap");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path.clone());
    // When: up → Then: state file holds pre-up snapshot + applied log.
    lifecycle::up(&mut plat, &test_config()).expect("up");
    assert!(path.exists());
    let state = aetherlink_netstack::tun::UpState::load(&path).expect("load state");
    assert_eq!(state.snapshot.dns_servers, vec!["192.168.1.1".to_string()]);
    assert!(
        !state.applied.is_empty(),
        "applied log must record mutations"
    );
    // When: down → Then: snapshot consumed, device gone.
    lifecycle::down(&mut plat).expect("down");
    assert!(!plat.tun_exists());
}

#[test]
fn cleanup_consumes_state_file_idempotently() {
    // Given: a leftover snapshot file (simulated crash mid-up)
    let path = temp_state("crash");
    let snap = aetherlink_netstack::tun::Snapshot {
        routes: vec![],
        dns_servers: vec!["192.168.1.1".to_string()],
        dns_via_dhcp: false,
    };
    snap.save(&path).expect("save");
    // When: force cleanup twice → Then: both Ok, file consumed.
    cleanup::force_cleanup_from(&path).expect("first cleanup");
    assert!(!path.exists());
    cleanup::force_cleanup_from(&path).expect("second cleanup");
}

#[test]
fn cleanup_replays_empty_applied_log() {
    // Given: crash state with no applied mutations (fresh RealPlatform,
    // no netsh calls possible — replay must be a silent no-op).
    let path = temp_state("crash-empty");
    let state = aetherlink_netstack::tun::UpState {
        snapshot: aetherlink_netstack::tun::Snapshot {
            routes: vec![],
            dns_servers: vec!["192.168.1.1".to_string()],
            dns_via_dhcp: false,
        },
        applied: vec![],
        dns_iface: String::new(),
        tun_ifindex: None,
    };
    state.save(&path).expect("save");
    // When: force cleanup → Then: Ok, file consumed.
    cleanup::force_cleanup_from(&path).expect("cleanup");
    assert!(!path.exists());
}

#[test]
fn resolve_happens_before_any_mutation() {
    // Given: platform failing DNS resolution itself
    let mut plat = FakePlatform::failing_at(Step::Resolve, temp_state("resolve"));
    // When: up → Then: Err before a single mutation was attempted.
    assert!(lifecycle::up(&mut plat, &test_config()).is_err());
    assert!(plat.call_log().iter().all(|c| !c.starts_with("apply:")));
}

#[test]
fn custom_ip_rule_installed_direct() {
    // Given: config with an ip direct-rule
    let _ = std::fs::remove_file(temp_state("rules"));
    let mut plat = FakePlatform::working(temp_state("rules"));
    let cfg = ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443",
        "psk": "test-psk-32-bytes-long-exactly!!",
        "dns_mode": "tunnel",
        "routing": { "rules": [
            {"name": "one", "action": "direct", "priority": 40,
             "when": {"ip": "198.51.100.10"}}
        ]},
    }))
    .expect("cfg");
    // When: up → Then: direct route via the old gateway.
    lifecycle::up(&mut plat, &cfg).expect("up");
    assert_eq!(
        plat.routes().get("198.51.100.10").map(String::as_str),
        Some("192.168.1.1")
    );
}

#[test]
fn up_refuses_when_state_file_exists() {
    // Given: leftover state file from a previous (maybe crashed) up
    let path = temp_state("double-up");
    std::fs::write(&path, "{}").expect("plant state");
    let mut plat = FakePlatform::working(path.clone());
    // When: up → Then: Err before any mutation, file left for cleanup.
    assert!(lifecycle::up(&mut plat, &test_config()).is_err());
    assert_eq!(plat.applied_count(), 0);
    assert!(path.exists(), "guard must not consume foreign state");
    std::fs::remove_file(&path).ok();
}

#[test]
fn up_self_heals_stale_tunnel_dns() {
    // Given: snapshot DNS already pointing at the virtual resolver and no
    // state file (the previous teardown died before persisting).
    let path = temp_state("stale-dns");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path.clone()).with_dns(vec!["10.255.0.1".to_string()]);
    // When: up → Then: DNS goes back to DHCP first, then up proceeds.
    lifecycle::up(&mut plat, &test_config()).expect("up after self-heal");
    assert!(
        plat.call_log()
            .iter()
            .any(|c| c.starts_with("apply:dns_dhcp")),
        "self-heal must reset the adapter DNS, log: {:?}",
        plat.call_log()
    );
    // The snapshot persisted for rollback holds the real resolver, not ours
    // (up itself ends with DNS forced back to the tunnel by design).
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("state")).expect("json");
    assert_eq!(state["snapshot"]["dns_servers"][0], "192.168.1.1");
    assert_eq!(plat.dns(), &vec!["10.255.0.1".to_string()]);
    std::fs::remove_file(&path).ok();
}

#[test]
fn cleanup_without_state_heals_stale_tunnel_dns() {
    // Given: no state file to replay, but the adapter still points at us.
    let path = temp_state("heal-no-state");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path).with_dns(vec!["10.255.0.1".to_string()]);
    // When/Then: cleanup's missing-state path repairs the resolver...
    assert!(cleanup::heal_stale_dns(&mut plat));
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    // ...and a second pass is a no-op (idempotent by contract).
    assert!(!cleanup::heal_stale_dns(&mut plat));
}

#[test]
fn client_status_reflects_lifecycle() {
    // Given: fresh client
    let mut client = aetherlink_client::Client::new_config(test_config());
    let v: serde_json::Value =
        serde_json::from_str(&client.status().expect("status")).expect("json");
    assert_eq!(v["up"], false);
    // When: up on a working platform → Then: status flips.
    let _ = std::fs::remove_file(temp_state("status"));
    let mut plat = FakePlatform::working(temp_state("status"));
    client.up_on(&mut plat).expect("up");
    let v: serde_json::Value =
        serde_json::from_str(&client.status().expect("status")).expect("json");
    assert_eq!(v["up"], true);
    assert_eq!(v["dns_mode"], "tunnel");
}

#[test]
fn ipv6_block_is_journalled_before_tun_and_rolled_back_on_failure() {
    use aetherlink_netstack::tun::AppliedChange;
    let path = temp_state("ipv6-block");
    let _ = std::fs::remove_file(&path);
    let mut platform = FakePlatform::working(path.clone());
    lifecycle::up(&mut platform, &test_config()).expect("up");
    let state = aetherlink_netstack::tun::UpState::load(&path).expect("state");
    assert_eq!(state.applied.first(), Some(&AppliedChange::Ipv6Block));
    let block = platform
        .call_log()
        .iter()
        .position(|s| s == "apply:block_ipv6")
        .unwrap();
    let tun = platform
        .call_log()
        .iter()
        .position(|s| s.starts_with("apply:tun_up"))
        .unwrap();
    assert!(block < tun);
    lifecycle::down(&mut platform).expect("down");
    assert!(!path.exists());

    let mut failing = FakePlatform::failing_at(Step::Ipv6Block, path.clone());
    assert!(lifecycle::up(&mut failing, &test_config()).is_err());
    assert!(!failing.tun_exists());
    assert!(!path.exists());
}

#[test]
fn ipv6_block_is_joined_before_the_default_route() {
    let path = temp_state("ipv6-wait");
    let _ = std::fs::remove_file(&path);
    let mut platform = FakePlatform::working(path.clone());
    lifecycle::up(&mut platform, &test_config()).expect("up");
    let log = platform.call_log();
    let wait = log
        .iter()
        .position(|s| s == "wait:block_ipv6")
        .expect("wait recorded");
    let default = log
        .iter()
        .position(|s| s == "apply:default_via_tun")
        .unwrap();
    assert!(wait < default, "{log:?}");
    lifecycle::down(&mut platform).expect("down");
    assert!(!path.exists());

    // A failed join must roll back everything, including the TUN.
    let mut failing = FakePlatform::failing_at(Step::Ipv6Wait, path.clone());
    assert!(lifecycle::up(&mut failing, &test_config()).is_err());
    assert!(!failing.tun_exists());
    assert!(!path.exists());
}

#[test]
fn tunnel_ip_rule_never_becomes_direct_route() {
    let path = temp_state("tunnel-not-direct");
    let _ = std::fs::remove_file(&path);
    let mut platform = FakePlatform::working(path.clone());
    let cfg = ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!",
        "routing": {"rules": [
            {"name":"safe", "action":"tunnel", "when":{"ip":"203.0.113.4"}}
        ]}
    }))
    .unwrap();
    lifecycle::up(&mut platform, &cfg).expect("up");
    assert!(!platform.routes().contains_key("203.0.113.4"));
    lifecycle::down(&mut platform).unwrap();
}

#[test]
fn conflicting_tunnel_and_direct_rules_fail_before_mutation() {
    let path = temp_state("overlapping-policy");
    let _ = std::fs::remove_file(&path);
    let mut platform = FakePlatform::working(path.clone());
    let cfg = ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!",
        "routing": {"rules": [
            {"name":"direct", "action":"direct", "priority":10, "when":{"cidr":"203.0.113.0/24"}},
            {"name":"tunnel", "action":"tunnel", "priority":100, "when":{"ip":"203.0.113.4"}}
        ]}
    }))
    .unwrap();
    assert!(lifecycle::up(&mut platform, &cfg).is_err());
    assert_eq!(platform.applied_count(), 0);
    assert!(!path.exists());
}

#[test]
fn lan_bypass_disabled_removes_builtins_and_refuses_existing_lan_route() {
    use aetherlink_client::routing::Action;
    let path = temp_state("lan-disabled");
    let _ = std::fs::remove_file(&path);
    let cfg = ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443", "psk": "test-psk-32-bytes-long-exactly!!",
        "full_tunnel": {"include_private_lan_direct": false}
    }))
    .unwrap();
    assert_eq!(cfg.rules.match_action("192.168.1.4"), Action::Tunnel);
    assert!(cfg.rules.rules().is_empty());
    let mut platform =
        FakePlatform::working(path.clone()).with_route("192.168.1.0/24", "192.168.1.5");
    assert!(lifecycle::up(&mut platform, &cfg).is_err());
    assert_eq!(platform.applied_count(), 0);
    assert!(!path.exists());
}

#[test]
fn ipv6_recovery_state_survives_restore_failure() {
    use aetherlink_client::cleanup::{force_cleanup_for_with, HostKind};
    use aetherlink_netstack::tun::{AppliedChange, Snapshot, UpState};
    let path = temp_state("ipv6-cleanup-failure");
    let _ = std::fs::remove_file(&path);
    UpState {
        snapshot: Snapshot {
            routes: vec![],
            dns_servers: vec![],
            dns_via_dhcp: false,
        },
        applied: vec![AppliedChange::Ipv6Block],
        dns_iface: String::new(),
        tun_ifindex: None,
    }
    .save(&path)
    .unwrap();
    let mut platform = FakePlatform::failing_at(Step::Restore, path.clone());
    assert!(force_cleanup_for_with(HostKind::Desktop, &mut platform, &path).is_err());
    assert!(path.exists());
    std::fs::remove_file(path).unwrap();
}

fn hotspot_config() -> ClientConfig {
    ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443",
        "psk": "test-psk-32-bytes-long-exactly!!",
        "dns_mode": "tunnel",
        "hotspot": {"enabled": true, "ssid": "TestAP", "password": "password123"},
    }))
    .expect("hotspot config")
}

#[test]
fn hotspot_starts_last_and_stops_on_down() {
    use aetherlink_netstack::tun::AppliedChange;
    // Given: working platform, hotspot enabled
    let path = temp_state("hotspot");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path.clone());
    // When: up succeeds
    lifecycle::up(&mut plat, &hotspot_config()).expect("up");
    // Then: hotspot after DNS, journaled as the last change.
    let log = plat.call_log();
    let dns = log
        .iter()
        .position(|c| c.starts_with("apply:force_dns"))
        .expect("dns logged");
    let hs = log
        .iter()
        .position(|c| c == "apply:hotspot_up")
        .expect("hotspot logged");
    assert!(dns < hs, "hotspot must start after DNS");
    let state = aetherlink_netstack::tun::UpState::load(&path).expect("state file");
    assert_eq!(state.applied.last(), Some(&AppliedChange::HotspotUp));
    // When: down → Then: hotspot stops before the restore, state consumed.
    lifecycle::down(&mut plat).expect("down");
    let log = plat.call_log();
    let hs_down = log
        .iter()
        .position(|c| c == "apply:hotspot_down")
        .expect("hotspot down");
    let restore = log.iter().position(|c| c == "restore").expect("restore");
    assert!(hs_down < restore, "hotspot must stop before restore");
    assert!(!path.exists(), "state consumed by down");
}

#[test]
fn failing_at_hotspot_rolls_back_routes_and_dns() {
    // Given: platform failing exactly at the hotspot step
    let path = temp_state("hotspot-fail");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::failing_at(Step::Hotspot, path.clone());
    // When: bringing up → Then: Err, tables back to pre-up, no state file.
    assert!(lifecycle::up(&mut plat, &hotspot_config()).is_err());
    assert_eq!(
        plat.routes().get("default").map(String::as_str),
        Some("192.168.1.1")
    );
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    assert!(!plat.tun_exists());
    assert!(!path.exists(), "rollback must consume the state file");
    // The hotspot never went up, so down records no hotspot stop.
    lifecycle::down(&mut plat).expect("down");
    assert!(
        !plat.call_log().iter().any(|c| c == "apply:hotspot_down"),
        "nothing to stop: {:?}",
        plat.call_log()
    );
}
