//! TDD RED: connect-first bring-up (P2).
//!
//! `bring_up` is the seam: it prepares (state check + stale-DNS heal +
//! one resolve), calls the connector, then mutates. No privileges: the fake
//! platform records every call, so these tests prove that a failed connect
//! touches nothing, that the pin uses the winner, and that the heal happens
//! before the resolve without a full snapshot.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aetherlink_client::cleanup;
use aetherlink_client::config::ClientConfig;
use aetherlink_client::lifecycle;
use aetherlink_client::platform::{FakePlatform, Step};
use aetherlink_client::ClientError;

/// Transport marker: records that it was dropped.
struct DropMarker(Arc<AtomicBool>);

impl Drop for DropMarker {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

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
fn connect_failure_leaves_system_untouched() {
    // Given: a working platform and a connector that rejects us
    let path = temp_state("connect-first-fail");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path.clone());
    let called = Arc::new(AtomicBool::new(false));
    let called_in = called.clone();
    // When: bring-up stops at the connector
    let result: std::result::Result<(SocketAddr, DropMarker), ClientError> =
        lifecycle::bring_up(&mut plat, &test_config(), move |_addrs| {
            called_in.store(true, Ordering::SeqCst);
            Err(ClientError::ConfigError("connector rejected".to_string()))
        });
    // Then: the connector ran, but no mutation was attempted and no state
    // file was written.
    assert!(result.is_err());
    assert!(called.load(Ordering::SeqCst));
    assert!(
        plat.call_log().iter().all(|c| !c.starts_with("apply:")),
        "no mutation may run before a successful connect: {:?}",
        plat.call_log()
    );
    assert!(!plat.call_log().iter().any(|c| c == "attempt:Ipv6Block"));
    assert!(!plat.call_log().iter().any(|c| c == "attempt:TunUp"));
    assert!(!path.exists());
}

#[test]
fn connector_receives_the_resolved_ip_and_pin_uses_the_same_ip() {
    // Given: two A records; the connector picks the second
    let path = temp_state("connect-first-pin");
    let _ = std::fs::remove_file(&path);
    let first: IpAddr = "203.0.113.10".parse().expect("ip");
    let second: IpAddr = "203.0.113.11".parse().expect("ip");
    let mut plat = FakePlatform::working(path.clone()).with_resolve(vec![first, second]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_in = seen.clone();
    // When: the connector chooses the second address
    let (addr, _marker) = lifecycle::bring_up(&mut plat, &test_config(), move |addrs| {
        *seen_in.lock().expect("seen") = addrs.to_vec();
        Ok((addrs[1], DropMarker(Arc::new(AtomicBool::new(false)))))
    })
    .expect("bring up");
    // Then: the pin is on the winner, not on the first DNS answer, and it is
    // installed before the default switches into the tunnel.
    assert_eq!(addr.ip(), second);
    assert_eq!(seen.lock().expect("seen").len(), 2);
    assert!(plat.has_pinned("203.0.113.11"));
    assert!(!plat.has_pinned("203.0.113.10"));
    let log = plat.call_log();
    let pin = log
        .iter()
        .position(|c| c.starts_with("apply:pin_route 203.0.113.11"))
        .expect("pin on winner");
    let default = log
        .iter()
        .position(|c| c == "apply:default_via_tun")
        .expect("default via tun");
    assert!(pin < default, "pin must precede the default switch");
    lifecycle::down(&mut plat).expect("down");
}

#[test]
fn stale_state_is_reported_before_any_network_io() {
    // Given: a leftover state file from a previous run
    let path = temp_state("connect-first-stale");
    std::fs::write(&path, "{}").expect("plant state");
    let mut plat = FakePlatform::working(path.clone());
    let called = Arc::new(AtomicBool::new(false));
    let called_in = called.clone();
    // When: bring-up starts
    let result = lifecycle::bring_up(&mut plat, &test_config(), move |_addrs| {
        called_in.store(true, Ordering::SeqCst);
        Ok((
            SocketAddr::from(([127, 0, 0, 1], 1)),
            DropMarker(Arc::new(AtomicBool::new(false))),
        ))
    });
    // Then: StaleState without resolving or touching anything.
    assert!(matches!(result, Err(ClientError::StaleState(_))));
    assert!(!called.load(Ordering::SeqCst));
    assert!(!plat.call_log().iter().any(|c| c.starts_with("resolve ")));
    assert!(!plat.call_log().iter().any(|c| c.starts_with("apply:")));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn resolve_runs_exactly_once() {
    // Given: a working platform
    let path = temp_state("connect-first-resolve");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path.clone());
    // When: bring-up succeeds
    let (_, _marker) = lifecycle::bring_up(&mut plat, &test_config(), |addrs| Ok((addrs[0], ())))
        .expect("bring up");
    // Then: system DNS was used for the server exactly once.
    let resolves = plat
        .call_log()
        .iter()
        .filter(|c| c.starts_with("resolve "))
        .count();
    assert_eq!(resolves, 1, "log: {:?}", plat.call_log());
    lifecycle::down(&mut plat).expect("down");
}

#[test]
fn stale_dns_is_healed_before_resolve() {
    // Given: no state file, but the adapter still points at our resolver
    let path = temp_state("connect-first-heal");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::working(path).with_dns(vec!["10.255.0.1".to_string()]);
    // When: bring-up resolves (the connector then stops it before mutations)
    let result = lifecycle::bring_up(&mut plat, &test_config(), |_addrs| {
        Err::<(SocketAddr, ()), ClientError>(ClientError::ConfigError(
            "stop after resolve".to_string(),
        ))
    });
    // Then: DNS was reset to DHCP before the resolve ran, and reading it did
    // not take a full snapshot.
    assert!(result.is_err());
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    let log = plat.call_log();
    let heal = log
        .iter()
        .position(|c| c.starts_with("apply:dns_dhcp"))
        .expect("heal applied");
    let resolve = log
        .iter()
        .position(|c| c.starts_with("resolve "))
        .expect("resolved");
    assert!(heal < resolve, "heal must precede resolve: {log:?}");
    assert!(log.iter().any(|c| c == "dns_servers"));
    assert!(
        !log.iter().any(|c| c == "snapshot"),
        "the heal must not snapshot: {log:?}"
    );
}

#[test]
fn ipv6_only_server_is_rejected_before_mutations() {
    // Given: DNS answers with IPv6 only
    let path = temp_state("connect-first-v6");
    let _ = std::fs::remove_file(&path);
    let mut plat =
        FakePlatform::working(path).with_resolve(vec!["2001:db8::1".parse().expect("ip")]);
    let called = Arc::new(AtomicBool::new(false));
    let called_in = called.clone();
    // When: bring-up resolves
    let result = lifecycle::bring_up(&mut plat, &test_config(), move |_addrs| {
        called_in.store(true, Ordering::SeqCst);
        Ok((SocketAddr::from(([127, 0, 0, 1], 1)), ()))
    });
    // Then: a clear IPv4-only error, no connector call, no mutation.
    match result {
        Err(ClientError::PlatformError(msg)) => {
            assert!(msg.contains("no IPv4 server address"), "{msg}");
        }
        other => panic!("expected IPv4-only error, got {other:?}"),
    }
    assert!(!called.load(Ordering::SeqCst));
    assert!(plat.call_log().iter().all(|c| !c.starts_with("apply:")));
}

#[test]
fn cleanup_without_state_and_clean_dns_does_not_snapshot() {
    let mut plat = FakePlatform::working(temp_state("connect-first-clean-heal"));
    assert!(!cleanup::heal_stale_dns(&mut plat));
    let log = plat.call_log();
    assert!(log.iter().any(|c| c == "dns_servers"));
    assert!(
        !log.iter().any(|c| c == "snapshot"),
        "a clean heal must not take a snapshot: {log:?}"
    );
}

#[test]
fn platform_failure_after_connect_drops_transport_and_rolls_back() {
    // Given: a connector that succeeds, but the platform fails at DNS
    let path = temp_state("connect-first-rollback");
    let _ = std::fs::remove_file(&path);
    let mut plat = FakePlatform::failing_at(Step::DnsForce, path.clone());
    let dropped = Arc::new(AtomicBool::new(false));
    let dropped_in = dropped.clone();
    // When: bring-up mutates into the failure
    let result = lifecycle::bring_up(&mut plat, &test_config(), move |addrs| {
        Ok((addrs[0], DropMarker(dropped_in)))
    });
    // Then: the transport is dropped, the platform is rolled back and no
    // state file survives.
    assert!(result.is_err());
    assert!(dropped.load(Ordering::SeqCst), "transport must be dropped");
    assert_eq!(
        plat.routes().get("default").map(String::as_str),
        Some("192.168.1.1")
    );
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    assert!(!plat.tun_exists());
    assert!(!path.exists());
}
