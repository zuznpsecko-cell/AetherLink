//! TDD RED: connect overlaps platform setup (P7a).
//!
//! `bring_up_concurrent` proves the server on a helper thread while the
//! platform snapshots, blocks IPv6, creates the TUN and installs direct
//! rules. The pin step blocks for the winner, still before the default
//! switch, so a failed connect rolls everything back without user traffic
//! ever entering a dead TUN.
//!
//! L1: `FakePlatform` + an observer that signals `apply:tun_up`, so the
//! connector can only finish after the platform setup has started.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use aetherlink_client::config::ClientConfig;
use aetherlink_client::lifecycle;
use aetherlink_client::platform::{FakePlatform, Step};
use aetherlink_client::ClientError;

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

/// Wait until the platform setup reaches the TUN (with a hard deadline).
fn wait_for_tun_up(signal: &(Mutex<bool>, Condvar)) {
    let (lock, cv) = signal;
    let mut seen = lock.lock().expect("signal");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !*seen {
        assert!(
            Instant::now() < deadline,
            "platform setup never reached tun_up: the connect did not overlap"
        );
        let (guard, _) = cv
            .wait_timeout(seen, Duration::from_millis(20))
            .expect("signal wait");
        seen = guard;
    }
}

#[test]
fn slow_connect_overlaps_platform_setup() {
    // Given: a platform that signals when the TUN is up
    let path = temp_state("overlap-success");
    let _ = std::fs::remove_file(&path);
    let signal = Arc::new((Mutex::new(false), Condvar::new()));
    let observed = Arc::clone(&signal);
    let mut plat = FakePlatform::working(path.clone()).with_observer(move |entry| {
        if entry.starts_with("apply:tun_up") {
            let (lock, cv) = &*observed;
            *lock.lock().expect("signal") = true;
            cv.notify_all();
        }
    });
    // When: the connector only finishes once setup has reached the TUN
    let (addr, ()) = lifecycle::bring_up_concurrent(&mut plat, &test_config(), move |addrs| {
        wait_for_tun_up(&signal);
        Ok((addrs[0], ()))
    })
    .expect("bring up");
    // Then: setup steps ran while the connect was still in flight, the pin
    // uses the winner, and the default switch is strictly after the pin.
    let log = plat.call_log();
    let tun = log
        .iter()
        .position(|c| c.starts_with("apply:tun_up"))
        .expect("tun_up logged");
    let pin = log
        .iter()
        .position(|c| c.starts_with("apply:pin_route"))
        .expect("pin logged");
    let default = log
        .iter()
        .position(|c| c == "apply:default_via_tun")
        .expect("default logged");
    assert!(tun < pin, "pin must follow TUN: {log:?}");
    assert!(pin < default, "default must follow the pin: {log:?}");
    assert!(plat.has_pinned(&addr.ip().to_string()));
    lifecycle::down(&mut plat).expect("down");
    assert!(!path.exists());
}

#[test]
fn connect_failure_aborts_midway_and_rolls_back() {
    // Given: setup reaches the TUN, then the connector rejects us
    let path = temp_state("overlap-fail");
    let _ = std::fs::remove_file(&path);
    let signal = Arc::new((Mutex::new(false), Condvar::new()));
    let observed = Arc::clone(&signal);
    let mut plat = FakePlatform::working(path.clone()).with_observer(move |entry| {
        if entry.starts_with("apply:tun_up") {
            let (lock, cv) = &*observed;
            *lock.lock().expect("signal") = true;
            cv.notify_all();
        }
    });
    // When: the connect fails after the TUN was created
    let result: Result<(SocketAddr, ()), ClientError> =
        lifecycle::bring_up_concurrent(&mut plat, &test_config(), move |_addrs| {
            wait_for_tun_up(&signal);
            Err(ClientError::ConfigError("wrong PSK".to_string()))
        });
    // Then: full rollback, no default switch, no state file.
    assert!(result.is_err());
    assert_eq!(
        plat.routes().get("default").map(String::as_str),
        Some("192.168.1.1")
    );
    assert_eq!(plat.dns(), &vec!["192.168.1.1".to_string()]);
    assert!(!plat.tun_exists());
    assert!(!path.exists());
    let log = plat.call_log();
    assert!(
        log.iter().any(|c| c == "restore"),
        "rollback must replay the journal: {log:?}"
    );
    assert!(!log.iter().any(|c| c == "apply:default_via_tun"));
}

#[test]
fn connect_thread_is_joined_on_platform_failure() {
    // Given: platform setup fails at the TUN while the connect is slow
    let path = temp_state("overlap-join");
    let _ = std::fs::remove_file(&path);
    let finished = Arc::new(AtomicBool::new(false));
    let finished_in = Arc::clone(&finished);
    let mut plat = FakePlatform::failing_at(Step::TunUp, path.clone());
    let started = Instant::now();
    // When: bring-up returns on the platform error
    let result: Result<(SocketAddr, ()), ClientError> =
        lifecycle::bring_up_concurrent(&mut plat, &test_config(), move |_addrs| {
            // Outlive the platform failure; a dangling thread would let
            // bring-up return before this flag flips.
            std::thread::sleep(Duration::from_millis(300));
            finished_in.store(true, Ordering::SeqCst);
            Ok((SocketAddr::from(([127, 0, 0, 1], 1)), ()))
        });
    // Then: it waited for the connect thread to finish first.
    assert!(result.is_err());
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "bring-up returned before joining the connect thread"
    );
    assert!(finished.load(Ordering::SeqCst));
    assert!(!path.exists());
}
