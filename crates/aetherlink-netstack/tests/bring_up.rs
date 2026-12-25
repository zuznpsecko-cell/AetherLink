//! TDD RED: TUN bring-up safety (§5) at the pure-logic level.
//!
//! Snapshot/rollback planning and the up/down state machine need no
//! privileges and are fully tested here. Real device ioctls (TUN fd,
//! Wintun session, route/DNS application) land in the platform task;
//! until then `open`/`bring_up` fail gracefully instead of panicking.

use aetherlink_netstack::manager::NetstackManager;
use aetherlink_netstack::tun::{AppliedChange, Snapshot};

fn sample_snapshot() -> Snapshot {
    Snapshot {
        routes: vec![
            aetherlink_netstack::tun::Route {
                dest: "default".to_string(),
                via: "192.168.1.1".to_string(),
            },
            aetherlink_netstack::tun::Route {
                dest: "1.2.3.4".to_string(),
                via: "192.168.1.1".to_string(),
            },
        ],
        dns_servers: vec!["192.168.1.1".to_string()],
        dns_via_dhcp: false,
    }
}

#[test]
fn snapshot_roundtrip_via_state_file() {
    // Given: routes + DNS snapshot
    let snap = sample_snapshot();
    let path = std::env::temp_dir().join("aether-test-state.json");
    // When: saved and loaded back
    snap.save(&path).expect("save");
    let back = Snapshot::load(&path).expect("load");
    // Then: identical (crash recovery reads exactly this file)
    assert_eq!(back, snap);
    std::fs::remove_file(&path).ok();
}

#[test]
fn old_state_json_without_dns_source_defaults_to_static() {
    // Given: a state file written before the dns_via_dhcp field existed
    let old = r#"{"routes":[],"dns_servers":["192.168.1.1"]}"#;
    // When: loaded by the current code
    let back: Snapshot = serde_json::from_str(old).expect("old snapshot");
    // Then: no recorded source = the old behaviour (restore the list as-is)
    assert!(!back.dns_via_dhcp, "absent field must mean static");

    // And: a recorded DHCP source survives a save/load round trip.
    let mut snap = back;
    snap.dns_via_dhcp = true;
    let raw = serde_json::to_string(&snap).expect("encode");
    let again: Snapshot = serde_json::from_str(&raw).expect("decode");
    assert!(again.dns_via_dhcp, "recorded source must round-trip");
}

#[test]
fn up_state_roundtrip_carries_applied_log() {
    // Given: snapshot + two applied changes
    use aetherlink_netstack::tun::{AppliedChange, Snapshot, UpState};
    let state = UpState {
        snapshot: sample_snapshot(),
        applied: vec![
            AppliedChange::TunUp("aether0".to_string()),
            AppliedChange::PinnedRoute("9.9.9.9".to_string()),
        ],
        dns_iface: "Ethernet 3".to_string(),
        tun_ifindex: Some(7),
    };
    let path = std::env::temp_dir().join("aether-test-upstate.json");
    // When: saved and loaded back
    state.save(&path).expect("save");
    let back = UpState::load(&path).expect("load");
    // Then: identical (down/cleanup replay exactly this).
    assert_eq!(back, state);
    std::fs::remove_file(&path).ok();
    // And: legacy bare-snapshot files do NOT parse as UpState (fail loud).
    let legacy = std::env::temp_dir().join("aether-test-legacy.json");
    sample_snapshot().save(&legacy).expect("save");
    assert!(UpState::load(&legacy).is_err());
    assert!(Snapshot::load(&legacy).is_ok());
    std::fs::remove_file(&legacy).ok();
}

#[test]
fn state_save_is_atomic_and_overwrites() {
    // Given: a state file saved twice (the up path saves on every step)
    use aetherlink_netstack::tun::UpState;
    let path = std::env::temp_dir().join("aether-test-atomic-state.json");
    let mut state = UpState {
        snapshot: sample_snapshot(),
        applied: vec![AppliedChange::DefaultViaTun],
        dns_iface: "Ethernet 3".to_string(),
        tun_ifindex: None,
    };
    state.save(&path).expect("first save");
    state
        .applied
        .push(AppliedChange::DnsOverride(vec!["10.255.0.1".to_string()]));
    // When: saved again over the existing file (rename must replace, not fail)
    state.save(&path).expect("overwrite save");
    // Then: reload sees the second version, whole.
    let back = UpState::load(&path).expect("load");
    assert_eq!(back, state);
    // And: no temp sibling is left behind by a successful save.
    let leftovers: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .expect("temp dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains("aether-test-atomic-state.tmp")
        })
        .collect();
    assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
    std::fs::remove_file(&path).ok();
}

#[test]
fn rollback_plan_reverses_lifo() {
    // Given: three applied changes in order
    let log = vec![
        AppliedChange::TunUp("aether0".to_string()),
        AppliedChange::PinnedRoute("9.9.9.9".to_string()),
        AppliedChange::DefaultViaTun,
    ];
    // When: planning rollback
    let plan = aetherlink_netstack::tun::rollback_plan(&log);
    // Then: strict reverse (DNS/routes restored in safe order)
    assert_eq!(
        plan,
        vec![
            aetherlink_netstack::tun::RestoreOp::RemoveDefaultViaTun,
            aetherlink_netstack::tun::RestoreOp::RemovePinnedRoute("9.9.9.9".to_string()),
            aetherlink_netstack::tun::RestoreOp::TunDown("aether0".to_string()),
        ]
    );
}

#[test]
fn down_without_up_is_safe() {
    // Given: never brought up
    let mut m = NetstackManager::bring_down_state();
    // When: tearing down
    // Then: no-op Ok
    m.down().expect("down without up");
    assert!(!m.is_up());
}

#[test]
fn rollback_plan_maps_direct_routes_to_removals() {
    // Given: pin + direct-rule + default + dns applied in order
    use aetherlink_netstack::tun::{rollback_plan, AppliedChange, RestoreOp};
    let log = vec![
        AppliedChange::TunUp("aether0".to_string()),
        AppliedChange::PinnedRoute("9.9.9.9".to_string()),
        AppliedChange::DirectRoute("10.0.0.0/8".to_string()),
        AppliedChange::DefaultViaTun,
        AppliedChange::DnsOverride(vec!["1.1.1.1".to_string()]),
    ];
    // When: planning rollback → Then: strict reverse, direct rule removed
    // like a pin (same destination-based `route delete`).
    let plan = rollback_plan(&log);
    assert_eq!(
        plan,
        vec![
            RestoreOp::RestoreDns(vec!["1.1.1.1".to_string()]),
            RestoreOp::RemoveDefaultViaTun,
            RestoreOp::RemovePinnedRoute("10.0.0.0/8".to_string()),
            RestoreOp::RemovePinnedRoute("9.9.9.9".to_string()),
            RestoreOp::TunDown("aether0".to_string()),
        ]
    );
}

#[test]
fn rollback_plan_stops_hotspot_before_everything_else() {
    // Given: a log whose last change started the WiFi hotspot
    use aetherlink_netstack::tun::{rollback_plan, AppliedChange, RestoreOp};
    let log = vec![
        AppliedChange::Ipv6Block,
        AppliedChange::TunUp("aether0".to_string()),
        AppliedChange::DefaultViaTun,
        AppliedChange::DnsOverride(vec!["1.1.1.1".to_string()]),
        AppliedChange::HotspotUp,
    ];
    // When: planning rollback → Then: the hotspot stops first, while the
    // TUN its NAT points into still exists.
    let plan = rollback_plan(&log);
    assert_eq!(plan[0], RestoreOp::StopHotspot);
    assert_eq!(plan.len(), log.len());
}

#[test]
fn open_needs_privilege_and_says_so() {
    // Given: a test process that may or may not hold CAP_NET_ADMIN
    // When: opening a TUN device
    // Then: unprivileged → a graceful error naming the missing privilege
    // (never a panic or a half-created device); privileged → a real device,
    // which is the contract working — remove it again so the test stays
    // side-effect-free.
    match aetherlink_netstack::tun::TunInterface::open("aether0") {
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("privilege")
                    || msg.contains("admin")
                    || msg.contains("root")
                    || msg.contains("wintun"),
                "got: {msg}"
            );
        }
        Ok(iface) => iface.delete().expect("privileged tun must be removable"),
    }
}

#[test]
#[cfg(windows)]
fn open_attempts_real_driver_not_stub() {
    use aetherlink_netstack::tun::{TunConfig, TunInterface};
    // Given: valid config, wintun.dll beside the test binary CWD or not,
    // but no admin rights in CI/dev.
    // When: opening → Then: a REAL attempt happened — the error names the
    // driver or the missing privilege, never a "pending" stub message.
    let err = TunInterface::open_with(&TunConfig {
        name: "aether0".to_string(),
        mtu: 1400,
    })
    .expect_err("must fail unprivileged");
    let msg = err.to_string();
    assert!(
        !msg.contains("pending"),
        "no stub messages allowed, got: {msg}"
    );
    assert!(
        msg.contains("wintun")
            || msg.contains("Administrator")
            || msg.contains("admin")
            || msg.contains("privilege"),
        "got: {msg}"
    );
}

#[test]
fn open_validates_before_touching_driver() {
    use aetherlink_netstack::tun::{TunConfig, TunInterface};
    // Given: garbage config → Then: validation error, driver never touched.
    let err = TunInterface::open_with(&TunConfig {
        name: String::new(),
        mtu: 1400,
    })
    .expect_err("empty name");
    assert!(err.to_string().contains("bad tun name"), "got: {err}");
}

#[test]
fn backoff_starts_short_and_keeps_total_budget() {
    use aetherlink_netstack::tun::{bringup_backoff, BRINGUP_ATTEMPTS};
    // Given: the retry schedule for a newborn Wintun adapter
    // Then: the first retry is quick — the OS usually registers it in ms.
    assert!(bringup_backoff(0) <= std::time::Duration::from_millis(50));
    // ...it grows monotonically so a slow registration is still waited out...
    for attempt in 1..BRINGUP_ATTEMPTS - 1 {
        assert!(
            bringup_backoff(attempt) >= bringup_backoff(attempt - 1),
            "backoff must not shrink at attempt {attempt}"
        );
    }
    // ...and the nine gaps still cover the old 10 × 500 ms (5 s) budget.
    let total: std::time::Duration = (0..BRINGUP_ATTEMPTS - 1).map(bringup_backoff).sum();
    assert!(
        total >= std::time::Duration::from_secs(5),
        "total {total:?}"
    );
}

#[test]
fn adapter_guid_is_a_stable_uuid_v4() {
    use aetherlink_netstack::tun::AETHER_ADAPTER_GUID;
    // Given: the one adapter GUID Windows keeps a single network profile for
    // Then: it is a real, non-zero UUIDv4 (the version nibble is 4 and the
    // variant bits are 10xx), not a zero/random sentinel.
    assert_ne!(AETHER_ADAPTER_GUID, 0);
    assert_ne!(AETHER_ADAPTER_GUID, u128::MAX);
    assert_eq!((AETHER_ADAPTER_GUID >> 76) & 0xf, 4, "not UUIDv4");
    assert_eq!(
        (AETHER_ADAPTER_GUID >> 62) & 0b11,
        0b10,
        "not RFC 4122 variant"
    );
    // And it matches the documented UUID, so a drift from the DEC is caught.
    assert_eq!(
        AETHER_ADAPTER_GUID,
        0x07d1_ebc5_ab49_47f2_97b5_3558_c980_3b31
    );
}

#[test]
fn bring_up_without_privilege_fails_cleanly() {
    // Given: fresh manager, no privileges
    let mut m = NetstackManager::bring_down_state();
    // When: bringing up
    // Then: clean Err (platform bring-up lands later), state stays down
    assert!(m.bring_up(1400).is_err());
    assert!(!m.is_up());
}

#[test]
fn tun_config_validation_rejects_garbage() {
    use aetherlink_netstack::tun::TunConfig;
    // Given: empty / overlong names and out-of-range MTUs
    // When: validating → Then: named errors before any privilege is touched.
    assert!(TunConfig {
        name: String::new(),
        mtu: 1400
    }
    .validate()
    .is_err());
    assert!(TunConfig {
        name: "a".repeat(16),
        mtu: 1400
    }
    .validate()
    .is_err());
    assert!(TunConfig {
        name: "aether0".to_string(),
        mtu: 0
    }
    .validate()
    .is_err());
    assert!(TunConfig {
        name: "aether0".to_string(),
        mtu: 9001
    }
    .validate()
    .is_err());
    // And: sane configs validate cleanly.
    assert!(TunConfig {
        name: "aether0".to_string(),
        mtu: 1400
    }
    .validate()
    .is_ok());
    assert!(TunConfig {
        name: "aether0".to_string(),
        mtu: 1280
    }
    .validate()
    .is_ok());
}

#[test]
fn open_with_valid_config_still_needs_privilege() {
    use aetherlink_netstack::tun::{TunConfig, TunInterface};
    // Given: valid config, a process that may or may not hold the privilege
    // When: opening → Then: unprivileged fails with a privilege message;
    // privileged opens a real device that the test removes again.
    match TunInterface::open_with(&TunConfig {
        name: "aether0".to_string(),
        mtu: 1400,
    }) {
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("privilege")
                    || msg.contains("admin")
                    || msg.contains("root")
                    || msg.contains("wintun"),
                "got: {msg}"
            );
        }
        Ok(iface) => iface.delete().expect("privileged tun must be removable"),
    }
}
