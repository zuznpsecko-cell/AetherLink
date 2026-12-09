//! Linux WiFi hotspot: share the tunnelled traffic over a local AP.
//!
//! NetworkManager (`nmcli`) creates the access point on 10.42.0.0/24 and
//! iptables NATs that subnet into the TUN. A sidecar next to the recovery
//! state file records what changed (`/proc/sys/net/ipv4/ip_forward`
//! previous value), so `down` can undo it even after a crash — the sidecar
//! exists exactly when mutations may be active, which makes its absence a
//! safe no-op.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::HotspotConfig;
use crate::platform::run;
use crate::{ClientError, Result};

/// NetworkManager connection name for the hotspot.
const HOTSPOT_CON: &str = "aetherlink-hotspot";
/// Hotspot subnet, NAT-ed into the tunnel.
const HOTSPOT_NET: &str = "10.42.0.0/24";
/// Hotspot gateway inside that subnet.
const HOTSPOT_GW: &str = "10.42.0.1";
/// Tunnel DNS handed to hotspot clients.
const HOTSPOT_DNS: &str = "10.255.0.1";

/// What `up` changed, so `down` can undo it after a crash.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct HotspotState {
    /// Previous `/proc/sys/net/ipv4/ip_forward` value (`""` when unread).
    ip_forward_prev: String,
    /// WiFi device the AP was created on.
    wifi: String,
}

/// Sidecar next to the recovery state file.
fn sidecar_path(state_path: &Path) -> PathBuf {
    // Replace the file name, not the extension: `with_extension` would turn
    // `state.json` into `state.hotspot.json`, while the sidecar is a sibling
    // with its own name (`hotspot.json`).
    state_path.with_file_name("hotspot.json")
}

/// Prepared `iptables` argv templates with `-A` as the action slot.
fn iptables_rules() -> Vec<Vec<String>> {
    vec![
        vec![
            "-t".to_string(),
            "nat".to_string(),
            "-A".to_string(),
            "POSTROUTING".to_string(),
            "-s".to_string(),
            HOTSPOT_NET.to_string(),
            "-j".to_string(),
            "MASQUERADE".to_string(),
        ],
        vec![
            "-A".to_string(),
            "FORWARD".to_string(),
            "-s".to_string(),
            HOTSPOT_NET.to_string(),
            "-j".to_string(),
            "ACCEPT".to_string(),
        ],
        vec![
            "-A".to_string(),
            "FORWARD".to_string(),
            "-d".to_string(),
            HOTSPOT_NET.to_string(),
            "-m".to_string(),
            "conntrack".to_string(),
            "--ctstate".to_string(),
            "ESTABLISHED,RELATED".to_string(),
            "-j".to_string(),
            "ACCEPT".to_string(),
        ],
    ]
}

/// Rewrite the action slot of a prepared argv (`-C` check, `-D` delete).
fn with_action(rule: &[String], action: &str) -> Vec<String> {
    rule.iter()
        .map(|arg| {
            if arg == "-A" {
                action.to_string()
            } else {
                arg.clone()
            }
        })
        .collect()
}

/// Add the rule unless a `-C` check finds it already present.
fn ensure_iptables(rule: &[String]) -> Result<()> {
    if run("iptables", &with_action(rule, "-C")).is_ok() {
        return Ok(());
    }
    run("iptables", &with_action(rule, "-A"))?;
    Ok(())
}

/// Run an `nmcli` subcommand.
fn nmcli(args: &[&str]) -> Result<String> {
    let owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    run("nmcli", &owned)
}

/// First `wifi` device from `nmcli -t -f DEVICE,TYPE device status`.
fn parse_wifi_device(out: &str) -> Option<String> {
    out.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .find_map(|line| {
            let mut cols = line.split(':');
            let dev = cols.next()?;
            let kind = cols.next()?;
            if kind == "wifi" {
                Some(dev.to_string())
            } else {
                None
            }
        })
}

/// WiFi device for the AP: configured name, else NetworkManager's first.
fn wifi_device(hotspot: &HotspotConfig) -> Result<String> {
    if !hotspot.iface.is_empty() {
        return Ok(hotspot.iface.clone());
    }
    let out = nmcli(&["-t", "-f", "DEVICE,TYPE", "device", "status"])?;
    parse_wifi_device(&out).ok_or_else(|| {
        let msg = "no WiFi device for hotspot (set hotspot.iface)".to_string();
        ClientError::PlatformError(msg)
    })
}

/// Start the hotspot + NAT. On any failure the partial state is torn down
/// again (`down`), so `up` either fully succeeded or left nothing behind.
pub fn up(state_path: &Path, hotspot: &HotspotConfig) -> Result<()> {
    let sidecar = sidecar_path(state_path);
    let wifi = wifi_device(hotspot)?;
    let prev = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
    let state = HotspotState {
        ip_forward_prev: prev.trim().to_string(),
        wifi: wifi.clone(),
    };
    // Sidecar first: from here on, `down` may be needed at any moment.
    let raw = serde_json::to_string_pretty(&state)
        .map_err(|e| ClientError::PlatformError(format!("hotspot sidecar: {e}")))?;
    let msg = format!("hotspot sidecar write: {}", sidecar.display());
    std::fs::write(&sidecar, raw).map_err(|e| ClientError::PlatformError(format!("{msg}: {e}")))?;
    if let Err(e) = apply(hotspot, &wifi, &state.ip_forward_prev) {
        let _ = down(state_path);
        return Err(e);
    }
    aetherlink_netstack::debug_log(&format!("hotspot up on {wifi}"));
    Ok(())
}

/// The mutation sequence: nmcli AP → ip_forward → NAT/forward rules.
fn apply(hotspot: &HotspotConfig, wifi: &str, ip_forward_prev: &str) -> Result<()> {
    // A connection left by a crashed session must not block recreation.
    let _ = nmcli(&["connection", "delete", HOTSPOT_CON]);
    let create = [
        "device",
        "wifi",
        "hotspot",
        "ifname",
        wifi,
        "con-name",
        HOTSPOT_CON,
        "ssid",
        hotspot.ssid.as_str(),
        "password",
        hotspot.password.as_str(),
    ];
    nmcli(&create)?;
    let modify = vec![
        "connection".to_string(),
        "modify".to_string(),
        HOTSPOT_CON.to_string(),
        "ipv4.addresses".to_string(),
        format!("{HOTSPOT_GW}/24"),
        "ipv4.dns".to_string(),
        HOTSPOT_DNS.to_string(),
        "ipv4.ignore-auto-dns".to_string(),
        "yes".to_string(),
        "ipv6.method".to_string(),
        "disabled".to_string(),
        "connection.autoconnect".to_string(),
        "no".to_string(),
    ];
    run("nmcli", &modify)?;
    if let Err(e) = nmcli(&["connection", "up", HOTSPOT_CON]) {
        let msg = e.to_string();
        if msg.contains("already active") || msg.contains("already exists") {
            aetherlink_netstack::debug_log("hotspot connection already active");
        } else {
            return Err(e);
        }
    }
    if ip_forward_prev == "0" {
        let args = ["-w".to_string(), "net.ipv4.ip_forward=1".to_string()];
        run("sysctl", &args)?;
    }
    for rule in iptables_rules() {
        ensure_iptables(&rule)?;
    }
    Ok(())
}

/// Stop the hotspot again. Missing sidecar ⟺ nothing may be active → no-op.
///
/// Always `Ok`: teardown is best-effort by contract (crash cleanup must
/// converge, not dead-end on a missing nmcli/iptables).
pub fn down(state_path: &Path) -> Result<()> {
    let sidecar = sidecar_path(state_path);
    let Ok(raw) = std::fs::read_to_string(&sidecar) else {
        return Ok(());
    };
    let state: HotspotState = serde_json::from_str(&raw).unwrap_or_default();
    for rule in iptables_rules() {
        let _ = run("iptables", &with_action(&rule, "-D"));
    }
    let _ = nmcli(&["connection", "down", HOTSPOT_CON]);
    let _ = nmcli(&["connection", "delete", HOTSPOT_CON]);
    if state.ip_forward_prev == "0" {
        let args = ["-w".to_string(), "net.ipv4.ip_forward=0".to_string()];
        let _ = run("sysctl", &args);
    }
    let _ = std::fs::remove_file(&sidecar);
    aetherlink_netstack::debug_log(&format!("hotspot down (was on {})", state.wifi));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unique scratch state path per test (no tempfile dep).
    fn scratch_state(tag: &str) -> PathBuf {
        let name = format!("aetherlink-hotspot-{tag}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir.join("state.json")
    }

    #[test]
    fn sidecar_lives_next_to_the_state_file() {
        assert_eq!(
            sidecar_path(Path::new("/var/lib/aetherlink/state.json")),
            PathBuf::from("/var/lib/aetherlink/hotspot.json")
        );
    }

    #[test]
    fn with_action_rewrites_only_the_action_slot() {
        let rules = iptables_rules();
        assert_eq!(rules.len(), 3);
        let nat = &rules[0];
        assert_eq!(nat[0], "-t");
        assert_eq!(nat[1], "nat");
        assert_eq!(nat[2], "-A");
        let checked = with_action(nat, "-C");
        assert_eq!(checked[2], "-C");
        let removed = with_action(nat, "-D");
        assert_eq!(removed[2], "-D");
        assert_eq!(removed[3], "POSTROUTING");
        // Forward rules carry no table prefix.
        assert_eq!(rules[1][0], "-A");
        assert_eq!(rules[2][1], "FORWARD");
        assert!(rules[2].contains(&"ESTABLISHED,RELATED".to_string()));
    }

    #[test]
    fn wifi_device_parses_nmcli_terse_status() {
        let out =
            "wlp3s0:wifi:connected:Home\neth0:ethernet:connected:Wired\nlo:loopback:unmanaged:\n";
        assert_eq!(parse_wifi_device(out).as_deref(), Some("wlp3s0"));
        assert_eq!(parse_wifi_device("eth0:ethernet:connected:Wired\n"), None);
        assert_eq!(parse_wifi_device(""), None);
    }

    #[test]
    fn down_without_sidecar_is_a_no_op() {
        let state = scratch_state("absent");
        down(&state).expect("missing sidecar must be Ok");
        assert!(!sidecar_path(&state).exists());
        let _ = std::fs::remove_dir_all(state.parent().expect("scratch parent"));
    }

    #[test]
    fn down_with_sidecar_tears_down_and_consumes_it() {
        let state = scratch_state("teardown");
        let sidecar = sidecar_path(&state);
        // ip_forward_prev "1": no sysctl flip, safe in any test container.
        let saved = HotspotState {
            ip_forward_prev: "1".to_string(),
            wifi: "wlp3s0".to_string(),
        };
        let raw = serde_json::to_string_pretty(&saved).expect("sidecar json");
        std::fs::write(&sidecar, raw).expect("seed sidecar");

        down(&state).expect("teardown converges");
        assert!(!sidecar.exists(), "sidecar consumed by down");
        let _ = std::fs::remove_dir_all(state.parent().expect("scratch parent"));
    }
}
