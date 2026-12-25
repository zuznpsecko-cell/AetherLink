//! Linux platform backend: `ip` routes, resolv.conf DNS, IPv6 guard.
//!
//! The module compiles on every target (like [`super::windows`]) and only
//! *runs* where call sites gate with `cfg!(target_os = "linux")`, so the
//! Windows helpers keep their cross-platform references and clippy sees
//! both bodies everywhere.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use aetherlink_netstack::tun::{
    previous_gateway, rollback_plan, RestoreOp, Route, Snapshot, UpState,
};
use serde::{Deserialize, Serialize};

use super::{run, Platform, RealPlatform};
use crate::{ClientError, Result};

/// One `ip -j route show` row (gateway/dev kept for default detection).
#[derive(Debug, Clone, PartialEq, Eq)]
struct IpRouteRow {
    /// Destination (`"default"`, a CIDR, or `local`/`broadcast` rows).
    dst: String,
    /// Next hop, when the route has one.
    gateway: Option<String>,
    /// Output device, when the route names one.
    dev: Option<String>,
}

/// Parse `ip -j route show` JSON into rows (fixtures and live output share
/// this parser; the command itself stays in [`snapshot`]).
fn parse_ip_route_json(out: &str) -> Result<Vec<IpRouteRow>> {
    let value: serde_json::Value = serde_json::from_str(out)
        .map_err(|e| ClientError::PlatformError(format!("ip route json: {e}")))?;
    let entries = value.as_array().ok_or_else(|| {
        ClientError::PlatformError("ip route json: expected an array".to_string())
    })?;
    let mut rows = Vec::with_capacity(entries.len());
    for entry in entries {
        let dst = entry
            .get("dst")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        // `ip -j route` names the next hop `gateway`; the textual form and
        // some iproute2 builds use `via`. Accept both.
        let gateway = ["gateway", "via"]
            .iter()
            .find_map(|key| entry.get(*key).and_then(serde_json::Value::as_str))
            .map(ToString::to_string);
        let dev = entry
            .get("dev")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string);
        rows.push(IpRouteRow { dst, gateway, dev });
    }
    Ok(rows)
}

/// `nameserver x` lines of a resolv.conf body, in file order.
fn parse_resolv_nameservers(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            line.strip_prefix("nameserver")
                .map(str::trim)
                .filter(|ip| !ip.is_empty())
                .map(ToString::to_string)
        })
        .collect()
}

/// Current system DNS servers from `/etc/resolv.conf` (no routes touched).
fn read_resolv_nameservers() -> Result<Vec<String>> {
    let content = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    Ok(parse_resolv_nameservers(&content))
}

/// `strings` for argv literals (borrowed slices → owned command args).
fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}

/// `ip route add {dest} via {via}` argv.
pub fn route_add_args(dest: &str, via: &str) -> Vec<String> {
    strings(&["route", "add", dest, "via", via])
}

/// `ip route add {dest} via {via} dev {dev}` argv (TUN-bound defaults).
pub fn route_add_via_dev_args(dest: &str, via: &str, dev: &str) -> Vec<String> {
    strings(&["route", "add", dest, "via", via, "dev", dev])
}

/// `ip route del {dest} via {via}` argv.
pub(crate) fn route_del_args(dest: &str, via: &str) -> Vec<String> {
    strings(&["route", "del", dest, "via", via])
}

/// `ip route show {dest}` argv (absence check after a failed delete).
fn route_show_args(dest: &str) -> Vec<String> {
    strings(&["route", "show", dest])
}

/// Delete a route, treating "already gone" as success.
///
/// A failed `del` is verified against the table: empty output means the
/// route is absent (idempotent cleanup), anything else keeps the error so
/// cleanup never silently discards a live route.
pub fn delete_route(dest: &str, via: &str) -> Result<()> {
    match run("ip", &route_del_args(dest, via)) {
        Ok(_) => Ok(()),
        Err(del_err) => {
            let shown = run("ip", &route_show_args(dest))?;
            if shown.trim().is_empty() {
                Ok(())
            } else {
                Err(del_err)
            }
        }
    }
}

/// Capture the pre-up route table + DNS (one `ip -j route show` + resolv).
pub fn snapshot(platform: &mut RealPlatform) -> Result<Snapshot> {
    let out = run("ip", &strings(&["-j", "route", "show"]))?;
    let rows = parse_ip_route_json(&out)?;
    let default = rows
        .iter()
        .find(|row| row.dst == "default")
        .ok_or_else(|| ClientError::PlatformError("no default route".to_string()))?;
    let dev = default.dev.clone().unwrap_or_default();
    let routes = rows
        .iter()
        .map(|row| Route {
            dest: row.dst.clone(),
            via: row.gateway.clone().unwrap_or_default(),
        })
        .collect();
    let dns = read_resolv_nameservers()?;
    aetherlink_netstack::debug_log(&format!("snapshot: default_iface={dev} dns={dns:?}"));
    // Physical default interface BEFORE any mutation moves it into TUN.
    platform.default_iface = Some(dev);
    let snapshot = Snapshot {
        routes,
        dns_servers: dns,
        // resolv.conf nameservers are restored as a list; there is no
        // DHCP-source distinction on Linux.
        dns_via_dhcp: false,
    };
    platform.up_gateway = previous_gateway(&snapshot);
    Ok(snapshot)
}

/// Current system DNS servers (stale-DNS heal: resolv.conf only).
pub fn dns_servers() -> Result<Vec<String>> {
    read_resolv_nameservers()
}

/// Errors that mean "the IPv6 guard is already in place / unsupported".
fn ipv6_block_benign(msg: &str) -> bool {
    const BENIGN: [&str; 5] = [
        "File exists",
        "No such process",
        "Operation not supported",
        "Cannot find device",
        "Address family",
    ];
    BENIGN.iter().any(|needle| msg.contains(needle))
}

/// Install the IPv6 guard: no default route through v6 while the tunnel is
/// IPv4-only. Synchronous (no PowerShell-style child to join later).
pub fn block_ipv6_begin(_platform: &mut RealPlatform) -> Result<()> {
    let args = strings(&[
        "-6",
        "route",
        "add",
        "unreachable",
        "default",
        "metric",
        "1",
    ]);
    match run("ip", &args) {
        Ok(_) => Ok(()),
        Err(e) => {
            if ipv6_block_benign(&e.to_string()) {
                aetherlink_netstack::debug_log(&format!("ipv6 block benign: {e}"));
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

/// Force `/etc/resolv.conf` to the tunnel resolver (sidecar-backed).
pub fn force_dns(state_path: &Path, dns_ip: Ipv4Addr) -> Result<()> {
    let resolv = Path::new("/etc/resolv.conf");
    force_dns_at(resolv, &resolv_sidecar(state_path), &dns_ip.to_string())
}

/// Point DNS back at DHCP: exact sidecar restore, else stale-tunnel check.
pub fn reset_dns_dhcp(state_path: &Path) -> Result<()> {
    let resolv = Path::new("/etc/resolv.conf");
    restore_resolv_at(resolv, &resolv_sidecar(state_path), &[])
}

/// Sidecar next to the recovery state file: the pre-force resolv backup.
fn resolv_sidecar(state_path: &Path) -> PathBuf {
    // A sibling with its own name: `with_extension` would produce
    // `state.resolv.bak` and leave `state.json` behind in the name.
    state_path.with_file_name("resolv.bak")
}

/// Saved resolv.conf shape: original bytes + symlink target when it was one.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ResolvSidecar {
    /// Original symlink target, when `/etc/resolv.conf` was a symlink.
    symlink_target: Option<String>,
    /// Original file content (empty when the file did not exist).
    content: String,
}

/// Capture the current resolv state (if no sidecar yet) and point DNS at
/// the tunnel resolver. Testable against arbitrary paths.
fn force_dns_at(resolv: &Path, sidecar: &Path, ip: &str) -> Result<()> {
    if !sidecar.exists() {
        let target = match std::fs::symlink_metadata(resolv) {
            Ok(meta) if meta.file_type().is_symlink() => std::fs::read_link(resolv)
                .ok()
                .map(|p| p.to_string_lossy().into_owned()),
            _ => None,
        };
        let content = match std::fs::read(resolv) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                let msg = format!("resolv read: {e}");
                return Err(ClientError::PlatformError(msg));
            }
        };
        let saved = ResolvSidecar {
            symlink_target: target,
            content,
        };
        let raw = serde_json::to_string_pretty(&saved)
            .map_err(|e| ClientError::PlatformError(format!("resolv sidecar: {e}")))?;
        let msg = format!("resolv sidecar write: {}", sidecar.display());
        std::fs::write(sidecar, raw)
            .map_err(|e| ClientError::PlatformError(format!("{msg}: {e}")))?;
    }
    // Replace the file (or drop the symlink itself) with plain tunnel DNS.
    let _ = std::fs::remove_file(resolv);
    let body = format!("nameserver {ip}\n");
    let msg = format!("resolv write: {}", resolv.display());
    std::fs::write(resolv, body).map_err(|e| ClientError::PlatformError(format!("{msg}: {e}")))?;
    Ok(())
}

/// Restore `/etc/resolv.conf` from the sidecar (exact bytes + symlink),
/// or converge a stale tunnel DNS that has no backup. Testable against
/// arbitrary paths.
fn restore_resolv_at(resolv: &Path, sidecar: &Path, servers: &[String]) -> Result<()> {
    match std::fs::read_to_string(sidecar) {
        Ok(raw) => {
            let saved: ResolvSidecar =
                serde_json::from_str(&raw).unwrap_or_else(|_| ResolvSidecar::default());
            let _ = std::fs::remove_file(resolv);
            #[cfg(unix)]
            if let Some(target) = &saved.symlink_target {
                // Recreate the original symlink (systemd-resolved layout).
                let link = format!("resolv symlink: {}", resolv.display());
                std::os::unix::fs::symlink(target, resolv)
                    .map_err(|e| ClientError::PlatformError(format!("{link}: {e}")))?;
                let _ = std::fs::remove_file(sidecar);
                return Ok(());
            }
            let msg = format!("resolv restore: {}", resolv.display());
            std::fs::write(resolv, &saved.content)
                .map_err(|e| ClientError::PlatformError(format!("{msg}: {e}")))?;
            let _ = std::fs::remove_file(sidecar);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // No backup: fine unless tunnel DNS is live without a source.
            let tunnel_dns = crate::lifecycle::VIRTUAL_DNS_IP.to_string();
            let content = std::fs::read_to_string(resolv).unwrap_or_default();
            if !content.contains(&tunnel_dns) {
                return Ok(());
            }
            if servers.is_empty() {
                let msg = "stale tunnel DNS without a backup; run cleanup".to_string();
                return Err(ClientError::PlatformError(msg));
            }
            let body = servers
                .iter()
                .map(|server| format!("nameserver {server}\n"))
                .collect::<String>();
            let msg = format!("resolv fallback: {}", resolv.display());
            std::fs::write(resolv, body)
                .map_err(|e| ClientError::PlatformError(format!("{msg}: {e}")))?;
            Ok(())
        }
        Err(e) => {
            let msg = format!("resolv sidecar read: {e}");
            Err(ClientError::PlatformError(msg))
        }
    }
}

/// Remove what this instance added (strict reverse), then restore DNS.
pub fn restore(platform: &mut RealPlatform, snap: &Snapshot) -> Result<()> {
    let mut added = std::mem::take(&mut platform.added_routes);
    added.reverse();
    for (dest, gw) in added {
        match delete_route(&dest, &gw) {
            Ok(_) => aetherlink_netstack::debug_log(&format!("restore: del {dest} ok")),
            Err(e) => aetherlink_netstack::debug_log(&format!("restore: del {dest}: {e}")),
        }
    }
    let sidecar = resolv_sidecar(&platform.state_path());
    let _ = restore_resolv_at(Path::new("/etc/resolv.conf"), &sidecar, &snap.dns_servers);
    Ok(())
}

/// Replay a persisted applied-change log (crash recovery: the file is the
/// only truth). Best-effort per op, joined issues come back as `Err`.
pub fn restore_applied(platform: &mut RealPlatform, state: &UpState) -> Result<()> {
    let snap = &state.snapshot;
    let mut issues: Vec<String> = Vec::new();
    for op in rollback_plan(&state.applied) {
        let r = match &op {
            RestoreOp::RemoveIpv6Block => ipv6_unblock(),
            RestoreOp::RemoveDefaultViaTun => {
                // Current shape: two /1s (the legacy /0 is best-effort).
                let gw = crate::lifecycle::VIRTUAL_DNS_IP.to_string();
                let mut last = Ok(());
                for dest in ["0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/0"] {
                    match delete_route(dest, &gw) {
                        Ok(_) => {
                            aetherlink_netstack::debug_log(&format!(
                                "replay: del default {dest} ok"
                            ));
                        }
                        Err(e) => {
                            aetherlink_netstack::debug_log(&format!(
                                "replay: del default {dest}: {e}"
                            ));
                            if dest != "0.0.0.0/0" {
                                last = Err(e);
                            }
                        }
                    }
                }
                last.map(|_| ())
            }
            RestoreOp::RemovePinnedRoute(dest) => {
                // `dest` is `ip` (pin) or `base/prefix` (direct rule).
                match previous_gateway(snap) {
                    Some(gw) => {
                        let cidr = if dest.contains('/') {
                            dest.clone()
                        } else if dest.parse::<Ipv4Addr>().is_ok() {
                            format!("{dest}/32")
                        } else {
                            issues.push(format!("skip unparsable route {dest}"));
                            continue;
                        };
                        delete_route(&cidr, &gw.to_string())
                    }
                    None => {
                        issues.push(format!("no previous gateway for {dest}"));
                        continue;
                    }
                }
            }
            RestoreOp::TunDown(_name) => platform.drop_tun(),
            RestoreOp::RestoreDns(servers) => {
                let sidecar = resolv_sidecar(&platform.state_path());
                restore_resolv_at(Path::new("/etc/resolv.conf"), &sidecar, servers)
            }
            RestoreOp::StopHotspot => crate::hotspot::down(&platform.state_path()),
        };
        match r {
            Ok(()) => aetherlink_netstack::debug_log(&format!("replay: {op:?} ok")),
            Err(e) => {
                aetherlink_netstack::debug_log(&format!("replay: {op:?}: {e}"));
                issues.push(format!("{op:?}: {e}"));
            }
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(ClientError::PlatformError(issues.join("; ")))
    }
}

/// Drop the IPv6 guard again (benign when it is already gone).
fn ipv6_unblock() -> Result<()> {
    let args = strings(&[
        "-6",
        "route",
        "del",
        "unreachable",
        "default",
        "metric",
        "1",
    ]);
    match run("ip", &args) {
        Ok(_) => Ok(()),
        Err(e) => {
            if ipv6_block_benign(&e.to_string()) {
                aetherlink_netstack::debug_log(&format!("ipv6 unblock benign: {e}"));
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE_JSON: &str = r#"[
        {"dst":"192.168.1.0/24","dev":"eth0","proto":"kernel","scope":"link","src":"192.168.1.10"},
        {"dst":"default","gateway":"192.168.1.1","dev":"eth0","flags":[]},
        {"dst":"10.0.0.0/8","via":"172.16.0.1","dev":"tun0"}
    ]"#;

    #[test]
    fn ip_route_json_parses_rows_and_default() {
        let rows = parse_ip_route_json(ROUTE_JSON).expect("fixture parses");
        assert_eq!(rows.len(), 3);
        let default = rows
            .iter()
            .find(|row| row.dst == "default")
            .expect("default row");
        assert_eq!(default.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(default.dev.as_deref(), Some("eth0"));
        assert_eq!(rows[0].gateway, None);
        assert_eq!(rows[2].gateway.as_deref(), Some("172.16.0.1"));
    }

    #[test]
    fn ip_route_json_rejects_non_array() {
        let err = parse_ip_route_json("{}").expect_err("object is not a table");
        assert!(err.to_string().contains("expected an array"));
    }

    #[test]
    fn resolv_nameservers_parse_in_order() {
        let body = "# comment\nnameserver 1.1.1.1\nnameserver  8.8.8.8 \nnameserver\nsearch x\n";
        assert_eq!(
            parse_resolv_nameservers(body),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
    }

    #[test]
    fn ipv6_block_tolerates_only_benign_failures() {
        for msg in [
            "Cannot find device",
            "File exists",
            "No such process",
            "Operation not supported",
            "Address family not supported",
        ] {
            assert!(ipv6_block_benign(msg), "must tolerate: {msg}");
        }
        assert!(!ipv6_block_benign("Operation not permitted"));
    }

    #[test]
    fn route_argv_builders_shape_the_ip_commands() {
        assert_eq!(
            route_add_args("1.2.3.4/32", "192.168.1.1"),
            vec!["route", "add", "1.2.3.4/32", "via", "192.168.1.1"]
        );
        assert_eq!(
            route_add_via_dev_args("0.0.0.0/1", "10.255.0.1", "aether0"),
            vec![
                "route",
                "add",
                "0.0.0.0/1",
                "via",
                "10.255.0.1",
                "dev",
                "aether0"
            ]
        );
        assert_eq!(
            route_del_args("0.0.0.0/1", "10.255.0.1"),
            vec!["route", "del", "0.0.0.0/1", "via", "10.255.0.1"]
        );
    }

    /// Unique scratch dir per test (no tempfile dep; cleaned best-effort).
    fn scratch(tag: &str) -> PathBuf {
        let name = format!("aetherlink-linux-{tag}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn force_dns_backs_up_content_and_points_at_tunnel() {
        let dir = scratch("resolv-roundtrip");
        let resolv = dir.join("resolv.conf");
        let sidecar = dir.join("state.resolv.bak");
        std::fs::write(&resolv, "nameserver 192.168.1.1\n").expect("seed resolv");

        force_dns_at(&resolv, &sidecar, "10.255.0.1").expect("force");
        assert_eq!(
            std::fs::read_to_string(&resolv).expect("tunnel resolv"),
            "nameserver 10.255.0.1\n"
        );
        let raw = std::fs::read_to_string(&sidecar).expect("sidecar");
        let saved: ResolvSidecar = serde_json::from_str(&raw).expect("sidecar json");
        assert_eq!(saved.content, "nameserver 192.168.1.1\n");
        assert_eq!(saved.symlink_target, None);

        restore_resolv_at(&resolv, &sidecar, &[]).expect("restore");
        assert_eq!(
            std::fs::read_to_string(&resolv).expect("restored resolv"),
            "nameserver 192.168.1.1\n"
        );
        assert!(!sidecar.exists(), "sidecar consumed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_resolv_without_sidecar_converges_stale_tunnel_dns() {
        let dir = scratch("resolv-stale");
        let resolv = dir.join("resolv.conf");
        let sidecar = dir.join("state.resolv.bak");

        // Fresh file, no tunnel DNS: untouched.
        std::fs::write(&resolv, "nameserver 192.168.1.1\n").expect("seed");
        restore_resolv_at(&resolv, &sidecar, &[]).expect("no-op");
        assert!(resolv.exists());

        // Stale tunnel DNS, no backup, no fallback servers: explicit error.
        std::fs::write(&resolv, "nameserver 10.255.0.1\n").expect("stale");
        let err = restore_resolv_at(&resolv, &sidecar, &[]).expect_err("stale");
        assert!(err.to_string().contains("stale tunnel DNS"));

        // Stale tunnel DNS with fallback servers: rewritten.
        let fallback = vec!["192.168.1.1".to_string()];
        restore_resolv_at(&resolv, &sidecar, &fallback).expect("fallback");
        assert_eq!(
            std::fs::read_to_string(&resolv).expect("rewritten"),
            "nameserver 192.168.1.1\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolv_sidecar_lives_next_to_the_state_file() {
        let state = Path::new("/var/lib/aetherlink/state.json");
        assert_eq!(
            resolv_sidecar(state),
            PathBuf::from("/var/lib/aetherlink/resolv.bak")
        );
    }
}
