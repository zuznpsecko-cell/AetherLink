//! Platform abstraction: real ioctls behind a trait, fake backend for tests.
//!
//! Bring-up policy (`lifecycle::up`) programs against [`Platform`], so the
//! ordering, rollback and idempotency proofs run without privileges on a
//! [`FakePlatform`]. [`RealPlatform`] dispatches to Windows (`wintun` +
//! `netsh`/`route`) or Linux (`/dev/net/tun` + `iproute2` + `resolvectl` /
//! `/etc/resolv.conf` + `iptables`/`ip6tables`).

/// Linux capture/apply helpers (pure parsers/builders + thin `ip`/`iptables` executors).
pub mod linux;
/// Windows capture/apply helpers (pure parsers + thin `route`/`netsh` builders).
pub mod windows;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[cfg(any(windows, target_os = "linux"))]
use aetherlink_netstack::tun::{previous_gateway, rollback_plan, RestoreOp};
use aetherlink_netstack::tun::{Route, Snapshot};

use crate::{ClientError, Result};

/// Bring-up step, for fault injection in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Hostname resolution.
    Resolve,
    /// IPv6 firewall protection.
    Ipv6Block,
    /// TUN device creation.
    TunUp,
    /// LAN / Wi-Fi Hotspot gateway forwarding.
    LanGateway,
    /// Server-IP pin route.
    PinRoute,
    /// Custom direct rules.
    DirectRules,
    /// Default route switch.
    DefaultViaTun,
    /// DNS forcing.
    DnsForce,
    /// Restore failure injection.
    Restore,
}

fn pending(what: &str) -> ClientError {
    ClientError::PlatformError(format!("platform apply pending: {what}"))
}

/// Treat "route already exists" as success (stale/duplicate state converges).
#[cfg(windows)]
fn tolerate_exists<T>(r: Result<T>, what: &str) -> Result<()> {
    match r {
        Ok(_) => Ok(()),
        Err(ClientError::PlatformError(msg))
            if msg.contains("already exists") || msg.contains("уже существует") =>
        {
            aetherlink_netstack::debug_log(&format!("route {what} exists, keeping"));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Default crash-recovery state file path per OS.
#[must_use]
pub fn default_state_path() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\AetherLink\state.json")
    } else {
        PathBuf::from("/var/lib/aetherlink/state.json")
    }
}

/// Privileged network operations behind one seam.
pub trait Platform: Send {
    /// Resolve a hostname (system DNS, once, pre-tunnel).
    fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>>;

    /// Capture pre-up routes + DNS.
    fn snapshot(&mut self) -> Result<Snapshot>;

    /// Block outbound IPv6 before exposing an IPv4-only tunnel.
    fn block_ipv6(&mut self) -> Result<()> {
        Err(pending("block_ipv6"))
    }

    /// Create + address the TUN device.
    fn tun_up(&mut self, name: &str, addr: Ipv4Addr, mtu: u32) -> Result<()>;

    /// Enable LAN / Wi-Fi Access Point gateway forwarding into `tun_name`.
    /// Returns whether IPv4 forwarding was already enabled before `up`.
    fn enable_lan_gateway(&mut self, _tun_name: &str, _kill_switch: bool) -> Result<bool> {
        Err(pending("enable_lan_gateway"))
    }

    /// Destroy the TUN device (default: pending).
    fn tun_down(&mut self) -> Result<()> {
        Err(pending("tun_down"))
    }

    /// Pin a route via a gateway (default: pending).
    fn pin_route(&mut self, _dest: IpAddr, _via: Ipv4Addr) -> Result<()> {
        Err(pending("pin_route"))
    }

    /// Install a direct route (default: pending).
    fn add_route(&mut self, _dest: &str, _via: Ipv4Addr) -> Result<()> {
        Err(pending("add_route"))
    }

    /// Switch the default route into TUN (default: pending).
    fn default_via_tun(&mut self) -> Result<()> {
        Err(pending("default_via_tun"))
    }

    /// Force system DNS to the tunnel resolver (default: pending).
    fn force_dns(&mut self, _dns_ip: Ipv4Addr) -> Result<()> {
        Err(pending("force_dns"))
    }

    /// Point an interface's DNS back at DHCP (default: pending).
    fn reset_dns_dhcp(&mut self, _iface: &str) -> Result<()> {
        Err(pending("reset_dns_dhcp"))
    }

    /// Restore a snapshot (default: pending).
    fn restore(&mut self, _snap: &Snapshot) -> Result<()> {
        Err(pending("restore"))
    }

    /// Replay a persisted applied-change log against its snapshot.
    fn restore_applied(&mut self, state: &aetherlink_netstack::tun::UpState) -> Result<()> {
        self.restore(&state.snapshot)
    }

    /// Physical interface captured at snapshot (DNS was/will be forced here).
    fn captured_iface(&self) -> Option<String> {
        None
    }

    /// Live TUN adapter OS ifIndex, if held (egress binding + persist).
    fn tun_ifindex(&self) -> Option<u32> {
        None
    }

    /// Crash-recovery state file path.
    fn state_path(&self) -> PathBuf {
        default_state_path()
    }
}

/// Real OS network backend (Windows + Linux).
#[derive(Debug, Default)]
pub struct RealPlatform {
    /// Routes this instance added (for `restore`).
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    added_routes: Vec<(String, String)>,
    /// Physical default interface captured at `snapshot` time.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    default_iface: Option<String>,
    /// Pre-tunnel resolved & route-pinned server IP (`attach_transport` dials this
    /// directly so post-`force_dns` connect never queries `10.255.0.1` before the pump starts).
    pinned_server: Option<IpAddr>,
    /// Live TUN session (`Arc<Mutex>` so pump threads can borrow it after attach).
    tun: Option<Arc<Mutex<aetherlink_netstack::tun::TunInterface>>>,
}

impl RealPlatform {
    /// Fresh real backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-tunnel resolved & kernel-pinned server IP, if `pin_route` succeeded.
    #[must_use]
    pub fn pinned_server_ip(&self) -> Option<IpAddr> {
        self.pinned_server
    }

    /// Shared handle to the live TUN device, if up (for pump attach).
    #[must_use]
    pub fn tun_handle(&self) -> Option<Arc<Mutex<aetherlink_netstack::tun::TunInterface>>> {
        self.tun.clone()
    }

    /// Drop the held TUN device, deleting the adapter when we are its last owner.
    #[cfg(any(windows, target_os = "linux"))]
    fn drop_tun(&mut self) -> Result<()> {
        match self.tun.take() {
            Some(tun) => match Arc::try_unwrap(tun) {
                Ok(mutex) => {
                    let iface = mutex
                        .into_inner()
                        .map_err(|_| ClientError::PlatformError("tun lock poisoned".to_string()))?;
                    iface.delete().map_err(|e| {
                        let e = ClientError::PlatformError(format!("tun down: {e}"));
                        aetherlink_netstack::debug_log(&format!("{e}"));
                        e
                    })
                }
                Err(_) => {
                    aetherlink_netstack::debug_log("tun_down: handle shared, ownership dropped");
                    Ok(())
                }
            },
            None => Ok(()),
        }
    }

    fn resolve_host_common(host: &str) -> Result<Vec<IpAddr>> {
        use std::net::ToSocketAddrs as _;
        let addrs: Vec<IpAddr> = format!("{host}:443")
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default();
        if addrs.is_empty() {
            return Err(ClientError::PlatformError(format!(
                "resolve failed: {host}"
            )));
        }
        Ok(addrs)
    }
}

#[cfg(windows)]
mod win_real {
    use super::*;

    fn run(prog: &str, args: &[String]) -> Result<String> {
        aetherlink_netstack::debug_log(&format!("run: {prog} {}", args.join(" ")));
        let out = std::process::Command::new(prog)
            .args(args)
            .output()
            .map_err(|e| ClientError::PlatformError(format!("spawn {prog}: {e}")))?;
        if !out.status.success() {
            let tail = |b: &[u8]| {
                windows::decode_cmd_output(b)
                    .chars()
                    .take(500)
                    .collect::<String>()
            };
            aetherlink_netstack::debug_log(&format!(
                "run failed: {prog} status={} out={} err={}",
                out.status,
                tail(&out.stdout),
                tail(&out.stderr)
            ));
            return Err(ClientError::PlatformError(format!(
                "{prog} failed: out={} err={}",
                tail(&out.stdout),
                tail(&out.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn delete_route_if_present(args: &[String], dest: &str, gateway: &str) -> Result<()> {
        match run("route", args) {
            Ok(_) => Ok(()),
            Err(error) => {
                let table = windows::read_route_table()?;
                if table
                    .routes
                    .iter()
                    .any(|r| r.dest == dest && r.via == gateway)
                {
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn iface_name_for(iface_ip: Ipv4Addr) -> Result<String> {
        let out = windows::read_ipconfig_text()?;
        let (_, ifaces) = windows::parse_ipconfig(&out);
        let want = iface_ip.to_string();
        ifaces
            .into_iter()
            .find(|(_, ip)| *ip == want)
            .map(|(name, _)| name)
            .ok_or_else(|| ClientError::PlatformError("interface name not found".to_string()))
    }

    impl RealPlatform {
        fn default_iface(&self) -> Result<String> {
            if let Some(name) = self.default_iface.clone() {
                return Ok(name);
            }
            let table = windows::read_route_table()?;
            let ip = table
                .default_iface_ip()
                .ok_or_else(|| ClientError::PlatformError("no default route".to_string()))?;
            iface_name_for(ip)
        }

        fn capture_default_iface() -> Result<String> {
            let table = windows::read_route_table()?;
            let ip = table
                .default_iface_ip()
                .ok_or_else(|| ClientError::PlatformError("no default route".to_string()))?;
            iface_name_for(ip)
        }

        fn restore_dns(&self, servers: &[String]) -> Result<()> {
            match self.default_iface() {
                Ok(iface) => self.restore_dns_on(&iface, servers),
                Err(e) => Err(e),
            }
        }

        fn restore_dns_on(&self, iface: &str, servers: &[String]) -> Result<()> {
            let mut issues: Vec<String> = Vec::new();
            for (i, server) in servers.iter().enumerate() {
                let mut args = windows::dns_set_args(iface, server);
                if i > 0 {
                    args[2] = "add".to_string();
                    args.remove(5);
                    args.push(format!("index={}", i + 1));
                }
                match run("netsh", &args) {
                    Ok(_) => aetherlink_netstack::debug_log(&format!("restore_dns: {server} ok")),
                    Err(e) => {
                        aetherlink_netstack::debug_log(&format!("restore_dns: {server}: {e}"));
                        issues.push(format!("dns {server}: {e}"));
                    }
                }
            }
            if issues.is_empty() {
                Ok(())
            } else {
                Err(ClientError::PlatformError(issues.join("; ")))
            }
        }
    }

    impl Platform for RealPlatform {
        fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>> {
            Self::resolve_host_common(host)
        }

        fn snapshot(&mut self) -> Result<Snapshot> {
            let table = windows::read_route_table()?;
            let dns = windows::read_dns()?;
            let iface = Self::capture_default_iface()?;
            aetherlink_netstack::debug_log(&format!("snapshot: default_iface={iface} dns={dns:?}"));
            self.default_iface = Some(iface);
            Ok(Snapshot {
                routes: table.routes,
                dns_servers: dns,
            })
        }

        fn block_ipv6(&mut self) -> Result<()> {
            run("powershell.exe", &windows::ipv6_block_args()).map(|_| ())
        }

        fn enable_lan_gateway(&mut self, _tun_name: &str, _kill_switch: bool) -> Result<bool> {
            // LAN/Hotspot sharing is a Linux gateway feature; no-op on Windows.
            Ok(false)
        }

        fn tun_up(&mut self, name: &str, addr: Ipv4Addr, mtu: u32) -> Result<()> {
            let iface = aetherlink_netstack::tun::TunInterface::open(name)
                .map_err(|e| ClientError::PlatformError(format!("tun open: {e}")))?;
            let enable_args = windows::iface_admin_args(name, true)?;
            let metric_args = windows::iface_metric_args(name, windows::TUN_IFACE_METRIC)?;
            let addr_args = windows::tun_addr_args(name, &addr.to_string(), 30)?;
            for args in [&enable_args, &metric_args, &addr_args] {
                let mut last_err =
                    ClientError::PlatformError("tun bring-up: no attempts".to_string());
                let mut done = false;
                for _ in 0..10 {
                    match run("netsh", args).map(|_| ()) {
                        Ok(()) => {
                            done = true;
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                            std::thread::sleep(std::time::Duration::from_millis(500));
                        }
                    }
                }
                if !done {
                    return Err(ClientError::PlatformError(format!(
                        "tun {name}: {last_err}"
                    )));
                }
            }
            if let Ok(mtu_args) = windows::subiface_mtu_args(name, mtu) {
                if let Err(e) = run("netsh", &mtu_args) {
                    aetherlink_netstack::debug_log(&format!(
                        "tun_up: best-effort mtu skipped: {e}"
                    ));
                }
            }
            self.tun = Some(Arc::new(Mutex::new(iface)));
            aetherlink_netstack::debug_log(&format!("tun_up: {name} session held"));
            Ok(())
        }

        fn tun_down(&mut self) -> Result<()> {
            self.pinned_server = None;
            self.drop_tun()
        }

        fn captured_iface(&self) -> Option<String> {
            self.default_iface.clone()
        }

        fn tun_ifindex(&self) -> Option<u32> {
            self.tun
                .as_ref()
                .and_then(|t| t.lock().ok())
                .and_then(|g| g.adapter_index().ok())
        }

        fn pin_route(&mut self, dest: IpAddr, via: Ipv4Addr) -> Result<()> {
            let server_ip = dest;
            let dest = match dest {
                IpAddr::V4(ip) => format!("{ip}/32"),
                IpAddr::V6(_) => {
                    return Err(ClientError::PlatformError(
                        "ipv6 pin routes pending".to_string(),
                    ));
                }
            };
            let args = windows::route_add_args(&dest, &via.to_string())?;
            tolerate_exists(run("route", &args), &format!("pin {dest}"))?;
            self.pinned_server = Some(server_ip);
            self.added_routes.push((dest, via.to_string()));
            Ok(())
        }

        fn add_route(&mut self, dest: &str, via: Ipv4Addr) -> Result<()> {
            let cidr = if dest.contains('/') || dest.parse::<Ipv4Addr>().is_ok() {
                if dest.contains('/') {
                    dest.to_string()
                } else {
                    format!("{dest}/32")
                }
            } else {
                return Err(ClientError::PlatformError(format!(
                    "ip ranges unsupported, split it: {dest}"
                )));
            };
            let args = windows::route_add_args(&cidr, &via.to_string())?;
            tolerate_exists(run("route", &args), &format!("route {cidr}"))?;
            self.added_routes.push((cidr, via.to_string()));
            Ok(())
        }

        fn default_via_tun(&mut self) -> Result<()> {
            let gw = crate::lifecycle::VIRTUAL_DNS_IP;
            let ifindex = self.tun_ifindex().ok_or_else(|| {
                ClientError::PlatformError("no live TUN for default route".to_string())
            })?;
            for dest in ["0.0.0.0/1", "128.0.0.0/1"] {
                let args = windows::route_add_if_args(dest, &gw.to_string(), ifindex)?;
                tolerate_exists(run("route", &args), &format!("default-via-tun {dest}"))?;
                self.added_routes.push((dest.to_string(), gw.to_string()));
            }
            Ok(())
        }

        fn force_dns(&mut self, dns_ip: Ipv4Addr) -> Result<()> {
            let iface = self.default_iface()?;
            aetherlink_netstack::debug_log(&format!("force_dns: {dns_ip} on {iface}"));
            let args = windows::dns_set_args(&iface, &dns_ip.to_string());
            run("netsh", &args)?;
            Ok(())
        }

        fn reset_dns_dhcp(&mut self, iface: &str) -> Result<()> {
            let iface = if iface.is_empty() {
                self.default_iface()?
            } else {
                iface.to_string()
            };
            aetherlink_netstack::debug_log(&format!("reset_dns_dhcp: {iface} -> dhcp"));
            run("netsh", &windows::dns_dhcp_args(&iface))?;
            Ok(())
        }

        fn restore(&mut self, snap: &Snapshot) -> Result<()> {
            self.pinned_server = None;
            let mut added = std::mem::take(&mut self.added_routes);
            added.reverse();
            for (dest, gw) in added {
                if let Ok(args) = windows::route_delete_args(&dest, &gw) {
                    match run("route", &args) {
                        Ok(_) => {
                            aetherlink_netstack::debug_log(&format!("restore: del {dest} ok"));
                        }
                        Err(e) => {
                            aetherlink_netstack::debug_log(&format!("restore: del {dest}: {e}"));
                        }
                    }
                }
            }
            let _ = self.restore_dns(&snap.dns_servers);
            Ok(())
        }

        fn restore_applied(&mut self, state: &aetherlink_netstack::tun::UpState) -> Result<()> {
            let snap = &state.snapshot;
            let mut issues: Vec<String> = Vec::new();
            for op in rollback_plan(&state.applied) {
                let r = match &op {
                    RestoreOp::RemoveIpv6Block => {
                        run("powershell.exe", &windows::ipv6_unblock_args()).map(|_| ())
                    }
                    RestoreOp::RemoveLanGateway { .. } => Ok(()),
                    RestoreOp::RemoveDefaultViaTun => {
                        let gw = crate::lifecycle::VIRTUAL_DNS_IP.to_string();
                        let ifindex = state.tun_ifindex.or_else(|| self.tun_ifindex());
                        let mut last = Ok(());
                        for dest in ["0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/0"] {
                            let built = match ifindex {
                                Some(idx) => windows::route_delete_if_args(dest, &gw, idx),
                                None => windows::route_delete_args(dest, &gw),
                            };
                            match built {
                                Ok(args) => match delete_route_if_present(&args, dest, &gw) {
                                    Ok(()) => {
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
                                },
                                Err(e) => {
                                    if dest != "0.0.0.0/0" {
                                        last = Err(e);
                                    }
                                }
                            }
                        }
                        last
                    }
                    RestoreOp::RemovePinnedRoute(dest) => match previous_gateway(snap) {
                        Some(gw) => {
                            let cidr = if dest.contains('/') {
                                dest.clone()
                            } else if dest.parse::<Ipv4Addr>().is_ok() {
                                format!("{dest}/32")
                            } else {
                                issues.push(format!("skip unparsable route {dest}"));
                                continue;
                            };
                            match windows::route_delete_args(&cidr, &gw.to_string()) {
                                Ok(args) => delete_route_if_present(&args, &cidr, &gw.to_string()),
                                Err(e) => Err(e),
                            }
                        }
                        None => {
                            issues.push(format!("no previous gateway for {dest}"));
                            continue;
                        }
                    },
                    RestoreOp::TunDown(_name) => self.drop_tun(),
                    RestoreOp::RestoreDns(servers) => {
                        if state.dns_iface.is_empty() {
                            self.restore_dns(servers)
                        } else {
                            self.restore_dns_on(&state.dns_iface, servers)
                        }
                    }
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
    }
}

#[cfg(target_os = "linux")]
mod linux_real {
    use super::*;

    fn delete_route_idempotent(args: &[String], cidr: &str) -> Result<()> {
        match linux::run_checked("ip", args) {
            Ok(_) => Ok(()),
            Err(err) => {
                // After a process crash (`SIGKILL`), the kernel destroys `aether0`
                // and flushes its routes automatically; confirm the route is gone.
                // capture_routes deliberately hides aether0 routes. Using it
                // here would report success even if a live /1 failed to delete.
                let remaining = linux::run_checked(
                    "ip",
                    &[
                        "-4".into(),
                        "route".into(),
                        "show".into(),
                        "exact".into(),
                        linux::normalize_cidr(cidr),
                    ],
                )?;
                if !remaining.trim().is_empty() {
                    Err(err)
                } else {
                    Ok(())
                }
            }
        }
    }

    impl Platform for RealPlatform {
        fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>> {
            Self::resolve_host_common(host)
        }

        fn snapshot(&mut self) -> Result<Snapshot> {
            let table = linux::capture_routes()?;
            if table.default_gateway.is_none() {
                return Err(ClientError::PlatformError(
                    "no physical IPv4 default route found".to_string(),
                ));
            }
            let dns = linux::read_dns(table.default_iface.as_deref())?;
            aetherlink_netstack::debug_log(&format!(
                "linux snapshot: default_iface={:?} gw={:?} dns={dns:?}",
                table.default_iface, table.default_gateway
            ));
            self.default_iface = table.default_iface;
            Ok(Snapshot {
                routes: table.routes,
                dns_servers: dns,
            })
        }

        fn block_ipv6(&mut self) -> Result<()> {
            linux::block_ipv6()
        }

        fn enable_lan_gateway(&mut self, tun_name: &str, kill_switch: bool) -> Result<bool> {
            linux::enable_lan_gateway(tun_name, self.default_iface.as_deref(), kill_switch)
        }

        fn tun_up(&mut self, name: &str, _addr: Ipv4Addr, mtu: u32) -> Result<()> {
            let iface = aetherlink_netstack::tun::TunInterface::open_with(
                &aetherlink_netstack::tun::TunConfig {
                    name: name.to_string(),
                    mtu,
                },
            )
            .map_err(|e| ClientError::PlatformError(format!("tun open: {e}")))?;

            linux::configure_tun_link(name, mtu)?;
            self.tun = Some(Arc::new(Mutex::new(iface)));
            aetherlink_netstack::debug_log(&format!("linux tun_up: {name} mtu={mtu} ready"));
            Ok(())
        }

        fn tun_down(&mut self) -> Result<()> {
            self.pinned_server = None;
            let res = self.drop_tun();
            if std::path::Path::new("/sys/class/net/aether0").exists() {
                let _ = linux::run_checked("ip", &linux::tun_del_args("aether0"));
            }
            res
        }

        fn captured_iface(&self) -> Option<String> {
            self.default_iface.clone()
        }

        fn tun_ifindex(&self) -> Option<u32> {
            self.tun
                .as_ref()
                .and_then(|t| t.lock().ok())
                .and_then(|g| g.adapter_index().ok())
        }

        fn pin_route(&mut self, dest: IpAddr, via: Ipv4Addr) -> Result<()> {
            let cidr = match dest {
                IpAddr::V4(ip) => format!("{ip}/32"),
                IpAddr::V6(_) => {
                    return Err(ClientError::PlatformError(
                        "ipv6 pin routes unsupported".to_string(),
                    ));
                }
            };
            let args = linux::route_replace_args(&cidr, via, self.default_iface.as_deref());
            linux::run_checked("ip", &args)?;
            self.pinned_server = Some(dest);
            self.added_routes.push((cidr, via.to_string()));
            Ok(())
        }

        fn add_route(&mut self, dest: &str, via: Ipv4Addr) -> Result<()> {
            let cidr = if dest.contains('/') || dest.parse::<Ipv4Addr>().is_ok() {
                linux::normalize_cidr(dest)
            } else {
                return Err(ClientError::PlatformError(format!(
                    "ip ranges unsupported, split it: {dest}"
                )));
            };
            let args = linux::route_replace_args(&cidr, via, self.default_iface.as_deref());
            linux::run_checked("ip", &args)?;
            self.added_routes.push((cidr, via.to_string()));
            Ok(())
        }

        fn default_via_tun(&mut self) -> Result<()> {
            let gw = linux::TUN_GW.to_string();
            for cmd in linux::default_via_tun_cmds("aether0") {
                linux::run_checked("ip", &cmd)?;
            }
            self.added_routes
                .push(("0.0.0.0/1".to_string(), gw.clone()));
            self.added_routes.push(("128.0.0.0/1".to_string(), gw));
            Ok(())
        }

        fn force_dns(&mut self, dns_ip: Ipv4Addr) -> Result<()> {
            let path = self.state_path();
            linux::force_dns(&path, "aether0", dns_ip, self.default_iface.as_deref())
        }

        fn reset_dns_dhcp(&mut self, iface: &str) -> Result<()> {
            let target = if iface.is_empty() {
                self.default_iface.clone().unwrap_or_default()
            } else {
                iface.to_string()
            };
            linux::reset_dns_dhcp(&self.state_path(), &target)
        }

        fn restore(&mut self, snap: &Snapshot) -> Result<()> {
            self.pinned_server = None;
            let mut added = std::mem::take(&mut self.added_routes);
            added.reverse();
            for (dest, _) in added {
                let args = linux::route_del_args(&dest);
                let _ = linux::run_checked("ip", &args);
            }
            let _ = linux::restore_dns(
                &self.state_path(),
                "aether0",
                self.default_iface.as_deref(),
                &snap.dns_servers,
            );
            Ok(())
        }

        fn restore_applied(&mut self, state: &aetherlink_netstack::tun::UpState) -> Result<()> {
            let mut issues: Vec<String> = Vec::new();
            let state_path = self.state_path();
            for op in rollback_plan(&state.applied) {
                let r = match &op {
                    RestoreOp::RemoveIpv6Block => linux::unblock_ipv6(),
                    RestoreOp::RemoveLanGateway { prev_ip_forward } => {
                        linux::disable_lan_gateway(*prev_ip_forward)
                    }
                    RestoreOp::RemoveDefaultViaTun => {
                        let cmds = linux::remove_default_via_tun_cmds("aether0");
                        let r1 = delete_route_idempotent(&cmds[0], "0.0.0.0/1");
                        let r2 = delete_route_idempotent(&cmds[1], "128.0.0.0/1");
                        r1.and(r2)
                    }
                    RestoreOp::RemovePinnedRoute(dest) => {
                        if dest.contains('/') || dest.parse::<Ipv4Addr>().is_ok() {
                            let cidr = linux::normalize_cidr(dest);
                            let args = linux::route_del_args(&cidr);
                            let _ = previous_gateway(&state.snapshot);
                            delete_route_idempotent(&args, &cidr)
                        } else {
                            issues.push(format!("skip unparsable route {dest}"));
                            continue;
                        }
                    }
                    RestoreOp::TunDown(name) => {
                        let res = self.drop_tun();
                        if std::path::Path::new(&format!("/sys/class/net/{name}")).exists() {
                            let _ = linux::run_checked("ip", &linux::tun_del_args(name));
                        }
                        res
                    }
                    RestoreOp::RestoreDns(servers) => {
                        let phys = if state.dns_iface.is_empty() {
                            self.default_iface.as_deref()
                        } else {
                            Some(state.dns_iface.as_str())
                        };
                        linux::restore_dns(&state_path, "aether0", phys, servers)
                    }
                };
                match r {
                    Ok(()) => aetherlink_netstack::debug_log(&format!("linux replay: {op:?} ok")),
                    Err(e) => {
                        aetherlink_netstack::debug_log(&format!("linux replay: {op:?}: {e}"));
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
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
impl Platform for RealPlatform {
    fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        Self::resolve_host_common(host)
    }

    fn snapshot(&mut self) -> Result<Snapshot> {
        Err(pending(
            "snapshot requires desktop OS (use Android VpnService)",
        ))
    }

    fn tun_up(&mut self, _name: &str, _addr: Ipv4Addr, _mtu: u32) -> Result<()> {
        Err(pending(
            "tun_up requires desktop OS (use Android VpnService)",
        ))
    }
}

/// In-memory fake backend: records every call, injects step failures.
pub struct FakePlatform {
    routes: HashMap<String, String>,
    dns: Vec<String>,
    tun: bool,
    lan_gateway: bool,
    pinned: Vec<String>,
    log: Vec<String>,
    fail_at: Option<Step>,
    state_path: PathBuf,
}

impl FakePlatform {
    /// Backend whose TUN open always fails (unprivileged simulation).
    #[must_use]
    pub fn no_privilege(state_path: PathBuf) -> Self {
        Self::failing_at(Step::TunUp, state_path)
    }

    /// Fully working backend.
    #[must_use]
    pub fn working(state_path: PathBuf) -> Self {
        Self {
            routes: [("default".to_string(), "192.168.1.1".to_string())].into(),
            dns: vec!["192.168.1.1".to_string()],
            tun: false,
            lan_gateway: false,
            pinned: Vec::new(),
            log: Vec::new(),
            fail_at: None,
            state_path,
        }
    }

    /// Add a pre-existing route for policy validation tests.
    #[must_use]
    pub fn with_route(mut self, dest: &str, via: &str) -> Self {
        self.routes.insert(dest.to_string(), via.to_string());
        self
    }

    /// Backend with preset DNS servers (stale-state simulations).
    #[must_use]
    pub fn with_dns(mut self, dns: Vec<String>) -> Self {
        self.dns = dns;
        self
    }

    /// Backend failing exactly at `step`.
    #[must_use]
    pub fn failing_at(step: Step, state_path: PathBuf) -> Self {
        let mut fake = Self::working(state_path);
        fake.fail_at = Some(step);
        fake
    }

    fn fail(&mut self, step: Step) -> Result<()> {
        self.log.push(format!("attempt:{step:?}"));
        if self.fail_at == Some(step) {
            return Err(ClientError::PlatformError(format!(
                "injected failure at {step:?}"
            )));
        }
        Ok(())
    }

    /// Current routing table view.
    #[must_use]
    pub fn routes(&self) -> &HashMap<String, String> {
        &self.routes
    }

    /// Current DNS servers view.
    #[must_use]
    pub fn dns(&self) -> &Vec<String> {
        &self.dns
    }

    /// Whether the TUN device exists.
    #[must_use]
    pub fn tun_exists(&self) -> bool {
        self.tun
    }

    /// Whether LAN / Wi-Fi Hotspot gateway forwarding is currently active.
    #[must_use]
    pub fn lan_gateway_active(&self) -> bool {
        self.lan_gateway
    }

    /// Whether `ip` was pinned direct.
    #[must_use]
    pub fn has_pinned(&self, ip: &str) -> bool {
        self.pinned.iter().any(|p| p == ip)
    }

    /// Ordered call log (`apply:*` = mutations).
    #[must_use]
    pub fn call_log(&self) -> &[String] {
        &self.log
    }

    /// Number of applied mutations.
    #[must_use]
    pub fn applied_count(&self) -> usize {
        self.log.iter().filter(|c| c.starts_with("apply:")).count()
    }
}

impl Platform for FakePlatform {
    fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        self.fail(Step::Resolve)?;
        self.log.push(format!("resolve {host}"));
        Ok(vec!["93.184.216.34".parse().expect("fixed test ip")])
    }

    fn snapshot(&mut self) -> Result<Snapshot> {
        self.log.push("snapshot".to_string());
        Ok(Snapshot {
            routes: self
                .routes
                .iter()
                .map(|(dest, via)| Route {
                    dest: dest.clone(),
                    via: via.clone(),
                })
                .collect(),
            dns_servers: self.dns.clone(),
        })
    }

    fn block_ipv6(&mut self) -> Result<()> {
        self.fail(Step::Ipv6Block)?;
        self.log.push("apply:block_ipv6".to_string());
        Ok(())
    }

    fn tun_up(&mut self, name: &str, _addr: Ipv4Addr, _mtu: u32) -> Result<()> {
        self.fail(Step::TunUp)?;
        self.tun = true;
        self.log.push(format!("apply:tun_up {name}"));
        Ok(())
    }

    fn enable_lan_gateway(&mut self, tun_name: &str, kill_switch: bool) -> Result<bool> {
        self.fail(Step::LanGateway)?;
        self.lan_gateway = true;
        self.log
            .push(format!("apply:lan_gateway {tun_name} ks={kill_switch}"));
        Ok(false)
    }

    fn tun_down(&mut self) -> Result<()> {
        self.tun = false;
        self.log.push("apply:tun_down".to_string());
        Ok(())
    }

    fn pin_route(&mut self, dest: IpAddr, via: Ipv4Addr) -> Result<()> {
        self.fail(Step::PinRoute)?;
        self.pinned.push(dest.to_string());
        self.routes.insert(dest.to_string(), via.to_string());
        self.log.push(format!("apply:pin_route {dest} via {via}"));
        Ok(())
    }

    fn add_route(&mut self, dest: &str, via: Ipv4Addr) -> Result<()> {
        self.fail(Step::DirectRules)?;
        self.routes.insert(dest.to_string(), via.to_string());
        self.log.push(format!("apply:route {dest} via {via}"));
        Ok(())
    }

    fn default_via_tun(&mut self) -> Result<()> {
        self.fail(Step::DefaultViaTun)?;
        self.routes.insert("default".to_string(), "tun".to_string());
        self.log.push("apply:default_via_tun".to_string());
        Ok(())
    }

    fn force_dns(&mut self, dns_ip: Ipv4Addr) -> Result<()> {
        self.fail(Step::DnsForce)?;
        self.dns = vec![dns_ip.to_string()];
        self.log.push(format!("apply:force_dns {dns_ip}"));
        Ok(())
    }

    fn reset_dns_dhcp(&mut self, iface: &str) -> Result<()> {
        self.fail(Step::DnsForce)?;
        self.dns = vec!["192.168.1.1".to_string()];
        self.log.push(format!("apply:dns_dhcp {iface}"));
        Ok(())
    }

    fn restore(&mut self, snap: &Snapshot) -> Result<()> {
        self.fail(Step::Restore)?;
        self.routes = snap
            .routes
            .iter()
            .map(|r| (r.dest.clone(), r.via.clone()))
            .collect();
        self.dns.clone_from(&snap.dns_servers);
        self.tun = false;
        self.lan_gateway = false;
        self.pinned.clear();
        self.log.push("restore".to_string());
        Ok(())
    }

    fn state_path(&self) -> PathBuf {
        self.state_path.clone()
    }
}
