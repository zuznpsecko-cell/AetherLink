//! Platform abstraction: real ioctls behind a trait, fake backend for tests.
//!
//! Bring-up policy (`lifecycle::up`) programs against [`Platform`], so the
//! ordering, rollback and idempotency proofs run without privileges on a
//! [`FakePlatform`]. [`RealPlatform`] implements what needs no privileges
//! today (DNS resolution) and fails the rest with an explicit pending error
//! instead of silently no-op'ing.

/// Linux capture/apply helpers (`ip`, resolv.conf, nmcli hotspot): compiled
/// on every target like `windows` so call sites stay `cfg!`-runtime splits.
pub mod linux;
/// Windows capture/apply helpers (pure parsers + thin `route`/`netsh` builders).
pub mod windows;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aetherlink_netstack::tun::{bringup_backoff, previous_gateway, RestoreOp, ReusableAdapter};
use aetherlink_netstack::tun::{rollback_plan, Route, Snapshot, BRINGUP_ATTEMPTS};

use crate::config::HotspotConfig;
use crate::{ClientError, Result};

/// Bring-up step, for fault injection in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Hostname resolution.
    Resolve,
    /// IPv6 firewall protection.
    Ipv6Block,
    /// Waiting for the async IPv6 firewall command.
    Ipv6Wait,
    /// TUN device creation.
    TunUp,
    /// Server-IP pin route.
    PinRoute,
    /// Custom direct rules.
    DirectRules,
    /// Default route switch.
    DefaultViaTun,
    /// DNS forcing.
    DnsForce,
    /// WiFi hotspot sharing the tunnelled traffic (Linux).
    Hotspot,
    /// Restore failure injection.
    Restore,
}

fn pending(what: &str) -> ClientError {
    ClientError::PlatformError(format!("platform apply pending: {what}"))
}

/// Treat "route already exists" as success (stale/duplicate state converges).
///
/// Narrow match on purpose: only "already exists" (EN) / "уже существует"
/// (RU) pass; every other failure still aborts `up`.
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

    /// Current system DNS servers, without capturing routes.
    ///
    /// Used to detect stale tunnel DNS before resolving. The default keeps
    /// old backends working by taking a full snapshot; desktop and the fake
    /// override it so the heal path never pays for `route print`.
    fn dns_servers(&mut self) -> Result<Vec<String>> {
        self.snapshot().map(|s| s.dns_servers)
    }

    /// Block outbound IPv6 before exposing an IPv4-only tunnel.
    fn block_ipv6(&mut self) -> Result<()> {
        Err(pending("block_ipv6"))
    }

    /// Start the IPv6 block without waiting for the firewall command.
    ///
    /// The default keeps old backends synchronous: begin runs [`Self::block_ipv6`]
    /// and [`Self::block_ipv6_wait`] has nothing left to do.
    fn block_ipv6_begin(&mut self) -> Result<()> {
        self.block_ipv6()
    }

    /// Wait for a block started by [`Self::block_ipv6_begin`].
    ///
    /// Called before the default route switch, so a slow PowerShell never
    /// sits on the critical path between the TUN and the pin/direct routes.
    fn block_ipv6_wait(&mut self) -> Result<()> {
        Ok(())
    }

    /// Create + address the TUN device.
    fn tun_up(&mut self, name: &str, addr: Ipv4Addr, mtu: u32) -> Result<()>;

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
    ///
    /// Self-heal for stale tunnel DNS: a teardown that died before writing
    /// (or after losing) its state file leaves `10.255.0.1` behind, and both
    /// `up` and `cleanup` would otherwise dead-end with "run cleanup first"
    /// while cleanup itself has nothing to replay.
    fn reset_dns_dhcp(&mut self, _iface: &str) -> Result<()> {
        Err(pending("reset_dns_dhcp"))
    }

    /// Start the WiFi hotspot sharing the tunnelled traffic (default: not
    /// supported here — only the Linux backend runs NetworkManager).
    fn hotspot_up(&mut self, _hotspot: &HotspotConfig) -> Result<()> {
        let msg = "hotspot requires Linux (NetworkManager nmcli)".to_string();
        Err(ClientError::PlatformError(msg))
    }

    /// Stop the hotspot again. Default: nothing to do (no sidecar was ever
    /// written), so legacy platforms keep their cleanup path unchanged.
    fn hotspot_down(&mut self) -> Result<()> {
        Ok(())
    }

    /// Restore a snapshot (default: pending).
    fn restore(&mut self, _snap: &Snapshot) -> Result<()> {
        Err(pending("restore"))
    }

    /// Replay a persisted applied-change log against its snapshot.
    ///
    /// Crash-recovery path (`down` after a crash uses a fresh platform, so
    /// per-instance state like `added_routes` is empty — the file is the
    /// only truth). DNS goes back to `state.dns_iface` (persisted at `up`,
    /// never re-derived: the default route may point elsewhere by now).
    /// Default: legacy full restore, ignoring the log.
    fn restore_applied(&mut self, state: &aetherlink_netstack::tun::UpState) -> Result<()> {
        self.restore(&state.snapshot)
    }

    /// Physical interface captured at snapshot (DNS was/will be forced here).
    fn captured_iface(&self) -> Option<String> {
        None
    }

    /// Live TUN adapter Win32 ifIndex, if held (egress binding + persist).
    fn tun_ifindex(&self) -> Option<u32> {
        None
    }

    /// Crash-recovery state file path.
    fn state_path(&self) -> PathBuf {
        default_state_path()
    }
}

/// Real platform: genuinely privilege-free operations only.
#[derive(Debug, Default)]
pub struct RealPlatform {
    /// Routes this instance added (for `restore`).
    added_routes: Vec<(String, String)>,
    /// Physical default interface captured at `snapshot` time (before any
    /// mutation moves the default route into TUN).
    default_iface: Option<String>,
    /// Live TUN session, held for the whole `up` (dropping it ends the
    /// wintun session and the device goes dark, so it must outlive `up`).
    /// Shared (`Arc<Mutex>`) so pump threads can borrow it after attach.
    tun: Option<Arc<Mutex<aetherlink_netstack::tun::TunInterface>>>,
    /// Physical gateway captured at snapshot time; the sink for lazy
    /// domain-direct `/32` routes installed by the DNS split.
    up_gateway: Option<Ipv4Addr>,
    /// `full_tunnel.reuse_adapter`: keep the adapter between sessions.
    reuse_adapter: bool,
    /// Adapter parked by `drop_tun` for the next `tun_up` (reuse only).
    parked_adapter: Option<ReusableAdapter>,
    /// Running `powershell.exe` that creates the IPv6 block rule (P7b).
    /// Started before TUN bring-up and joined before the default route.
    pending_ipv6: Option<std::process::Child>,
}

impl RealPlatform {
    /// Fresh real backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opt into keeping the Wintun adapter between sessions.
    #[must_use]
    pub fn with_reuse_adapter(mut self, reuse: bool) -> Self {
        self.reuse_adapter = reuse;
        self
    }
}

impl Drop for RealPlatform {
    fn drop(&mut self) {
        // A panic between begin and wait must not leave PowerShell creating
        // the firewall rule after the caller has already rolled back.
        if let Some(mut child) = self.pending_ipv6.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Build a background network utility without flashing a console in the GUI.
/// Keep stdout/stderr available to callers for diagnostics; only suppress the
/// Windows console window, not errors or process exit codes.
fn background_command(prog: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut command = std::process::Command::new(prog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Render command args for the debug log with secrets masked: the argument
/// after a `password` token (nmcli hotspot creation) and any `key=value`
/// whose key looks secret. Debug logs get pasted into bug reports, so the
/// WPA password must never reach one via the `run:` trace.
fn redacted_args(args: &[String]) -> String {
    let mut out = Vec::with_capacity(args.len());
    for (i, arg) in args.iter().enumerate() {
        let prev_is_secret_key = i > 0 && {
            let prev = args[i - 1].trim_start_matches('-');
            prev.eq_ignore_ascii_case("password") || prev.eq_ignore_ascii_case("psk")
        };
        let inline_secret = arg.split_once('=').is_some_and(|(k, _)| {
            let key = k.trim_start_matches('-');
            key.eq_ignore_ascii_case("password") || key.eq_ignore_ascii_case("psk")
        });
        if prev_is_secret_key || inline_secret {
            out.push("***".to_string());
        } else {
            out.push(arg.clone());
        }
    }
    out.join(" ")
}

/// Run a background command and trace its launch/finish.
///
/// Every child process goes through this helper, so a debug log's `run:`
/// lines are an exact process count for the baseline measurement (the
/// `route`/`ipconfig` readers bypassed `run` before).
pub(crate) fn run_output(prog: &str, args: &[String]) -> Result<std::process::Output> {
    aetherlink_netstack::debug_log(&format!("run: {prog} {}", redacted_args(args)));
    let started = std::time::Instant::now();
    let out = background_command(prog)
        .args(args)
        .output()
        .map_err(|e| ClientError::PlatformError(format!("spawn {prog}: {e}")))?;
    aetherlink_netstack::debug_log(&format!(
        "run-done: {prog} {}ms",
        started.elapsed().as_millis()
    ));
    Ok(out)
}

/// Build the short, locale-safe error for a failed child process.
fn failed_output(prog: &str, out: &std::process::Output) -> ClientError {
    // netsh diagnostics go to stdout in the OEM page (cp866 here):
    // decode properly or the message is mojibake.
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
    ClientError::PlatformError(format!(
        "{prog} failed: out={} err={}",
        tail(&out.stdout),
        tail(&out.stderr)
    ))
}

/// Run a command, returning stdout or a named error (both streams kept short).
///
/// `pub(crate)` for the hotspot backend, which lives outside this module.
pub(crate) fn run(prog: &str, args: &[String]) -> Result<String> {
    let out = run_output(prog, args)?;
    if !out.status.success() {
        return Err(failed_output(prog, &out));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Install one lazy domain-direct `/32` route and journal it for cleanup.
///
/// The DNS split runs inside the pump thread after `up` has already written
/// the initial recovery log, so the new route is appended to that same file:
/// `down`/`force_cleanup` replay it like any bring-up direct route.
pub(crate) fn add_runtime_direct(
    ip: Ipv4Addr,
    via: Ipv4Addr,
    state_path: &std::path::Path,
) -> Result<()> {
    use aetherlink_netstack::tun::{AppliedChange, UpState};

    let dest = format!("{ip}/32");
    if cfg!(target_os = "linux") {
        tolerate_exists(
            run("ip", &linux::route_add_args(&dest, &via.to_string())),
            &format!("split {dest}"),
        )?;
    } else {
        let args = windows::route_add_args(&dest, &via.to_string())?;
        tolerate_exists(run("route", &args), &format!("split {dest}"))?;
    }
    // Journal before reporting success: a direct route that `down` cannot
    // replay would outlive the tunnel and keep bypassing it for this IP.
    // If the journal is unreadable/unwritable, roll the just-added route
    // back and fail -- the caller (DNS split) then keeps the traffic
    // tunnelled instead of leaking it direct behind a missing journal.
    let journaled = (|| -> Result<()> {
        let mut state = UpState::load(state_path).map_err(|e| {
            ClientError::PlatformError(format!(
                "dns-split: state journal unreadable ({e}); refusing unjournaled direct route for {dest}"
            ))
        })?;
        let entry = AppliedChange::DirectRoute(dest.clone());
        if !state.applied.contains(&entry) {
            state.applied.push(entry);
            state.save(state_path).map_err(ClientError::from)?;
        }
        Ok(())
    })();
    if let Err(e) = journaled {
        aetherlink_netstack::debug_log(&format!(
            "dns-split: journaling {ip}/32 failed ({e}); rolling the route back"
        ));
        if cfg!(target_os = "linux") {
            let _ = run("ip", &linux::route_del_args(&dest, &via.to_string()));
        } else if let Ok(args) = windows::route_delete_args(&dest, &via.to_string()) {
            let _ = run("route", &args);
        }
        return Err(e);
    }
    Ok(())
}

// Route deletion is idempotent: a previous cleanup may have removed a row
// before another operation failed. Never mistake an unqueryable table for an
// absent route, or cleanup could discard the recovery log.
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

/// Resolve the local interface name owning `iface_ip` via a fresh ipconfig.
///
/// Used by the `default_iface()` fallback (no snapshot yet); `snapshot`
/// itself reuses the single `ipconfig` text it already read.
fn iface_name_for(iface_ip: Ipv4Addr) -> Result<String> {
    let out = windows::read_ipconfig_text()?;
    windows::iface_name_in(&out, iface_ip)
        .ok_or_else(|| ClientError::PlatformError("interface name not found".to_string()))
}

impl RealPlatform {
    /// Interface name owning the default route (for `netsh` DNS targeting).
    fn default_iface(&self) -> Result<String> {
        if let Some(name) = self.default_iface.clone() {
            return Ok(name);
        }
        Self::capture_default_iface()
    }

    /// Physical default interface name right now (pre-mutation calls only).
    fn capture_default_iface() -> Result<String> {
        let table = windows::read_route_table()?;
        let ip = table
            .default_iface_ip()
            .ok_or_else(|| ClientError::PlatformError("no default route".to_string()))?;
        iface_name_for(ip)
    }

    /// Shared handle to the live TUN device, if up (for pump attach).
    #[must_use]
    pub fn tun_handle(&self) -> Option<Arc<Mutex<aetherlink_netstack::tun::TunInterface>>> {
        self.tun.clone()
    }

    /// Physical gateway captured by the last successful `snapshot`.
    ///
    /// `None` before `up` (or when the machine had no default route), which
    /// disables lazy domain-direct routes instead of guessing a gateway.
    #[must_use]
    pub fn up_gateway(&self) -> Option<Ipv4Addr> {
        self.up_gateway
    }

    /// Drop the held TUN device, deleting the adapter when we are its last
    /// owner (pump stopped beforehand in the normal path; a shared handle
    /// just ends our ownership and reports it).
    fn drop_tun(&mut self) -> Result<()> {
        match self.tun.take() {
            Some(tun) => match Arc::try_unwrap(tun) {
                Ok(mutex) => {
                    let iface = mutex
                        .into_inner()
                        .map_err(|_| ClientError::PlatformError("tun lock poisoned".to_string()))?;
                    if self.reuse_adapter {
                        // End the session only: the pooled adapter skips the
                        // expensive create + friendly-name sync next time.
                        return iface
                            .park()
                            .map(|parked| {
                                aetherlink_netstack::debug_log(&format!(
                                    "tun_down: parked adapter '{}' for reuse",
                                    parked.name()
                                ));
                                self.parked_adapter = Some(parked);
                            })
                            .map_err(ClientError::from);
                    }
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
}

impl Platform for RealPlatform {
    fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        // Port is irrelevant; resolution is the goal (also covers IP literals).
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

    fn snapshot(&mut self) -> Result<Snapshot> {
        if cfg!(target_os = "linux") {
            return linux::snapshot(self);
        }
        // Single pass: one `route print` + one `ipconfig /all` feed both the
        // route table and the adapter name/DNS (previously 8 child processes).
        let table = windows::read_route_table()?;
        let ipconfig = windows::read_ipconfig_text()?;
        let (dns, _) = windows::parse_ipconfig(&ipconfig);
        // Capture the physical default interface BEFORE any mutation moves
        // the default route into TUN (post-switch lookup finds no iface).
        let iface_ip = table
            .default_iface_ip()
            .ok_or_else(|| ClientError::PlatformError("no default route".to_string()))?;
        let iface = windows::iface_name_in(&ipconfig, iface_ip)
            .ok_or_else(|| ClientError::PlatformError("interface name not found".to_string()))?;
        aetherlink_netstack::debug_log(&format!("snapshot: default_iface={iface} dns={dns:?}"));
        self.default_iface = Some(iface);
        // DHCP-vs-static probe: without it a DHCP interface would be pinned
        // to the captured list on restore instead of handed back.
        let dns_via_dhcp = windows::read_dns_via_dhcp().unwrap_or(false);
        let snapshot = Snapshot {
            routes: table.routes,
            dns_servers: dns,
            dns_via_dhcp,
        };
        self.up_gateway = previous_gateway(&snapshot);
        Ok(snapshot)
    }

    fn dns_servers(&mut self) -> Result<Vec<String>> {
        if cfg!(target_os = "linux") {
            return linux::dns_servers();
        }
        // One `ipconfig /all`, no `route print`: the stale-DNS heal must be
        // cheap and must not look like a snapshot.
        windows::read_dns()
    }
    fn block_ipv6(&mut self) -> Result<()> {
        self.block_ipv6_begin()?;
        self.block_ipv6_wait()
    }

    fn block_ipv6_begin(&mut self) -> Result<()> {
        if cfg!(target_os = "linux") {
            return linux::block_ipv6_begin(self);
        }
        if !cfg!(windows) {
            return Err(pending("IPv6 protection is implemented on Windows only"));
        }
        if self.pending_ipv6.is_some() {
            return Err(ClientError::PlatformError(
                "IPv6 block is already running".to_string(),
            ));
        }
        let args = windows::ipv6_block_args();
        aetherlink_netstack::debug_log(&format!("run: powershell.exe {}", redacted_args(&args)));
        let child = background_command("powershell.exe")
            .args(&args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| ClientError::PlatformError(format!("spawn powershell.exe: {e}")))?;
        self.pending_ipv6 = Some(child);
        Ok(())
    }

    fn block_ipv6_wait(&mut self) -> Result<()> {
        if cfg!(target_os = "linux") {
            // The `ip -6 route add` above ran synchronously; nothing pending.
            return Ok(());
        }
        let Some(child) = self.pending_ipv6.take() else {
            return Ok(());
        };
        let started = std::time::Instant::now();
        let out = child
            .wait_with_output()
            .map_err(|e| ClientError::PlatformError(format!("wait powershell.exe: {e}")))?;
        aetherlink_netstack::debug_log(&format!(
            "run-done: powershell.exe {}ms",
            started.elapsed().as_millis()
        ));
        if !out.status.success() {
            return Err(failed_output("powershell.exe", &out));
        }
        Ok(())
    }

    fn tun_up(&mut self, name: &str, addr: Ipv4Addr, mtu: u32) -> Result<()> {
        let tun_started = std::time::Instant::now();
        // Reuse path: resume the session on the parked adapter, skipping the
        // create and friendly-name sync entirely.
        let iface = if self.reuse_adapter {
            match self.parked_adapter.take() {
                Some(parked) => parked
                    .resume()
                    .map_err(|e| ClientError::PlatformError(format!("tun open: {e}")))?,
                None => aetherlink_netstack::tun::TunInterface::open(name)
                    .map_err(|e| ClientError::PlatformError(format!("tun open: {e}")))?,
            }
        } else {
            // A parked adapter must not leak when reuse turns out to be off.
            if let Some(parked) = self.parked_adapter.take() {
                let _ = parked.remove();
            }
            aetherlink_netstack::tun::TunInterface::open(name)
                .map_err(|e| ClientError::PlatformError(format!("tun open: {e}")))?
        };
        if cfg!(target_os = "linux") {
            // TUNSETIFF already named the device; address it (/30 so
            // pin/default-via-TUN resolve) and bring it up, MTU included.
            // A parked interface may still carry the address from the last
            // session, so "already exists" converges instead of failing.
            let addr_args = vec![
                "addr".to_string(),
                "add".to_string(),
                format!("{addr}/30"),
                "dev".to_string(),
                name.to_string(),
            ];
            tolerate_exists(run("ip", &addr_args), &format!("tun addr {name}"))?;
            let mtu_args = vec![
                "link".to_string(),
                "set".to_string(),
                "dev".to_string(),
                name.to_string(),
                "up".to_string(),
                "mtu".to_string(),
                mtu.to_string(),
            ];
            tolerate_exists(run("ip", &mtu_args), &format!("tun up {name}"))?;
            self.tun = Some(Arc::new(Mutex::new(iface)));
            aetherlink_netstack::debug_log(&format!("tun_up: {name} session held"));
            aetherlink_netstack::timing("tun_up_total", tun_started);
            return Ok(());
        }
        // A newborn wintun adapter is disabled: enable first, set metric and
        // MTU (so tcpip.sys does not inherit Wintun's default 65535 MTU), then
        // address it (/30 so pin/default-via-TUN resolve). A half-addressed
        // adapter is reused by the next open-or-create, so just report. The OS
        // registers newborn interfaces asynchronously: retry ~5s per step.
        let enable_args = windows::iface_admin_args(name, true)?;
        let metric_args = windows::iface_metric_args(name, windows::TUN_IFACE_METRIC)?;
        let addr_args = windows::tun_addr_args(name, &addr.to_string(), 30)?;
        let steps = [
            ("netsh_enable", &enable_args),
            ("netsh_metric", &metric_args),
            ("netsh_addr", &addr_args),
        ];
        for (step, args) in steps {
            let step_started = std::time::Instant::now();
            let mut retries = 0u32;
            let mut last_err = ClientError::PlatformError("tun bring-up: no attempts".to_string());
            let mut done = false;
            for attempt in 0..BRINGUP_ATTEMPTS {
                match run("netsh", args).map(|_| ()) {
                    Ok(()) => {
                        done = true;
                        break;
                    }
                    Err(e) => {
                        retries += 1;
                        last_err = e;
                        // Short growing backoff; no sleep after the last try.
                        if attempt + 1 < BRINGUP_ATTEMPTS {
                            std::thread::sleep(bringup_backoff(attempt));
                        }
                    }
                }
            }
            aetherlink_netstack::timing(&format!("{step}(retries={retries})"), step_started);
            if !done {
                return Err(ClientError::PlatformError(format!(
                    "tun {name}: {last_err}"
                )));
            }
        }
        // Best-effort clamp of Wintun's default 65535 MTU (TCP SYN-ACK MSS=1360
        // already bounds TCP segments even on policies blocking `subinterface`).
        let mtu_started = std::time::Instant::now();
        if let Ok(mtu_args) = windows::subiface_mtu_args(name, mtu) {
            if let Err(e) = run("netsh", &mtu_args) {
                aetherlink_netstack::debug_log(&format!("tun_up: best-effort mtu skipped: {e}"));
            }
        }
        aetherlink_netstack::timing("netsh_mtu", mtu_started);
        self.tun = Some(Arc::new(Mutex::new(iface)));
        aetherlink_netstack::debug_log(&format!("tun_up: {name} session held"));
        aetherlink_netstack::timing("tun_up_total", tun_started);
        Ok(())
    }

    fn tun_down(&mut self) -> Result<()> {
        // Same as replay TunDown: end session + delete our adapter.
        // Best-effort by contract (callers ignore the result), traced here.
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
        let dest = match dest {
            IpAddr::V4(ip) => format!("{ip}/32"),
            IpAddr::V6(_) => {
                return Err(ClientError::PlatformError(
                    "ipv6 pin routes pending".to_string(),
                ));
            }
        };
        if cfg!(target_os = "linux") {
            tolerate_exists(
                run("ip", &linux::route_add_args(&dest, &via.to_string())),
                &format!("pin {dest}"),
            )?;
        } else {
            let args = windows::route_add_args(&dest, &via.to_string())?;
            tolerate_exists(run("route", &args), &format!("pin {dest}"))?;
        }
        self.added_routes.push((dest, via.to_string()));
        Ok(())
    }

    fn add_route(&mut self, dest: &str, via: Ipv4Addr) -> Result<()> {
        // `dest` arrives as `ip`, `base/prefix`, or `lo-hi`; ranges are
        // rejected (Windows has no range routes) instead of misapplied.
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
        if cfg!(target_os = "linux") {
            tolerate_exists(
                run("ip", &linux::route_add_args(&cidr, &via.to_string())),
                &format!("route {cidr}"),
            )?;
        } else {
            let args = windows::route_add_args(&cidr, &via.to_string())?;
            tolerate_exists(run("route", &args), &format!("route {cidr}"))?;
        }
        self.added_routes.push((cidr, via.to_string()));
        Ok(())
    }

    fn default_via_tun(&mut self) -> Result<()> {
        // OpenVPN-style def1: two /1 routes beat the default without touching
        // it and without metric wars. Bound to the TUN ifIndex: without `if`
        // Windows pins the gateway to the physical NIC (seen live).
        let gw = crate::lifecycle::VIRTUAL_DNS_IP;
        if cfg!(target_os = "linux") {
            let dev = self
                .tun
                .as_ref()
                .and_then(|t| t.lock().ok())
                .map(|guard| guard.name().to_string())
                .ok_or_else(|| {
                    ClientError::PlatformError("no live TUN for default route".to_string())
                })?;
            for dest in ["0.0.0.0/1", "128.0.0.0/1"] {
                let args = linux::route_add_via_dev_args(dest, &gw.to_string(), &dev);
                tolerate_exists(run("ip", &args), &format!("default-via-tun {dest}"))?;
                self.added_routes.push((dest.to_string(), gw.to_string()));
            }
            return Ok(());
        }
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
        if cfg!(target_os = "linux") {
            return linux::force_dns(&self.state_path(), dns_ip);
        }
        let iface = self.default_iface()?;
        aetherlink_netstack::debug_log(&format!("force_dns: {dns_ip} on {iface}"));
        let args = windows::dns_set_args(&iface, &dns_ip.to_string());
        run("netsh", &args)?;
        Ok(())
    }

    fn reset_dns_dhcp(&mut self, iface: &str) -> Result<()> {
        if cfg!(target_os = "linux") {
            return linux::reset_dns_dhcp(&self.state_path());
        }
        let iface = if iface.is_empty() {
            self.default_iface()?
        } else {
            iface.to_string()
        };
        aetherlink_netstack::debug_log(&format!("reset_dns_dhcp: {iface} -> dhcp"));
        run("netsh", &windows::dns_dhcp_args(&iface))?;
        Ok(())
    }

    fn hotspot_up(&mut self, hotspot: &HotspotConfig) -> Result<()> {
        if cfg!(target_os = "linux") {
            return crate::hotspot::up(&self.state_path(), hotspot);
        }
        let msg = "hotspot requires Linux (NetworkManager nmcli)".to_string();
        Err(ClientError::PlatformError(msg))
    }

    fn hotspot_down(&mut self) -> Result<()> {
        if cfg!(target_os = "linux") {
            return crate::hotspot::down(&self.state_path());
        }
        Ok(())
    }

    fn restore(&mut self, snap: &Snapshot) -> Result<()> {
        if cfg!(target_os = "linux") {
            return linux::restore(self, snap);
        }
        // Remove what we added, strict reverse; best-effort per op so one
        // stuck route cannot block DNS restoration.
        let mut added = std::mem::take(&mut self.added_routes);
        added.reverse();
        for (dest, gw) in added {
            if let Ok(args) = windows::route_delete_args(&dest, &gw) {
                match run("route", &args) {
                    Ok(_) => aetherlink_netstack::debug_log(&format!("restore: del {dest} ok")),
                    Err(e) => aetherlink_netstack::debug_log(&format!("restore: del {dest}: {e}")),
                }
            }
        }
        // Restore captured DNS explicitly (covers static origins too).
        let _ = self.restore_dns(&snap.dns_servers, snap.dns_via_dhcp);
        Ok(())
    }

    /// Replay a persisted applied-change log (crash recovery: per-instance
    /// `added_routes` is empty, the file is the only truth). Best-effort per
    /// op, but every outcome is traced; joined issues come back as `Err` so
    /// `down` can log them instead of swallowing silently.
    fn restore_applied(&mut self, state: &aetherlink_netstack::tun::UpState) -> Result<()> {
        if cfg!(target_os = "linux") {
            return linux::restore_applied(self, state);
        }
        let snap = &state.snapshot;
        let mut issues: Vec<String> = Vec::new();
        for op in rollback_plan(&state.applied) {
            let r = match &op {
                RestoreOp::RemoveIpv6Block => {
                    run("powershell.exe", &windows::ipv6_unblock_args()).map(|_| ())
                }
                RestoreOp::RemoveDefaultViaTun => {
                    // Current shape: two /1s, if-bound. The legacy /0 was
                    // never recorded separately and is only best-effort.
                    // The ifIndex rides from the state file (crash path has no
                    // live handle) with a live-handle fallback.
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
                            },
                            Err(e) => {
                                if dest != "0.0.0.0/0" {
                                    last = Err(e);
                                }
                            }
                        }
                    }
                    last.map(|_| ())
                }
                RestoreOp::RemovePinnedRoute(dest) => {
                    // `dest` is `ip` (pin) or `base/prefix` (direct rule);
                    // removals go via the same previous gateway as apply.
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
                            match windows::route_delete_args(&cidr, &gw.to_string()) {
                                Ok(args) => delete_route_if_present(&args, &cidr, &gw.to_string()),
                                Err(e) => Err(e),
                            }
                        }
                        None => {
                            issues.push(format!("no previous gateway for {dest}"));
                            continue;
                        }
                    }
                }
                RestoreOp::TunDown(_name) => {
                    // End the session AND delete the adapter we opened.
                    // (Crash recovery holds no handle — drop_tun reports
                    // shared/missing and the adapter stays for reuse.)
                    self.drop_tun()
                }
                RestoreOp::RestoreDns(servers) => {
                    // Target the persisted up-time interface; only legacy
                    // states without it fall back to a live lookup. The
                    // recorded source rides along on the snapshot.
                    let via_dhcp = state.snapshot.dns_via_dhcp;
                    if state.dns_iface.is_empty() {
                        self.restore_dns(servers, via_dhcp)
                    } else {
                        self.restore_dns_on(&state.dns_iface, servers, via_dhcp)
                    }
                }
                RestoreOp::StopHotspot => {
                    // No hotspot backend here: the default is a no-op that
                    // still converges if a sidecar ever appears.
                    self.hotspot_down()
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

impl RealPlatform {
    /// Restore captured DNS servers explicitly (covers static origins too).
    /// Best-effort per server; joined failures come back as `Err`.
    fn restore_dns(&self, servers: &[String], via_dhcp: bool) -> Result<()> {
        match self.default_iface() {
            Ok(iface) => self.restore_dns_on(&iface, servers, via_dhcp),
            Err(e) => Err(e),
        }
    }

    /// Restore DNS on an explicitly named interface (replay path: the
    /// interface was persisted at `up`, never re-derived). A DHCP origin
    /// resets with a single `source=dhcp` call instead of pinning the list.
    fn restore_dns_on(&self, iface: &str, servers: &[String], via_dhcp: bool) -> Result<()> {
        let mut issues: Vec<String> = Vec::new();
        {
            for (i, args) in windows::dns_restore_args(iface, servers, via_dhcp)
                .into_iter()
                .enumerate()
            {
                let label = if via_dhcp {
                    "source=dhcp".to_string()
                } else {
                    servers.get(i).cloned().unwrap_or_default()
                };
                match run("netsh", &args) {
                    Ok(_) => aetherlink_netstack::debug_log(&format!("restore_dns: {label} ok")),
                    Err(e) => {
                        aetherlink_netstack::debug_log(&format!("restore_dns: {label}: {e}"));
                        issues.push(format!("dns {label}: {e}"));
                    }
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

/// Test observer invoked for every fake call (ordering/concurrency tests).
type FakeObserver = Arc<dyn Fn(&str) + Send + Sync>;

/// In-memory fake backend: records every call, injects step failures.
pub struct FakePlatform {
    routes: HashMap<String, String>,
    dns: Vec<String>,
    tun: bool,
    pinned: Vec<String>,
    log: Vec<String>,
    fail_at: Option<Step>,
    state_path: PathBuf,
    resolved: Vec<IpAddr>,
    observer: Option<FakeObserver>,
    pending_ipv6: bool,
    /// Hotspot currently up (`hotspot_down` only logs when this is set).
    hotspot: bool,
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
            pinned: Vec::new(),
            log: Vec::new(),
            fail_at: None,
            state_path,
            // Deterministic TEST-NET documentation address.
            resolved: vec!["93.184.216.34".parse().expect("fixed test ip")],
            observer: None,
            pending_ipv6: false,
            hotspot: false,
        }
    }

    /// Observe every logged call (concurrency/ordering tests).
    #[must_use]
    pub fn with_observer(mut self, observer: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    fn record(&mut self, entry: impl Into<String>) {
        let entry = entry.into();
        if let Some(observer) = &self.observer {
            observer(&entry);
        }
        self.log.push(entry);
    }

    /// Preset the DNS answer returned by `resolve_host` (A/AAAA order kept).
    #[must_use]
    pub fn with_resolve(mut self, ips: Vec<IpAddr>) -> Self {
        self.resolved = ips;
        self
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
        self.record(format!("attempt:{step:?}"));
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
        self.record(format!("resolve {host}"));
        Ok(self.resolved.clone())
    }

    fn dns_servers(&mut self) -> Result<Vec<String>> {
        // Read-only and logged, but never a `snapshot` (that would capture
        // routes); the heal path must stay cheap and distinguishable.
        self.record("dns_servers");
        Ok(self.dns.clone())
    }

    fn snapshot(&mut self) -> Result<Snapshot> {
        self.record("snapshot");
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
            dns_via_dhcp: false,
        })
    }

    fn block_ipv6(&mut self) -> Result<()> {
        self.fail(Step::Ipv6Block)?;
        self.record("apply:block_ipv6");
        Ok(())
    }

    fn block_ipv6_begin(&mut self) -> Result<()> {
        self.block_ipv6()?;
        self.pending_ipv6 = true;
        Ok(())
    }

    fn block_ipv6_wait(&mut self) -> Result<()> {
        if !std::mem::take(&mut self.pending_ipv6) {
            return Ok(());
        }
        self.fail(Step::Ipv6Wait)?;
        self.record("wait:block_ipv6");
        Ok(())
    }

    fn tun_up(&mut self, name: &str, _addr: Ipv4Addr, _mtu: u32) -> Result<()> {
        self.fail(Step::TunUp)?;
        self.tun = true;
        self.record(format!("apply:tun_up {name}"));
        Ok(())
    }

    fn tun_down(&mut self) -> Result<()> {
        self.tun = false;
        self.record("apply:tun_down");
        Ok(())
    }

    fn pin_route(&mut self, dest: IpAddr, via: Ipv4Addr) -> Result<()> {
        self.fail(Step::PinRoute)?;
        self.pinned.push(dest.to_string());
        self.routes.insert(dest.to_string(), via.to_string());
        self.record(format!("apply:pin_route {dest} via {via}"));
        Ok(())
    }

    fn add_route(&mut self, dest: &str, via: Ipv4Addr) -> Result<()> {
        self.fail(Step::DirectRules)?;
        self.routes.insert(dest.to_string(), via.to_string());
        self.record(format!("apply:route {dest} via {via}"));
        Ok(())
    }

    fn default_via_tun(&mut self) -> Result<()> {
        self.fail(Step::DefaultViaTun)?;
        self.routes.insert("default".to_string(), "tun".to_string());
        self.record("apply:default_via_tun");
        Ok(())
    }

    fn force_dns(&mut self, dns_ip: Ipv4Addr) -> Result<()> {
        self.fail(Step::DnsForce)?;
        self.dns = vec![dns_ip.to_string()];
        self.record(format!("apply:force_dns {dns_ip}"));
        Ok(())
    }

    fn reset_dns_dhcp(&mut self, iface: &str) -> Result<()> {
        self.fail(Step::DnsForce)?;
        self.dns = vec!["192.168.1.1".to_string()];
        self.record(format!("apply:dns_dhcp {iface}"));
        Ok(())
    }

    fn hotspot_up(&mut self, _hotspot: &HotspotConfig) -> Result<()> {
        self.fail(Step::Hotspot)?;
        self.hotspot = true;
        self.record("apply:hotspot_up");
        Ok(())
    }

    fn hotspot_down(&mut self) -> Result<()> {
        // Only a hotspot that actually went up leaves a teardown record, so
        // `applied_count` stays exact for configs without one.
        if std::mem::take(&mut self.hotspot) {
            self.record("apply:hotspot_down");
        }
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
        self.pinned.clear();
        self.hotspot = false;
        self.record("restore");
        Ok(())
    }

    fn state_path(&self) -> PathBuf {
        self.state_path.clone()
    }
}

#[cfg(all(test, windows))]
mod background_command_tests {
    use super::background_command;

    #[test]
    fn utility_has_no_console_and_preserves_output_and_exit_code() {
        // No administrator rights or network mutations. Query the actual child
        // process, rather than asserting how Command happens to format flags.
        let script = r#"$ErrorActionPreference = 'Stop';
Add-Type -Namespace AetherLink -Name ConsoleProbe -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();';
[Console]::Write([AetherLink.ConsoleProbe]::GetConsoleWindow().ToInt64());
[Console]::Error.Write('diagnostic');
exit 7"#;
        let output = background_command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .expect("start background PowerShell");
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "0");
        assert!(String::from_utf8_lossy(&output.stderr).contains("diagnostic"));
    }
}

#[cfg(test)]
mod redacted_args_tests {
    use super::redacted_args;

    #[test]
    fn secrets_are_masked_in_the_debug_trace() {
        // nmcli hotspot creation passes the WPA password after `password`.
        let args: Vec<String> = [
            "connection",
            "add",
            "type",
            "wifi",
            "con-name",
            "aetherlink-hotspot",
            "ssid",
            "MyNet",
            "mode",
            "ap",
            "password",
            "super-secret-wifi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let shown = redacted_args(&args);
        assert!(!shown.contains("super-secret-wifi"), "leaked: {shown}");
        assert!(
            shown.contains("ssid MyNet"),
            "plain args stay readable: {shown}"
        );

        // Inline key=value secrets are masked too.
        let inline = redacted_args(&["--psk=inline-secret".to_string()]);
        assert!(!inline.contains("inline-secret"), "leaked: {inline}");
    }
}
