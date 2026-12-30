//! Client tunnel lifecycle up/down (§5).
//!
//! `up` resolves the server once (system DNS, pre-tunnel), snapshots,
//! creates TUN, pins the server route via the previous gateway, installs
//! IP-family direct rules, switches default into TUN and forces DNS —
//! rolling everything back on the first error, leaving no traces.
//! `down` is a safe no-op when the tunnel is not up. One global mutex
//! serializes reconfiguration.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::rc::Rc;
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use rustls::client::danger::ServerCertVerifier;

use crate::config::ClientConfig;
use crate::platform::Platform;
use crate::routing::{Action, Matcher, Ruleset};
use crate::{ClientError, Result};
use aetherlink_core::{session, tls};
use aetherlink_netstack::tun::{previous_gateway, AppliedChange, Snapshot, UpState};

/// Client TUN address inside `10.255.0.0/30` (DECISIONS D2).
pub const CLIENT_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);

/// Virtual DNS gateway forced while up (DNS_NO_LEAK).
pub const VIRTUAL_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);

/// Bound for the TLS + AUTH handshake. A peer that accepts TCP but never
/// answers (black-holing middlebox, fallback that keeps the socket open)
/// would otherwise block `up` forever while the core's global lock is held,
/// so Connect spins and Disconnect can never get in.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Bound for the TCP connect itself. `TcpStream::connect` has no timeout:
/// a black-holed server (SYN dropped) would block `up` for the OS retry
/// budget (~2min on Windows) while the FFI lock is held — Connect spins and
/// Disconnect can never get in. Handshake timeouts cover everything after
/// the socket is established.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Total budget for trying every resolved IPv4 address before giving up.
///
/// Shared by the whole attempt, not per address: a black-holed server with
/// several A records must fail in about this time, not `N × CONNECT_TIMEOUT`.
pub const CONNECT_ANY_BUDGET: Duration = Duration::from_secs(15);

/// Raw socket handle offered to an Android `VpnService.protect()`.
///
/// Unix: the file descriptor; Windows: the `SOCKET`. Using the platform type
/// keeps the protector closure honest on both sides without a `cfg` fork in
/// the caller.
#[cfg(unix)]
pub type SocketHandle = std::os::fd::RawFd;

/// Raw socket handle offered to an Android `VpnService.protect()`.
#[cfg(windows)]
pub type SocketHandle = std::os::windows::io::RawSocket;

/// Reconfiguration mutex: up/down never interleave.
static RECONFIGURE: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

/// Take [`RECONFIGURE`], recovering from poisoning instead of panicking.
///
/// The mutex guards only exclusion (no interior state to corrupt), so a
/// previous holder panicking must not wedge every future `up`/`down` for
/// the life of the process -- the same poison-tolerant policy the FFI
/// handle table and the nonce cache already use (DEC-024).
fn lock_reconfigure() -> std::sync::MutexGuard<'static, ()> {
    RECONFIGURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// True when a snapshot still carries our virtual resolver.
fn snapshot_has_tunnel_dns(snap: &Snapshot) -> bool {
    snap.dns_servers
        .iter()
        .any(|s| s == &VIRTUAL_DNS_IP.to_string())
}

// Windows route selection is longest-prefix-first, not the rule engine's
// priority-first policy. Refuse combinations we cannot represent faithfully
// rather than install a bypass for traffic explicitly marked as tunnel.
fn ip_interval(matcher: &Matcher) -> Option<(u32, u32)> {
    match matcher {
        Matcher::Ip(ip) => Some((u32::from(*ip), u32::from(*ip))),
        Matcher::Cidr(base, prefix) => {
            let mask = if *prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let lo = u32::from(*base) & mask;
            Some((lo, lo | !mask))
        }
        Matcher::IpRange(lo, hi) => Some((u32::from(*lo), u32::from(*hi))),
        Matcher::Domain(_) | Matcher::Suffix(_) => None,
    }
}

fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn validate_desktop_routes(rules: &Ruleset, snap: &Snapshot) -> Result<()> {
    for rule in rules.rules() {
        rule.validate()?;
    }
    let direct: Vec<_> = rules
        .rules()
        .iter()
        .filter(|r| r.action == Action::Direct)
        .filter_map(|r| ip_interval(&r.matcher))
        .collect();
    let tunnel: Vec<_> = rules
        .rules()
        .iter()
        .filter(|r| r.action == Action::Tunnel)
        .filter_map(|r| ip_interval(&r.matcher))
        .collect();
    if tunnel
        .iter()
        .any(|t| direct.iter().any(|d| overlaps(*t, *d)))
    {
        return Err(ClientError::RoutingError(
            "overlapping direct and tunnel IP rules cannot be enforced safely".to_string(),
        ));
    }
    // Existing on-link routes can outrank the tunnel's two /1s.  Do not
    // silently claim a specific tunnel rule or disabled LAN bypass works.
    let mut protected = tunnel;
    if !rules.include_private_lan_direct {
        for (base, prefix) in [
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
        ] {
            protected.push(ip_interval(&Matcher::Cidr(base, prefix)).expect("valid CIDR"));
        }
    }
    for route in &snap.routes {
        if route.dest == "default" {
            continue;
        }
        let Ok(net) = route.dest.parse::<ipnet::Ipv4Net>() else {
            continue;
        };
        // Loopback and the tunnel endpoint are never sent to the physical WAN.
        if net.addr().is_loopback() {
            continue;
        }
        let interval =
            ip_interval(&Matcher::Cidr(net.addr(), net.prefix_len())).expect("valid CIDR");
        if protected.iter().any(|p| overlaps(*p, interval)) {
            return Err(ClientError::RoutingError(format!(
                "existing route {} can bypass the tunnel; remove it or enable LAN direct",
                route.dest
            )));
        }
    }
    Ok(())
}

/// Parse `host:port`, resolve over system DNS once and keep IPv4 only.
///
/// The only place the server's system-DNS answer is used. IPv6 is dropped:
/// there is no IPv6 pin route (`ipv6 pin routes pending`), and `block_ipv6`
/// would cut a transport that came up over IPv6. Order follows the DNS answer;
/// the caller picks the winner.
pub fn resolve_server(
    platform: &mut dyn Platform,
    config: &ClientConfig,
) -> Result<Vec<SocketAddr>> {
    let (host, port) = config
        .server_addr
        .rsplit_once(':')
        .ok_or_else(|| ClientError::ConfigError("server_addr must be host:port".to_string()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| ClientError::ConfigError("server_addr port invalid".to_string()))?;
    let resolve_started = Instant::now();
    let ips = platform.resolve_host(host)?;
    let addrs: Vec<SocketAddr> = ips
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(|ip| SocketAddr::new(*ip, port))
        .collect();
    aetherlink_netstack::timing("resolve", resolve_started);
    if addrs.is_empty() {
        return Err(ClientError::PlatformError(
            "no IPv4 server address (IPv6-only is not supported)".to_string(),
        ));
    }
    aetherlink_netstack::debug_log(&format!(
        "up: server {host} -> {:?}",
        addrs
            .iter()
            .map(std::net::SocketAddr::ip)
            .collect::<Vec<_>>()
    ));
    Ok(addrs)
}

/// Check the state file, heal stale tunnel DNS, then resolve once.
///
/// Holds `RECONFIGURE` so a teardown cannot interleave between the state
/// check and use of the resolver, but releases it before any network connect
/// (DEC-019). `up_with_server` re-checks the state file afterwards, because a
/// stale state could appear while the transport is being established.
pub(crate) fn prepare_connect(
    platform: &mut dyn Platform,
    config: &ClientConfig,
) -> Result<Vec<SocketAddr>> {
    let _guard = lock_reconfigure();
    if platform.state_path().exists() {
        return Err(ClientError::StaleState(
            "tunnel already up or stale state file: run down/cleanup first".to_string(),
        ));
    }
    if crate::cleanup::heal_stale_dns(platform) {
        aetherlink_netstack::debug_log("up: stale tunnel DNS healed before resolve");
    }
    resolve_server(platform, config)
}

/// Bring the tunnel up and return the address that was pinned.
///
/// Legacy entry point for `Client::up`/`up_on` and the [`up`] wrapper:
/// resolves, takes the first IPv4 address and applies the platform mutations.
/// `Client::up_full` connects first and calls [`up_with_server`].
pub fn up_with_addr(platform: &mut dyn Platform, config: &ClientConfig) -> Result<SocketAddr> {
    let addrs = prepare_connect(platform, config)?;
    let server = *addrs
        .first()
        .ok_or_else(|| ClientError::PlatformError("no server address".to_string()))?;
    up_with_server(platform, config, server.ip())?;
    Ok(server)
}

/// Bring the tunnel up against `platform`. Idempotent only via `Client`;
/// calling `up` twice without `down` re-applies (platforms dedupe).
///
/// Refuses when a state file already exists (a previous `up` is live or died
/// without cleanup): run `down`/`force_cleanup` first, never stack tunnels.
pub fn up(platform: &mut dyn Platform, config: &ClientConfig) -> Result<()> {
    up_with_addr(platform, config).map(|_| ())
}

/// Hooks that let a caller run the transport connect alongside platform setup.
///
/// `abort` is polled between mutation steps: `Some(err)` rolls back at once
/// (the connect already failed, so the remaining setup is wasted). `pin_ip`
/// blocks for the winner at the pin step, which is still before the default
/// switch. `before_default` runs exactly once before `default_via_tun` and is
/// the final gate that the transport is ready.
pub struct UpHooks<'a> {
    /// Polled between steps; `Some(err)` aborts and rolls back.
    pub abort: &'a dyn Fn() -> Option<ClientError>,
    /// Blocks until the connect finishes and returns the winning IPv4.
    pub pin_ip: &'a mut dyn FnMut() -> Result<Ipv4Addr>,
    /// Called once before `default_via_tun`; `Err` rolls back.
    pub before_default: &'a mut dyn FnMut() -> Result<()>,
}

/// Apply the platform mutations for an already-chosen server address.
///
/// The body of [`up`] without resolution: the caller has already established
/// the transport to `server_ip`, so the pin route must use that exact address.
/// Re-checks the state file under `RECONFIGURE` (a stale state may have
/// appeared between `prepare_connect` and here).
pub fn up_with_server(
    platform: &mut dyn Platform,
    config: &ClientConfig,
    server_ip: IpAddr,
) -> Result<()> {
    let pin = match server_ip {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => {
            return Err(ClientError::ConfigError(
                "no IPv6 server address (IPv6-only is not supported)".to_string(),
            ))
        }
    };
    let abort = || None;
    let mut pin_ip = || Ok(pin);
    let mut before_default = || Ok(());
    let mut hooks = UpHooks {
        abort: &abort,
        pin_ip: &mut pin_ip,
        before_default: &mut before_default,
    };
    up_with_server_hooked(platform, config, server_ip, &mut hooks)
}

fn up_with_server_hooked(
    platform: &mut dyn Platform,
    config: &ClientConfig,
    server_ip: IpAddr,
    hooks: &mut UpHooks<'_>,
) -> Result<()> {
    let _guard = lock_reconfigure();
    let up_started = Instant::now();
    let state_path = platform.state_path();
    if state_path.exists() {
        return Err(ClientError::StaleState(
            "tunnel already up or stale state file: run down/cleanup first".to_string(),
        ));
    }
    aetherlink_netstack::debug_log(&format!("up: server ip {server_ip}"));
    // 2. Snapshot before touching anything.
    let snapshot_started = Instant::now();
    let mut snap = platform.snapshot()?;
    // Stale tunnel DNS means a previous teardown never finished: the state
    // file is gone, so `cleanup` has nothing to replay and would just no-op.
    // Repair the adapter in place (DHCP) and re-snapshot, never stack on it.
    if snapshot_has_tunnel_dns(&snap) {
        let iface = platform.captured_iface().unwrap_or_default();
        aetherlink_netstack::debug_log(&format!(
            "up: stale tunnel DNS in snapshot (iface={iface}), resetting to DHCP"
        ));
        if platform.reset_dns_dhcp(&iface).is_err() {
            return Err(ClientError::StaleState(
                "stale tunnel DNS in snapshot: run down/cleanup first".to_string(),
            ));
        }
        snap = platform.snapshot()?;
        if snapshot_has_tunnel_dns(&snap) {
            return Err(ClientError::StaleState(
                "stale tunnel DNS in snapshot: run down/cleanup first".to_string(),
            ));
        }
        aetherlink_netstack::debug_log("up: stale tunnel DNS repaired");
    }
    validate_desktop_routes(&config.rules, &snap)?;
    // Quickstart hosts may not have run the platform installer yet. The
    // recovery journal must be writable before the firewall is touched.
    if let Some(parent) = state_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| ClientError::PlatformError(format!("state directory: {e}")))?;
    }
    aetherlink_netstack::debug_log("up: snapshot ok");
    aetherlink_netstack::timing("snapshot", snapshot_started);
    // Nothing mutated yet: if the connect already failed, stop before the
    // firewall rule and TUN are created.
    if let Some(e) = (hooks.abort)() {
        return Err(e);
    }
    // Applied-change log, persisted after every mutation so a crash mid-up
    // still leaves a replayable state file (DNS target = up-time iface,
    // ifIndex = up-time adapter for egress-bound deletes).
    let mut applied: Vec<AppliedChange> = Vec::new();
    let dns_iface = platform.captured_iface().unwrap_or_default();
    let persist = |applied: &[AppliedChange], tun_ifindex: Option<u32>| -> Result<()> {
        UpState {
            snapshot: snap.clone(),
            applied: applied.to_vec(),
            dns_iface: dns_iface.clone(),
            tun_ifindex,
        }
        .save(&state_path)
        .map_err(ClientError::from)
    };
    let failed = |platform: &mut dyn Platform, applied: &[AppliedChange]| {
        // An IPv6 block started before TUN setup may still be running. Join it
        // before replaying Ipv6Block: remove-by-name is only safe once the
        // PowerShell can no longer create the rule after the removal.
        let _ = platform.block_ipv6_wait();
        let state = UpState {
            snapshot: snap.clone(),
            applied: applied.to_vec(),
            dns_iface: platform.captured_iface().unwrap_or_default(),
            tun_ifindex: platform.tun_ifindex(),
        };
        if platform.restore_applied(&state).is_ok() {
            let _ = std::fs::remove_file(&state_path);
        }
    };
    // Journal BEFORE creating the persistent firewall rule: even a crash
    // inside the command must leave enough information for cleanup.
    applied.push(AppliedChange::Ipv6Block);
    if let Err(e) = persist(&applied, None) {
        let _ = std::fs::remove_file(&state_path);
        return Err(e);
    }
    let ipv6_started = Instant::now();
    // P7b: spawn the firewall command and let it run while the TUN and routes
    // come up. It is joined before the default route, never skipped.
    if let Err(e) = platform.block_ipv6_begin() {
        failed(platform, &applied);
        return Err(e);
    }
    if let Some(e) = (hooks.abort)() {
        failed(platform, &applied);
        return Err(e);
    }
    // 3. TUN device.
    let tun_started = Instant::now();
    if let Err(e) = platform.tun_up("aether0", CLIENT_TUN_IP, config.mtu) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::timing("tun_up", tun_started);
    applied.push(AppliedChange::TunUp("aether0".to_string()));
    // Bound once: every `persist` below reads the same adapter index.
    let tun_ifindex: Option<u32> = platform.tun_ifindex();

    if let Err(e) = persist(&applied, tun_ifindex) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::debug_log("up: tun ok");
    if let Some(e) = (hooks.abort)() {
        failed(platform, &applied);
        return Err(e);
    }
    // 5. Pin the server IP via the previous default gateway.
    //
    // A concurrent connect may still be running: block here, before the
    // default switch, so the pin uses the address that actually won and user
    // traffic never enters a TUN whose server is still unproven.
    let pin_started = Instant::now();
    let pinned_ip = match (hooks.pin_ip)() {
        Ok(ip) => ip,
        Err(e) => {
            failed(platform, &applied);
            return Err(e);
        }
    };
    aetherlink_netstack::debug_log(&format!("up: pinned server ip {pinned_ip}"));
    if let Some(gateway) = previous_gateway(&snap) {
        if let Err(e) = platform.pin_route(IpAddr::V4(pinned_ip), gateway) {
            failed(platform, &applied);
            return Err(e);
        }
        applied.push(AppliedChange::PinnedRoute(pinned_ip.to_string()));
        if let Err(e) = persist(&applied, tun_ifindex) {
            failed(platform, &applied);
            return Err(e);
        }
    }
    aetherlink_netstack::timing("pin", pin_started);
    // 6. IP-family direct rules (domain/suffix enforced at dial time).
    let direct_started = Instant::now();
    for rule in config.rules.rules() {
        if rule.action != Action::Direct {
            continue;
        }
        let dest = match &rule.matcher {
            Matcher::Ip(ip) => ip.to_string(),
            Matcher::Cidr(base, prefix) => format!("{base}/{prefix}"),
            Matcher::IpRange(lo, hi) => format!("{lo}-{hi}"),
            Matcher::Domain(_) | Matcher::Suffix(_) => continue,
        };
        if let Some(gateway) = previous_gateway(&snap) {
            if let Err(e) = platform.add_route(&dest, gateway) {
                failed(platform, &applied);
                return Err(e);
            }
            applied.push(AppliedChange::DirectRoute(dest));
            if let Err(e) = persist(&applied, tun_ifindex) {
                failed(platform, &applied);
                return Err(e);
            }
        }
    }
    aetherlink_netstack::timing("direct_rules", direct_started);
    // 6b. Join the IPv6 firewall command before any egress switch. It has
    // been running since before `tun_up`, so normally only a tail remains.
    let ipv6_wait_started = Instant::now();
    if let Err(e) = platform.block_ipv6_wait() {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::timing("ipv6_wait", ipv6_wait_started);
    aetherlink_netstack::timing("ipv6_block", ipv6_started);
    // 7. Default into the tunnel.
    let default_started = Instant::now();
    if let Err(e) = (hooks.before_default)() {
        failed(platform, &applied);
        return Err(e);
    }
    if let Err(e) = platform.default_via_tun() {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::timing("default_via_tun", default_started);
    applied.push(AppliedChange::DefaultViaTun);
    if let Err(e) = persist(&applied, tun_ifindex) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::debug_log("up: default-via-tun ok");
    // 8. DNS into the tunnel.
    let dns_started = Instant::now();
    if let Err(e) = platform.force_dns(VIRTUAL_DNS_IP) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::timing("dns", dns_started);
    applied.push(AppliedChange::DnsOverride(snap.dns_servers.clone()));
    if let Err(e) = persist(&applied, tun_ifindex) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::debug_log("up: dns ok");
    // 9. WiFi hotspot sharing the tunnelled traffic (Linux only; last so
    // the TUN its NAT points into is already up, and rollback stops the
    // hotspot first while that TUN still exists).
    if config.hotspot.enabled {
        applied.push(AppliedChange::HotspotUp);
        if let Err(e) = persist(&applied, tun_ifindex) {
            failed(platform, &applied);
            return Err(e);
        }
        if let Err(e) = platform.hotspot_up(&config.hotspot) {
            failed(platform, &applied);
            return Err(e);
        }
        aetherlink_netstack::debug_log("up: hotspot ok");
    }
    aetherlink_netstack::timing("up_total", up_started);
    Ok(())
}

/// Shared connect-first sequence: prepare, connect, then mutate.
///
/// `connect` is a seam for tests: it receives the resolved IPv4 addresses and
/// returns the winning one with a transport `T`. The real caller passes
/// [`connect_any`]. When a mutation fails the transport is dropped and the
/// platform rolls itself back, so a failed attempt leaves no system changes.
pub fn bring_up<T>(
    platform: &mut dyn Platform,
    config: &ClientConfig,
    connect: impl FnOnce(&[SocketAddr]) -> Result<(SocketAddr, T)>,
) -> Result<(SocketAddr, T)> {
    let addrs = prepare_connect(platform, config)?;
    let (addr, transport) = connect(&addrs)?;
    if let Err(e) = up_with_server(platform, config, addr.ip()) {
        drop(transport);
        return Err(e);
    }
    Ok((addr, transport))
}

/// Connect on a helper thread while the platform setup runs.
///
/// The connect thread proves the server (TCP+TLS+AUTH) while the caller
/// snapshots, blocks IPv6, creates the TUN and installs direct rules. The
/// pin step blocks for the winner, still before `default_via_tun`, so a failed
/// connect rolls everything back before any user traffic enters the TUN.
/// The thread is always joined: a failed setup never leaves a socket behind.
pub fn bring_up_concurrent<T: Send + 'static>(
    platform: &mut dyn Platform,
    config: &ClientConfig,
    connect: impl FnOnce(&[SocketAddr]) -> Result<(SocketAddr, T)> + Send + 'static,
) -> Result<(SocketAddr, T)> {
    let addrs = prepare_connect(platform, config)?;
    let seed_ip = addrs
        .first()
        .ok_or_else(|| ClientError::PlatformError("no server address".to_string()))?
        .ip();
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("aether-connect".to_string())
        .spawn(move || {
            let _ = tx.send(connect(&addrs));
        })
        .map_err(|e| ClientError::PlatformError(format!("connect thread: {e}")))?;
    let pending = Rc::new(RefCell::new(Pending::new(rx)));
    let result = {
        let state = Rc::clone(&pending);
        let abort = move || state.borrow_mut().poll();
        let state = Rc::clone(&pending);
        let mut pin_ip = move || state.borrow_mut().wait_ip();
        let state = Rc::clone(&pending);
        let mut before_default = move || state.borrow_mut().ready();
        let mut hooks = UpHooks {
            abort: &abort,
            pin_ip: &mut pin_ip,
            before_default: &mut before_default,
        };
        up_with_server_hooked(platform, config, seed_ip, &mut hooks)
    };
    // Join even on failure: the transport may still be in flight.
    if handle.join().is_err() {
        aetherlink_netstack::debug_log("up: connect thread panicked");
    }
    result?;
    let transport = pending.borrow_mut().take();
    transport.ok_or_else(|| {
        ClientError::PlatformError("connect finished without a transport".to_string())
    })
}

/// Connect result shared between the helper thread and the setup hooks.
struct Pending<T> {
    rx: mpsc::Receiver<Result<(SocketAddr, T)>>,
    slot: Option<(SocketAddr, T)>,
    done: bool,
}

impl<T> Pending<T> {
    fn new(rx: mpsc::Receiver<Result<(SocketAddr, T)>>) -> Self {
        Self {
            rx,
            slot: None,
            done: false,
        }
    }

    /// Non-blocking poll: caches a success, returns an error at once.
    fn poll(&mut self) -> Option<ClientError> {
        if self.slot.is_some() || self.done {
            return None;
        }
        match self.rx.try_recv() {
            Ok(Ok((addr, transport))) => {
                self.slot = Some((addr, transport));
                None
            }
            Ok(Err(e)) => {
                self.done = true;
                Some(e)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.done = true;
                Some(ClientError::PlatformError(
                    "connect thread ended without a result".to_string(),
                ))
            }
        }
    }

    /// Block for the winner and return its IPv4 address.
    fn wait_ip(&mut self) -> Result<Ipv4Addr> {
        if self.slot.is_none() && !self.done {
            match self.rx.recv() {
                Ok(Ok((addr, transport))) => self.slot = Some((addr, transport)),
                Ok(Err(e)) => {
                    self.done = true;
                    return Err(e);
                }
                Err(_) => {
                    self.done = true;
                    return Err(ClientError::PlatformError(
                        "connect thread ended without a result".to_string(),
                    ));
                }
            }
        }
        match self.slot.as_ref().map(|(addr, _)| addr.ip()) {
            Some(IpAddr::V4(ip)) => Ok(ip),
            Some(IpAddr::V6(_)) => Err(ClientError::PlatformError(
                "connect winner is IPv6 (IPv6-only is not supported)".to_string(),
            )),
            None => Err(ClientError::PlatformError(
                "connect finished without a transport".to_string(),
            )),
        }
    }

    fn ready(&mut self) -> Result<()> {
        if self.slot.is_some() {
            Ok(())
        } else {
            self.wait_ip().map(|_| ())
        }
    }

    fn take(&mut self) -> Option<(SocketAddr, T)> {
        self.slot.take()
    }
}

/// Down: replay the applied-change log, consume the state file, destroy TUN.
///
/// Safe no-op when not up; every step is best-effort so teardown never
/// fails its caller (idempotent by contract). Replay outcomes are traced
/// (never silent) under `AETHERLINK_DEBUG`.
pub fn down(platform: &mut dyn Platform) -> Result<()> {
    let _guard = lock_reconfigure();
    // Hotspot first: its NAT points into the TUN, so stop sharing before
    // the device goes away (no-op when no sidecar was ever written).
    let _ = platform.hotspot_down();
    let path = platform.state_path();
    match UpState::load(&path) {
        Ok(state) => {
            match platform.restore_applied(&state) {
                Ok(()) => aetherlink_netstack::debug_log("down: replay ok"),
                Err(e) => {
                    aetherlink_netstack::debug_log(&format!("down: replay issues: {e}"));
                    if state.applied.contains(&AppliedChange::Ipv6Block) {
                        return Err(e);
                    }
                }
            }
            let _ = std::fs::remove_file(&path);
        }
        Err(e) => {
            aetherlink_netstack::debug_log(&format!("down: no state ({e}), tun teardown only"));
        }
    }
    let _ = platform.tun_down();
    Ok(())
}

/// Live transport: connected TLS stream plus established session.
pub struct ConnectedTunnel {
    /// TLS stream (caller pumps mux frames through it).
    pub stream: tls::ClientTlsStream,
    /// Session: fresh mux plus traffic keys (`tx` = client→server).
    pub sess: session::ClientSession,
}

/// Connect transport: TCP + TLS (SNI from config) + AUTH handshake.
///
/// Resolution happens once here, over system DNS, pre-tunnel. Pass `None`
/// for the production system-roots verifier, `Some(..)` for tests.
pub fn connect(
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
) -> Result<ConnectedTunnel> {
    connect_with_timeout(config, verifier, CONNECT_TIMEOUT)
}

/// Connect with an explicit TCP-connect deadline (tests shrink it).
///
/// Each resolved address gets its own `connect_timeout` budget: the first
/// reachable one wins, all failing reports the last error.
pub fn connect_with_timeout(
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    connect_timeout: Duration,
) -> Result<ConnectedTunnel> {
    connect_inner(config, verifier, connect_timeout, None)
}

/// Android transport: run `protector` on the socket *before* `connect()`.
///
/// `VpnService.protect(fd)` must happen while the socket still has no route,
/// otherwise the SYN to the server follows the default route into our own TUN
/// and the tunnel dials itself. A protector that returns `false` aborts with
/// [`ClientError::PermissionDenied`] before a packet is sent. Desktop callers
/// keep [`connect`] and pass no protector at all.
pub fn connect_protected<P>(
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    connect_timeout: Duration,
    protector: P,
) -> Result<ConnectedTunnel>
where
    P: Fn(SocketHandle) -> bool,
{
    connect_inner(
        config,
        verifier,
        connect_timeout,
        Some(&protector as &dyn Fn(SocketHandle) -> bool),
    )
}

fn best_effort_nodelay(result: std::io::Result<()>) {
    if let Err(e) = result {
        aetherlink_netstack::debug_log(&format!(
            "connect: TCP_NODELAY unavailable ({e}); continuing with Nagle"
        ));
    }
}

#[cfg(test)]
mod nodelay_tests {
    use super::best_effort_nodelay;

    #[test]
    fn optional_nodelay_failure_does_not_abort_connection() {
        // Winsock may reject TCP_NODELAY with WSAEINVAL (10022). It is a
        // performance hint; failing it must not prevent TLS/AUTH from trying.
        best_effort_nodelay(Err(std::io::Error::from_raw_os_error(10022)));
    }

    #[cfg(windows)]
    #[test]
    fn desktop_socket_can_send_immediately_after_connect() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        for _ in 0..16 {
            let mut client = super::open_socket(&addr, Duration::from_secs(3), None)
                .expect("desktop connect must finish before returning");
            client
                .write_all(b"x")
                .expect("first send must not be WSAENOTCONN");
            let (mut peer, _) = listener.accept().expect("accept");
            let mut byte = [0];
            peer.read_exact(&mut byte).expect("read first byte");
            assert_eq!(byte, *b"x");
        }
    }
}

/// Connect the transport to one already-resolved address.
///
/// Same TCP/TLS/AUTH path as [`connect_inner`], but never resolves: the
/// caller passes exactly the address that [`up_with_server`] will pin. SNI
/// still comes from `config.outer_sni`; `protector` is for Android.
pub fn connect_to(
    addr: SocketAddr,
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    connect_timeout: Duration,
    protector: Option<&dyn Fn(SocketHandle) -> bool>,
) -> Result<ConnectedTunnel> {
    let connect_started = Instant::now();
    let tcp_started = Instant::now();
    let sock = open_socket(&addr, connect_timeout, protector)?;
    aetherlink_netstack::timing("tcp_connect", tcp_started);
    // Raise non-blocking AFD send buffer on Windows for high-BDP WAN uploads
    // (`4 MiB / 115ms ≈ 278 Mbps`). Never set `SO_RCVBUF` on any OS and never
    // set `SO_SNDBUF`/`SO_RCVBUF` on Linux (`setsockopt` sets `SOCK_*BUF_LOCK`,
    // disabling kernel auto-tuning and clamping to default 208 KiB `wmem_max`).
    #[cfg(windows)]
    {
        let sr = socket2::SockRef::from(&sock);
        let _ = sr.set_send_buffer_size(2 * 1024 * 1024);
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(15))
            .with_interval(Duration::from_secs(5));
        let _ = sr.set_tcp_keepalive(&ka);
    }
    // Nagle can stall small frames behind delayed ACKs, but TCP_NODELAY is
    // only a tuning hint. Some Windows stacks return WSAEINVAL (10022) even
    // after connect; do not abort a potentially usable TLS transport for it.
    best_effort_nodelay(sock.set_nodelay(true));
    // Bounded handshake; the pump re-arms its own quanta once attached.
    sock.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| ClientError::PlatformError(format!("tcp read timeout: {e}")))?;
    sock.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| ClientError::PlatformError(format!("tcp write timeout: {e}")))?;
    aetherlink_netstack::debug_log(&format!("connect: tcp {addr} ok"));
    let tls_started = Instant::now();
    let name = tls::server_name(&config.outer_sni).map_err(ClientError::Core)?;
    let tls_cfg = Arc::new(match verifier {
        Some(verifier) => tls::client_config(verifier).map_err(ClientError::Core)?,
        // Android has no readable platform store: the app supplies the CA in
        // the config. Desktop leaves it unset and keeps system roots.
        None => tls::system_client_config_with_ca(config.tls_ca_pem.as_deref())
            .map_err(ClientError::Core)?,
    });
    let mut stream = tls::connect_tls(sock, name, &tls_cfg).map_err(ClientError::Core)?;
    aetherlink_netstack::timing("tls", tls_started);
    aetherlink_netstack::debug_log("connect: tls ok");
    let auth_started = Instant::now();
    let nonce = aetherlink_crypto::auth::generate_nonce();
    let sess = session::handshake_client(&mut stream, config.psk.as_bytes(), &nonce)
        .map_err(ClientError::Core)?;
    aetherlink_netstack::timing("auth", auth_started);
    aetherlink_netstack::debug_log("connect: auth ok");
    aetherlink_netstack::timing("connect_total", connect_started);
    Ok(ConnectedTunnel { stream, sess })
}

/// Try resolved addresses in order and return the one that actually won.
///
/// `budget` is shared across the whole attempt, so `N` dead addresses cost at
/// most `budget`, not `N × CONNECT_TIMEOUT`: each address gets
/// `min(CONNECT_TIMEOUT, remaining)` and the loop stops when less than a second
/// is left. A refused `VpnService.protect()`, a TLS failure or an AUTH
/// rejection is final (another address cannot fix it); only a TCP
/// `PlatformError` moves on to the next address.
pub fn connect_any(
    addrs: &[SocketAddr],
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    budget: Duration,
) -> Result<(SocketAddr, ConnectedTunnel)> {
    let started = Instant::now();
    let mut last_err = "no server address".to_string();
    for addr in addrs {
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining < Duration::from_secs(1) {
            aetherlink_netstack::debug_log("connect_any: budget exhausted");
            break;
        }
        let timeout = CONNECT_TIMEOUT.min(remaining);
        match connect_to(*addr, config, verifier.clone(), timeout, None) {
            Ok(tunnel) => {
                aetherlink_netstack::debug_log(&format!("connect_any: {addr} won"));
                return Ok((*addr, tunnel));
            }
            Err(ClientError::PermissionDenied(msg)) => {
                return Err(ClientError::PermissionDenied(msg))
            }
            Err(ClientError::PlatformError(msg)) => {
                aetherlink_netstack::debug_log(&format!("connect_any: {addr} failed: {msg}"));
                last_err = msg;
            }
            Err(other) => return Err(other),
        }
    }
    Err(ClientError::PlatformError(last_err))
}

fn connect_inner(
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    connect_timeout: Duration,
    protector: Option<&dyn Fn(SocketHandle) -> bool>,
) -> Result<ConnectedTunnel> {
    let (host, port) = config
        .server_addr
        .rsplit_once(':')
        .ok_or_else(|| ClientError::ConfigError("server_addr must be host:port".to_string()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| ClientError::ConfigError("server_addr port invalid".to_string()))?;
    // Resolve once, then race each address against the connect deadline:
    // plain TcpStream::connect has no timeout and would hold the FFI lock
    // for the OS SYN-retry budget (~2min on Windows) on a black-holed peer.
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ClientError::PlatformError(format!("resolve {host}: {e}")))?
        .collect();
    // Prefer IPv4 first to match `up()`'s pinned route selection.
    addrs.sort_by_key(|a| !a.is_ipv4());
    let mut last_err = "no server address".to_string();
    for addr in &addrs {
        match connect_to(*addr, config, verifier.clone(), connect_timeout, protector) {
            Ok(tunnel) => return Ok(tunnel),
            // A refused protect() is final: the next address would need the
            // same protection, and the decision is the user's, not the DNS's.
            Err(ClientError::PermissionDenied(msg)) => {
                return Err(ClientError::PermissionDenied(msg))
            }
            Err(ClientError::PlatformError(msg)) => last_err = msg,
            Err(other) => return Err(other),
        }
    }
    Err(ClientError::PlatformError(last_err))
}

/// Whether a nonblocking `connect` error means "still in progress".
fn connect_pending(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
        return true;
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::EINPROGRESS) {
        return true;
    }
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(10035..=10037)) {
        return true;
    }
    false
}

/// Nonblocking connect with a deadline that really checks completion.
///
/// `socket2::Socket::connect_timeout` relies on `WSAPoll` on Windows; a failed
/// or still-pending connect can be reported as writable without `POLLERR`, so
/// it returns `Ok(())` for an unreachable peer. The TLS handshake then waits
/// its own timeout and surfaces `CoreError` instead of the connect deadline.
/// Poll `peer_addr`/`SO_ERROR` directly and never report success until the
/// socket is actually connected.
fn connect_socket(
    socket: &socket2::Socket,
    addr: socket2::SockAddr,
    timeout: Duration,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    socket.set_nonblocking(true)?;
    let started = Instant::now();
    let result = match socket.connect(&addr) {
        Ok(()) => Ok(()),
        Err(e) if connect_pending(&e) => loop {
            if socket.peer_addr().is_ok() {
                break Ok(());
            }
            match socket.take_error() {
                Ok(Some(e)) if !connect_pending(&e) => break Err(e),
                Ok(_) => {}
                Err(e) => break Err(e),
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break Err(Error::new(
                    ErrorKind::TimedOut,
                    format!("tcp connect timed out after {timeout:?}"),
                ));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(5)));
        },
        Err(e) => Err(e),
    };
    let _ = socket.set_nonblocking(false);
    result
}

/// Create the transport socket, protect it if asked, then connect.
///
/// Android needs `socket2` to protect the socket before SYN. On Windows
/// desktop, use the standard library's connect-with-deadline instead: the
/// socket2 nonblocking path can report a peer before the socket is ready to
/// send (WSAENOTCONN at TLS handshake). This path has no protector to invoke.
fn open_socket(
    addr: &SocketAddr,
    connect_timeout: Duration,
    protector: Option<&dyn Fn(SocketHandle) -> bool>,
) -> Result<TcpStream> {
    #[cfg(windows)]
    if protector.is_none() {
        return TcpStream::connect_timeout(addr, connect_timeout)
            .map_err(|e| ClientError::PlatformError(format!("tcp connect {addr}: {e}")));
    }
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|e| ClientError::PlatformError(format!("socket: {e}")))?;
    if let Some(protector) = protector {
        // Before connect(): once the SYN is out, protect() cannot save it.
        if !protector(raw_handle(&socket)) {
            return Err(ClientError::PermissionDenied(
                "VpnService.protect() refused the transport socket".to_string(),
            ));
        }
    }
    connect_socket(&socket, (*addr).into(), connect_timeout)
        .map_err(|e| ClientError::PlatformError(format!("tcp connect {addr}: {e}")))?;
    Ok(socket.into())
}

#[cfg(unix)]
fn raw_handle(socket: &socket2::Socket) -> SocketHandle {
    use std::os::fd::AsRawFd;
    socket.as_raw_fd()
}

#[cfg(windows)]
fn raw_handle(socket: &socket2::Socket) -> SocketHandle {
    use std::os::windows::io::AsRawSocket;
    socket.as_raw_socket()
}

/// Attach the pump: connect the transport, then bridge TUN<->TLS session.
///
/// Single call for tests and `Client::up_full`: `tun` is shared with the
/// caller (usually the platform's held handle). Fails closed before any
/// byte moves when the handshake or spawn fails.
pub fn attach_pump<T>(
    tun: Arc<Mutex<T>>,
    config: &ClientConfig,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
) -> Result<crate::threads::PumpHandle>
where
    T: aetherlink_netstack::tun::TunPackets + Send + 'static,
{
    let tunnel = connect(config, verifier)?;
    let opts = crate::threads::TlsPumpOptions::from_config(config);
    crate::threads::spawn_pump_tls_with(tun, tunnel, opts, None::<crate::threads::NoReconnect>)
        .map_err(|e| ClientError::PlatformError(format!("pump spawn: {e}")))
}
