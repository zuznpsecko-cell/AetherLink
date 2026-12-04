//! Client tunnel lifecycle up/down (§5).
//!
//! `up` resolves the server once (system DNS, pre-tunnel), snapshots,
//! creates TUN, pins the server route via the previous gateway, installs
//! IP-family direct rules, switches default into TUN and forces DNS —
//! rolling everything back on the first error, leaving no traces.
//! `down` is a safe no-op when the tunnel is not up. One global mutex
//! serializes reconfiguration.

use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

/// Bring the tunnel up against `platform`. Idempotent only via `Client`;
/// calling `up` twice without `down` re-applies (platforms dedupe).
///
/// Refuses when a state file already exists (a previous `up` is live or died
/// without cleanup): run `down`/`force_cleanup` first, never stack tunnels.
pub fn up(platform: &mut dyn Platform, config: &ClientConfig) -> Result<()> {
    let _guard = RECONFIGURE.lock().expect("reconfigure mutex");
    let (host, _port) = config
        .server_addr
        .rsplit_once(':')
        .ok_or_else(|| ClientError::ConfigError("server_addr must be host:port".to_string()))?;
    let state_path = platform.state_path();
    if state_path.exists() {
        return Err(ClientError::StaleState(
            "tunnel already up or stale state file: run down/cleanup first".to_string(),
        ));
    }
    // 1. Resolve once, pre-tunnel (a single system-DNS use is allowed here).
    // If a crashed run left system DNS pointing at `10.255.0.1` without a state
    // file, `resolve_host` fails until the adapter's DHCP DNS is restored.
    let ips = match platform.resolve_host(host) {
        Ok(ips) => ips,
        Err(first_err) => {
            let Ok(stale_snap) = platform.snapshot() else {
                return Err(first_err);
            };
            if !snapshot_has_tunnel_dns(&stale_snap) {
                return Err(first_err);
            }
            let iface = platform.captured_iface().unwrap_or_default();
            aetherlink_netstack::debug_log(&format!(
                "up: resolve failed under stale tunnel DNS (iface={iface}), resetting to DHCP"
            ));
            if platform.reset_dns_dhcp(&iface).is_err() {
                return Err(ClientError::StaleState(
                    "stale tunnel DNS blocked host resolution: run down/cleanup first".to_string(),
                ));
            }
            platform.resolve_host(host)?
        }
    };
    let server_ip = ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| ips.first())
        .copied()
        .ok_or_else(|| ClientError::PlatformError("no server address".to_string()))?;
    aetherlink_netstack::debug_log(&format!("up: server {host} -> {server_ip}"));
    // 2. Snapshot before touching anything.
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
    // Applied-change log, persisted around mutations so a crash mid-up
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
    if let Err(e) = platform.block_ipv6() {
        failed(platform, &applied);
        return Err(e);
    }
    // 3. TUN device.
    if let Err(e) = platform.tun_up("aether0", CLIENT_TUN_IP, config.mtu) {
        failed(platform, &applied);
        return Err(e);
    }
    applied.push(AppliedChange::TunUp("aether0".to_string()));
    // Bound once: every `persist` below reads the same adapter index.
    let tun_ifindex: Option<u32> = platform.tun_ifindex();

    if let Err(e) = persist(&applied, tun_ifindex) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::debug_log("up: tun ok");
    // 4. Optional LAN / Wi-Fi Hotspot gateway forwarding into `aether0`.
    if config.share_lan {
        applied.push(AppliedChange::LanGateway {
            prev_ip_forward: false,
        });
        if let Err(e) = persist(&applied, tun_ifindex) {
            failed(platform, &applied);
            return Err(e);
        }
        match platform.enable_lan_gateway("aether0", config.kill_switch) {
            Ok(prev) => {
                if let Some(AppliedChange::LanGateway { prev_ip_forward }) = applied.last_mut() {
                    *prev_ip_forward = prev;
                    if let Err(e) = persist(&applied, tun_ifindex) {
                        failed(platform, &applied);
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                failed(platform, &applied);
                return Err(e);
            }
        }
        aetherlink_netstack::debug_log("up: lan-gateway ok");
    }
    // 5. Pin the server IP via the previous default gateway.
    if let Some(gateway) = previous_gateway(&snap) {
        if let Err(e) = platform.pin_route(server_ip, gateway) {
            failed(platform, &applied);
            return Err(e);
        }
        applied.push(AppliedChange::PinnedRoute(server_ip.to_string()));
        if let Err(e) = persist(&applied, tun_ifindex) {
            failed(platform, &applied);
            return Err(e);
        }
    }
    // 6. IP-family direct rules (domain/suffix enforced at dial time).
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
    // 7. Journal before switching either half of the split default. Linux
    // applies two /1 routes: the second command can fail after the first worked.
    applied.push(AppliedChange::DefaultViaTun);
    if let Err(e) = persist(&applied, tun_ifindex) {
        failed(platform, &applied);
        return Err(e);
    }
    if let Err(e) = platform.default_via_tun() {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::debug_log("up: default-via-tun ok");
    // 8. resolvectl and resolv.conf replacement are multi-step too. Recovery
    // must know the original DNS even if force_dns returns an error midway.
    applied.push(AppliedChange::DnsOverride(snap.dns_servers.clone()));
    if let Err(e) = persist(&applied, tun_ifindex) {
        failed(platform, &applied);
        return Err(e);
    }
    if let Err(e) = platform.force_dns(VIRTUAL_DNS_IP) {
        failed(platform, &applied);
        return Err(e);
    }
    aetherlink_netstack::debug_log("up: dns ok");
    Ok(())
}

/// Down: replay the applied-change log, consume the state file, destroy TUN.
///
/// Safe no-op when not up; every step is best-effort so teardown never
/// fails its caller (idempotent by contract). Replay outcomes are traced
/// (never silent) under `AETHERLINK_DEBUG`.
pub fn down(platform: &mut dyn Platform) -> Result<()> {
    let _guard = RECONFIGURE.lock().expect("reconfigure mutex");
    let path = platform.state_path();
    match UpState::load(&path) {
        Ok(state) => {
            match platform.restore_applied(&state) {
                Ok(()) => aetherlink_netstack::debug_log("down: replay ok"),
                Err(e) => {
                    aetherlink_netstack::debug_log(&format!("down: replay issues: {e}"));
                    if state.applied.iter().any(|c| {
                        matches!(
                            c,
                            AppliedChange::Ipv6Block | AppliedChange::LanGateway { .. }
                        )
                    }) {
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
    let mut sock = None;
    for addr in &addrs {
        match open_socket(addr, connect_timeout, protector) {
            Ok(stream) => {
                sock = Some(stream);
                break;
            }
            // A refused protect() is final: the next address would need the
            // same protection, and the decision is the user's, not the DNS's.
            Err(ClientError::PermissionDenied(msg)) => {
                return Err(ClientError::PermissionDenied(msg))
            }
            Err(ClientError::PlatformError(msg)) => last_err = msg,
            Err(other) => return Err(other),
        }
    }
    let sock = sock.ok_or(ClientError::PlatformError(last_err))?;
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
    // Nagle would stall our small per-frame writes behind delayed ACKs.
    sock.set_nodelay(true)
        .map_err(|e| ClientError::PlatformError(format!("tcp nodelay: {e}")))?;
    // Bounded handshake; the pump re-arms its own quanta once attached.
    sock.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| ClientError::PlatformError(format!("tcp read timeout: {e}")))?;
    sock.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| ClientError::PlatformError(format!("tcp write timeout: {e}")))?;
    aetherlink_netstack::debug_log(&format!("connect: tcp {host}:{port} ok"));
    let name = tls::server_name(&config.outer_sni).map_err(ClientError::Core)?;
    let tls_cfg = Arc::new(match verifier {
        Some(verifier) => tls::client_config(verifier).map_err(ClientError::Core)?,
        // Android has no readable platform store: the app supplies the CA in
        // the config. Desktop leaves it unset and keeps system roots.
        None => tls::system_client_config_with_ca(config.tls_ca_pem.as_deref())
            .map_err(ClientError::Core)?,
    });
    let mut stream = tls::connect_tls(sock, name, &tls_cfg).map_err(ClientError::Core)?;
    aetherlink_netstack::debug_log("connect: tls ok");
    let nonce = aetherlink_crypto::auth::generate_nonce();
    let sess = session::handshake_client(&mut stream, config.psk.as_bytes(), &nonce)
        .map_err(ClientError::Core)?;
    aetherlink_netstack::debug_log("connect: auth ok");
    Ok(ConnectedTunnel { stream, sess })
}

/// Create the transport socket, protect it if asked, then connect.
///
/// `socket2` is used instead of `TcpStream::connect_timeout` solely because
/// the protect callback needs the socket *before* it is connected.
fn open_socket(
    addr: &SocketAddr,
    connect_timeout: Duration,
    protector: Option<&dyn Fn(SocketHandle) -> bool>,
) -> Result<TcpStream> {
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
    socket
        .connect_timeout(&(*addr).into(), connect_timeout)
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
