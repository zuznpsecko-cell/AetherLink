//! Linux network capture/apply helpers: pure parsers/builders + thin executors.
//!
//! Pure parsers (`parse_ip_route`, `parse_resolv_conf`, `parse_resolvectl_dns`)
//! and command builders run on every host OS so unit tests exercise them in
//! both Linux and Windows CI; OS execution uses `iproute2`, `resolvectl` /
//! `/etc/resolv.conf`, `ip6tables`, `iptables`, and `/proc/sys` under Linux.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use aetherlink_netstack::tun::Route;

use crate::{ClientError, Result};

/// Client-side virtual TUN CIDR (`10.255.0.2/30`, peer/DNS `10.255.0.1`).
pub const TUN_IP_CIDR: &str = "10.255.0.2/30";

/// Virtual gateway / DNS inside `10.255.0.0/30`.
pub const TUN_GW: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);

/// Dedicated `ip6tables` chain blocking non-loopback IPv6 (`OUTPUT` + `FORWARD`).
pub const IPV6_CHAIN: &str = "AETHERLINK_IPV6";

/// Dedicated `iptables` `filter` chain allowing LAN/AP traffic through `aether0`.
pub const FWD_CHAIN: &str = "AETHERLINK_FWD";

/// Dedicated `iptables` `nat` chain masquerading LAN/AP traffic onto `aether0`.
pub const NAT_CHAIN: &str = "AETHERLINK_NAT";

/// Dedicated `iptables` `nat` chain redirecting LAN/AP `:53` queries to `10.255.0.1:53`.
pub const DNS_CHAIN: &str = "AETHERLINK_DNS";

/// Dedicated `iptables` `mangle` chain clamping TCP MSS on forwarded flows.
pub const MANGLE_CHAIN: &str = "AETHERLINK_MANGLE";

/// Parsed Linux IPv4 routing table (`ip -4 route show`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxRouteTable {
    /// All captured IPv4 routes (winning default placed first as `"default"`).
    pub routes: Vec<Route>,
    /// Gateway IPv4 of the winning physical default route (`0.0.0.0` if on-link).
    pub default_gateway: Option<Ipv4Addr>,
    /// Physical egress interface of the winning default route (e.g. `"eth0"`).
    pub default_iface: Option<String>,
}

/// Normalize a bare IPv4 (`"1.2.3.4"`) to `"1.2.3.4/32"`; leave CIDRs untouched.
#[must_use]
pub fn normalize_cidr(dest: &str) -> String {
    let trimmed = dest.trim();
    if trimmed.contains('/') {
        trimmed.to_string()
    } else if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        format!("{ip}/32")
    } else {
        trimmed.to_string()
    }
}

/// Parse `ip -4 route show` output into a normalized [`LinuxRouteTable`].
///
/// Multiple `default` rows (e.g. Ethernet metric 100 + Wi-Fi metric 600) are
/// ranked by lowest `metric`, ignoring `aether0` so stale tunnel routes never
/// masquerade as the physical WAN interface.
pub fn parse_ip_route(output: &str) -> Result<LinuxRouteTable> {
    #[derive(Clone)]
    struct DefaultCandidate {
        via: Ipv4Addr,
        dev: Option<String>,
        metric: u32,
    }

    let mut defaults: Vec<DefaultCandidate> = Vec::new();
    let mut non_defaults: Vec<Route> = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        // Skip non-unicast route keywords (`unreachable`, `blackhole`, `local`, `broadcast`).
        let first = tokens[0];
        if matches!(
            first,
            "local"
                | "broadcast"
                | "unreachable"
                | "blackhole"
                | "prohibit"
                | "throw"
                | "multicast"
        ) {
            continue;
        }

        let mut via: Option<Ipv4Addr> = None;
        let mut src: Option<Ipv4Addr> = None;
        let mut dev: Option<String> = None;
        let mut metric: u32 = 0;

        let mut i = 1;
        while i < tokens.len() {
            match tokens[i] {
                "via" if i + 1 < tokens.len() => {
                    via = tokens[i + 1].parse::<Ipv4Addr>().ok();
                    i += 2;
                }
                "dev" if i + 1 < tokens.len() => {
                    dev = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "src" if i + 1 < tokens.len() => {
                    src = tokens[i + 1].parse::<Ipv4Addr>().ok();
                    i += 2;
                }
                "metric" if i + 1 < tokens.len() => {
                    metric = tokens[i + 1].parse::<u32>().unwrap_or(0);
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }

        if first == "default" || first == "0.0.0.0/0" {
            if dev.as_deref() == Some("aether0") {
                continue;
            }
            let gw = via.unwrap_or(Ipv4Addr::UNSPECIFIED);
            defaults.push(DefaultCandidate {
                via: gw,
                dev,
                metric,
            });
            continue;
        }

        let normalized = normalize_cidr(first);
        if normalized.parse::<ipnet::Ipv4Net>().is_err() {
            return Err(ClientError::PlatformError(format!(
                "cannot parse Linux route destination '{first}' in line: {line}"
            )));
        }
        if dev.as_deref() == Some("aether0") {
            continue;
        }
        let route_via = via.or(src).unwrap_or(Ipv4Addr::UNSPECIFIED).to_string();
        non_defaults.push(Route {
            dest: normalized,
            via: route_via,
        });
    }

    defaults.sort_by_key(|c| c.metric);
    let mut routes = Vec::with_capacity(defaults.len() + non_defaults.len());
    let mut default_gateway = None;
    let mut default_iface = None;

    for (idx, d) in defaults.into_iter().enumerate() {
        if idx == 0 {
            default_gateway = Some(d.via);
            default_iface = d.dev;
        }
        routes.push(Route {
            dest: "default".to_string(),
            via: d.via.to_string(),
        });
    }
    routes.extend(non_defaults);

    Ok(LinuxRouteTable {
        routes,
        default_gateway,
        default_iface,
    })
}

/// True if `/etc/resolv.conf` delegates resolution to `systemd-resolved`'s local stub.
#[must_use]
pub fn resolv_conf_uses_systemd_stub(text: &str) -> bool {
    for raw in text.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(addr) = parts.next() {
                if addr == "127.0.0.53" || addr == "127.0.0.54" {
                    return true;
                }
            }
        }
    }
    false
}

/// Extract IPv4 `nameserver` entries from `/etc/resolv.conf` content.
#[must_use]
pub fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip_str) = parts.next() {
                if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                    let s = v4.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

/// Parse `resolvectl dns` output (`Global: ...` / `Link N (ifname): ...`).
///
/// Preserves `10.255.0.1` if `aether0` still holds a stale tunnel resolver so
/// `lifecycle::up` and `cleanup` can detect and self-heal crashed runs.
#[must_use]
pub fn parse_resolvectl_dns(text: &str, target_iface: Option<&str>) -> Vec<String> {
    let mut global_v4: Vec<String> = Vec::new();
    let mut target_v4: Vec<String> = Vec::new();
    let mut other_v4: Vec<String> = Vec::new();
    let mut stale_tunnel = false;

    for raw in text.lines() {
        let line = raw.trim();
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let ips: Vec<String> = rhs
            .split_whitespace()
            .filter_map(|tok| tok.parse::<Ipv4Addr>().ok())
            .filter(|ip| *ip != Ipv4Addr::new(127, 0, 0, 53) && *ip != Ipv4Addr::new(127, 0, 0, 54))
            .map(|ip| ip.to_string())
            .collect();

        if lhs.trim() == "Global" {
            for ip in ips {
                if !global_v4.contains(&ip) {
                    global_v4.push(ip);
                }
            }
            continue;
        }

        // Format: `Link 2 (eth0)`
        let iface = lhs
            .split_once('(')
            .and_then(|(_, rest)| rest.strip_suffix(')'))
            .map(str::trim);

        if iface == Some("aether0") {
            if ips.iter().any(|ip| ip == "10.255.0.1") {
                stale_tunnel = true;
            }
            continue;
        }

        if let Some(want) = target_iface.filter(|s| !s.is_empty()) {
            if iface == Some(want) {
                for ip in ips {
                    if !target_v4.contains(&ip) {
                        target_v4.push(ip);
                    }
                }
                continue;
            }
        }

        for ip in ips {
            if !other_v4.contains(&ip) {
                other_v4.push(ip);
            }
        }
    }

    let mut chosen = if !target_v4.is_empty() {
        target_v4
    } else if !global_v4.is_empty() {
        global_v4
    } else {
        other_v4
    };

    if stale_tunnel && !chosen.iter().any(|s| s == "10.255.0.1") {
        chosen.insert(0, "10.255.0.1".to_string());
    }
    chosen
}

/// Format a clean `/etc/resolv.conf` body from IPv4 nameservers.
#[must_use]
pub fn format_resolv_conf(servers: &[String]) -> String {
    let mut s = String::from("# Managed by AetherLink\n");
    for srv in servers {
        s.push_str("nameserver ");
        s.push_str(srv.trim());
        s.push('\n');
    }
    s
}

/// `ip` args to assign `10.255.0.2/30` to `name`.
#[must_use]
pub fn tun_addr_args(name: &str) -> Vec<String> {
    vec![
        "-4".to_string(),
        "addr".to_string(),
        "replace".to_string(),
        TUN_IP_CIDR.to_string(),
        "dev".to_string(),
        name.to_string(),
    ]
}

/// `ip` args to configure MTU and bring `name` UP.
#[must_use]
pub fn tun_link_up_cmds(name: &str, mtu: u32) -> [Vec<String>; 2] {
    [
        vec![
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            name.to_string(),
            "mtu".to_string(),
            mtu.to_string(),
        ],
        vec![
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            name.to_string(),
            "up".to_string(),
        ],
    ]
}

/// `ip` args to delete a lingering interface by name.
#[must_use]
pub fn tun_del_args(name: &str) -> Vec<String> {
    vec![
        "link".to_string(),
        "delete".to_string(),
        "dev".to_string(),
        name.to_string(),
    ]
}

/// `ip` args to install/replace a direct or server-pin route via the physical gateway.
#[must_use]
pub fn route_replace_args(dest: &str, via: Ipv4Addr, dev: Option<&str>) -> Vec<String> {
    let cidr = normalize_cidr(dest);
    let mut args = vec![
        "-4".to_string(),
        "route".to_string(),
        "replace".to_string(),
        cidr,
    ];
    if !via.is_unspecified() {
        args.push("via".to_string());
        args.push(via.to_string());
    }
    if let Some(d) = dev.filter(|s| !s.is_empty()) {
        args.push("dev".to_string());
        args.push(d.to_string());
    }
    args
}

/// `ip` args to delete an installed direct or server-pin route.
#[must_use]
pub fn route_del_args(dest: &str) -> Vec<String> {
    vec![
        "-4".to_string(),
        "route".to_string(),
        "del".to_string(),
        normalize_cidr(dest),
    ]
}

/// `ip` args for full-tunnel `/1` split (`0.0.0.0/1` + `128.0.0.0/1`) via `10.255.0.1`.
#[must_use]
pub fn default_via_tun_cmds(tun_name: &str) -> [Vec<String>; 2] {
    let gw = TUN_GW.to_string();
    [
        vec![
            "-4".to_string(),
            "route".to_string(),
            "replace".to_string(),
            "0.0.0.0/1".to_string(),
            "via".to_string(),
            gw.clone(),
            "dev".to_string(),
            tun_name.to_string(),
        ],
        vec![
            "-4".to_string(),
            "route".to_string(),
            "replace".to_string(),
            "128.0.0.0/1".to_string(),
            "via".to_string(),
            gw,
            "dev".to_string(),
            tun_name.to_string(),
        ],
    ]
}

/// `ip` args to remove `0.0.0.0/1` and `128.0.0.0/1` on `tun_name`.
#[must_use]
pub fn remove_default_via_tun_cmds(tun_name: &str) -> [Vec<String>; 2] {
    [
        vec![
            "-4".to_string(),
            "route".to_string(),
            "del".to_string(),
            "0.0.0.0/1".to_string(),
            "dev".to_string(),
            tun_name.to_string(),
        ],
        vec![
            "-4".to_string(),
            "route".to_string(),
            "del".to_string(),
            "128.0.0.0/1".to_string(),
            "dev".to_string(),
            tun_name.to_string(),
        ],
    ]
}

/// `resolvectl` invocations to pin all DNS (`~.`) onto `tun_name`.
#[must_use]
pub fn resolvectl_force_dns_cmds(
    tun_name: &str,
    dns: Ipv4Addr,
    phys_iface: Option<&str>,
) -> Vec<Vec<String>> {
    let mut cmds = vec![
        vec!["dns".into(), tun_name.into(), dns.to_string()],
        vec!["domain".into(), tun_name.into(), "~.".into()],
        vec!["default-route".into(), tun_name.into(), "yes".into()],
    ];
    if let Some(iface) = phys_iface.filter(|s| !s.is_empty()) {
        cmds.push(vec!["default-route".into(), iface.into(), "no".into()]);
    }
    cmds.push(vec!["flush-caches".into()]);
    cmds
}

/// `resolvectl` invocations to restore physical interface DNS after `down`/`cleanup`.
#[must_use]
pub fn resolvectl_restore_dns_cmds(tun_name: &str, phys_iface: Option<&str>) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if let Some(iface) = phys_iface.filter(|s| !s.is_empty()) {
        cmds.push(vec![
            "default-route".to_string(),
            iface.to_string(),
            "yes".to_string(),
        ]);
    }
    cmds.push(vec!["revert".to_string(), tun_name.to_string()]);
    cmds.push(vec!["flush-caches".to_string()]);
    cmds
}

/// `ip6tables` rules populating [`IPV6_CHAIN`] (allow loopback, reject everything else).
#[must_use]
pub fn ipv6_chain_populate_cmds() -> Vec<Vec<String>> {
    vec![
        vec!["-w".into(), "5".into(), "-F".into(), IPV6_CHAIN.into()],
        vec![
            "-w".into(),
            "5".into(),
            "-A".into(),
            IPV6_CHAIN.into(),
            "-o".into(),
            "lo".into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-A".into(),
            IPV6_CHAIN.into(),
            "-j".into(),
            "REJECT".into(),
        ],
    ]
}

/// `iptables` rules populating the four LAN / Wi-Fi Hotspot gateway chains.
///
/// Covers:
/// 1. `mangle` (`AETHERLINK_MANGLE`): TCP MSS clamping to path MTU on `<tun_name>`
/// 2. `filter` (`AETHERLINK_FWD`): allow LAN/AP -> `<tun_name>` and established replies
///    (placed at index 1 of `FORWARD` so Docker/UFW `DROP` policies never block AP clients),
///    plus optional `kill_switch` rejecting non-tunnel forwarding out `<wan_iface>`
/// 3. `nat` (`AETHERLINK_NAT`): `MASQUERADE` onto `<tun_name>` (`10.255.0.2`)
/// 4. `nat` (`AETHERLINK_DNS`): redirect downstream client UDP & TCP `:53` queries to
///    `10.255.0.1:53` inside the encrypted tunnel (skipping `lo`, `<tun_name>`, `<wan_iface>`).
#[must_use]
pub fn lan_gateway_populate_cmds(
    tun_name: &str,
    wan_iface: Option<&str>,
    kill_switch: bool,
) -> Vec<Vec<String>> {
    let mut cmds = vec![
        // 1. mangle TCPMSS clamp
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "mangle".into(),
            "-F".into(),
            MANGLE_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "mangle".into(),
            "-A".into(),
            MANGLE_CHAIN.into(),
            "-o".into(),
            tun_name.into(),
            "-p".into(),
            "tcp".into(),
            "--tcp-flags".into(),
            "SYN,RST".into(),
            "SYN".into(),
            "-j".into(),
            "TCPMSS".into(),
            "--clamp-mss-to-pmtu".into(),
        ],
        // 2. filter FORWARD allow
        vec!["-w".into(), "5".into(), "-F".into(), FWD_CHAIN.into()],
        vec![
            "-w".into(),
            "5".into(),
            "-A".into(),
            FWD_CHAIN.into(),
            "-o".into(),
            tun_name.into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-A".into(),
            FWD_CHAIN.into(),
            "-i".into(),
            tun_name.into(),
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "RELATED,ESTABLISHED".into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
    ];

    if kill_switch {
        if let Some(wan) = wan_iface.filter(|s| !s.is_empty()) {
            cmds.push(vec![
                "-w".into(),
                "5".into(),
                "-A".into(),
                FWD_CHAIN.into(),
                "!".into(),
                "-i".into(),
                tun_name.into(),
                "-o".into(),
                wan.into(),
                "-j".into(),
                "REJECT".into(),
            ]);
        }
    }

    // 3. nat POSTROUTING MASQUERADE
    cmds.push(vec![
        "-w".into(),
        "5".into(),
        "-t".into(),
        "nat".into(),
        "-F".into(),
        NAT_CHAIN.into(),
    ]);
    cmds.push(vec![
        "-w".into(),
        "5".into(),
        "-t".into(),
        "nat".into(),
        "-A".into(),
        NAT_CHAIN.into(),
        "-o".into(),
        tun_name.into(),
        "-j".into(),
        "MASQUERADE".into(),
    ]);

    // 4. nat PREROUTING DNS redirect for downstream AP/LAN interfaces
    cmds.push(vec![
        "-w".into(),
        "5".into(),
        "-t".into(),
        "nat".into(),
        "-F".into(),
        DNS_CHAIN.into(),
    ]);
    cmds.push(vec![
        "-w".into(),
        "5".into(),
        "-t".into(),
        "nat".into(),
        "-A".into(),
        DNS_CHAIN.into(),
        "-i".into(),
        "lo".into(),
        "-j".into(),
        "RETURN".into(),
    ]);
    cmds.push(vec![
        "-w".into(),
        "5".into(),
        "-t".into(),
        "nat".into(),
        "-A".into(),
        DNS_CHAIN.into(),
        "-i".into(),
        tun_name.into(),
        "-j".into(),
        "RETURN".into(),
    ]);
    if let Some(wan) = wan_iface.filter(|s| !s.is_empty()) {
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-A".into(),
            DNS_CHAIN.into(),
            "-i".into(),
            wan.into(),
            "-j".into(),
            "RETURN".into(),
        ]);
    }
    for proto in ["udp", "tcp"] {
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-A".into(),
            DNS_CHAIN.into(),
            "-p".into(),
            proto.into(),
            "--dport".into(),
            "53".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "10.255.0.1:53".into(),
        ]);
    }

    cmds
}

/// Companion backup paths alongside `state.json` for `/etc/resolv.conf` restore.
#[must_use]
pub fn resolv_backup_paths(state_path: &Path) -> (PathBuf, PathBuf) {
    let dir = state_path.parent().unwrap_or_else(|| Path::new("/tmp"));
    (
        dir.join("resolv.conf.aetherlink.bak"),
        dir.join("resolv.conf.aetherlink.symlink"),
    )
}

#[cfg(target_os = "linux")]
mod exec {
    use std::process::Command;

    use super::*;

    const SEARCH_DIRS: &[&str] = &["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

    pub fn find_tool(prog: &str) -> PathBuf {
        if prog.contains('/') {
            return PathBuf::from(prog);
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(prog);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        for dir in SEARCH_DIRS {
            let candidate = Path::new(dir).join(prog);
            if candidate.is_file() {
                return candidate;
            }
        }
        PathBuf::from(prog)
    }

    fn augmented_path() -> String {
        let cur = std::env::var("PATH").unwrap_or_default();
        if cur.is_empty() {
            "/usr/sbin:/sbin:/usr/bin:/bin".to_string()
        } else {
            format!("{cur}:/usr/sbin:/sbin:/usr/bin:/bin")
        }
    }

    pub fn run_checked(prog: &str, args: &[String]) -> Result<String> {
        let bin = find_tool(prog);
        let out = Command::new(&bin)
            .args(args)
            .env("PATH", augmented_path())
            .env("LC_ALL", "C")
            .output()
            .map_err(|e| {
                ClientError::PlatformError(format!("exec {prog} {}: {e}", args.join(" ")))
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            return Err(ClientError::PlatformError(format!(
                "{prog} {} exited {:?}: {detail}",
                args.join(" "),
                out.status.code()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn run_ok(prog: &str, args: &[String]) -> bool {
        let bin = find_tool(prog);
        Command::new(bin)
            .args(args)
            .env("PATH", augmented_path())
            .env("LC_ALL", "C")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    pub fn capture_routes() -> Result<LinuxRouteTable> {
        let args = ["-4".to_string(), "route".to_string(), "show".to_string()];
        let raw = run_checked("ip", &args)?;
        parse_ip_route(&raw)
    }

    pub fn systemd_resolved_active() -> bool {
        if !find_tool("resolvectl").is_file() {
            return false;
        }
        let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") else {
            return false;
        };
        if !resolv_conf_uses_systemd_stub(&resolv) {
            return false;
        }
        run_ok("resolvectl", &["dns".to_string()])
    }

    pub fn read_dns(default_iface: Option<&str>) -> Result<Vec<String>> {
        if systemd_resolved_active() {
            let raw = run_checked("resolvectl", &["dns".to_string()])?;
            let parsed = parse_resolvectl_dns(&raw, default_iface);
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }
        match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(text) => Ok(parse_resolv_conf(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(ClientError::PlatformError(format!(
                "read /etc/resolv.conf: {e}"
            ))),
        }
    }

    pub fn configure_tun_link(name: &str, mtu: u32) -> Result<()> {
        // Best-effort kernel sysctls on transient `aether0`: suppress IPv6 RA/RS
        // chatter inside our IPv4-only TUN and relax strict rp_filter for NATed flows.
        let v6_ctl = format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6");
        let rp_ctl = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
        let _ = std::fs::write(v6_ctl, "1\n");
        let _ = std::fs::write(rp_ctl, "0\n");

        run_checked("ip", &tun_addr_args(name))?;
        for cmd in tun_link_up_cmds(name, mtu) {
            run_checked("ip", &cmd)?;
        }
        Ok(())
    }

    pub fn force_dns(
        state_path: &Path,
        tun_name: &str,
        dns: Ipv4Addr,
        phys_iface: Option<&str>,
    ) -> Result<()> {
        if systemd_resolved_active() {
            for cmd in resolvectl_force_dns_cmds(tun_name, dns, phys_iface) {
                if cmd.first().map(String::as_str) == Some("flush-caches") {
                    let _ = run_checked("resolvectl", &cmd);
                } else {
                    run_checked("resolvectl", &cmd)?;
                }
            }
            return Ok(());
        }

        let resolv_path = Path::new("/etc/resolv.conf");
        let (bak_path, sym_path) = resolv_backup_paths(state_path);
        if let Some(parent) = bak_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        // Preserve original `/etc/resolv.conf` (and symlink target if symlinked)
        // unless a backup from an uncleaned crash already exists.
        if !bak_path.exists() && !sym_path.exists() {
            if let Ok(meta) = std::fs::symlink_metadata(resolv_path) {
                if meta.file_type().is_symlink() {
                    if let Ok(target) = std::fs::read_link(resolv_path) {
                        std::fs::write(&sym_path, target.to_string_lossy().as_bytes()).map_err(
                            |e| ClientError::PlatformError(format!("backup resolv symlink: {e}")),
                        )?;
                    }
                }
                if let Ok(existing) = std::fs::read(resolv_path) {
                    let text = String::from_utf8_lossy(&existing);
                    if parse_resolv_conf(&text) != vec!["10.255.0.1".to_string()] {
                        std::fs::write(&bak_path, &existing).map_err(|e| {
                            ClientError::PlatformError(format!("backup /etc/resolv.conf: {e}"))
                        })?;
                    }
                }
            }
        }

        // Replace symlink cleanly so we never overwrite NetworkManager/systemd runtime files.
        if std::fs::symlink_metadata(resolv_path).is_ok_and(|m| m.file_type().is_symlink()) {
            std::fs::remove_file(resolv_path).map_err(|e| {
                ClientError::PlatformError(format!("unlink /etc/resolv.conf symlink: {e}"))
            })?;
        }

        let body = format_resolv_conf(&[dns.to_string()]);
        std::fs::write(resolv_path, body)
            .map_err(|e| ClientError::PlatformError(format!("write /etc/resolv.conf: {e}")))?;
        Ok(())
    }

    pub fn restore_dns(
        state_path: &Path,
        tun_name: &str,
        phys_iface: Option<&str>,
        servers: &[String],
    ) -> Result<()> {
        if find_tool("resolvectl").is_file() {
            for cmd in resolvectl_restore_dns_cmds(tun_name, phys_iface) {
                let _ = run_checked("resolvectl", &cmd);
            }
        }

        let resolv_path = Path::new("/etc/resolv.conf");
        let (bak_path, sym_path) = resolv_backup_paths(state_path);

        if sym_path.exists() {
            let target_raw = std::fs::read_to_string(&sym_path).map_err(|e| {
                ClientError::PlatformError(format!("read resolv symlink backup: {e}"))
            })?;
            let target = target_raw.trim();
            if !target.is_empty() {
                let _ = std::fs::remove_file(resolv_path);
                std::os::unix::fs::symlink(target, resolv_path).map_err(|e| {
                    ClientError::PlatformError(format!(
                        "restore /etc/resolv.conf symlink -> {target}: {e}"
                    ))
                })?;
            }
            let _ = std::fs::remove_file(&sym_path);
            let _ = std::fs::remove_file(&bak_path);
            return Ok(());
        }

        if bak_path.exists() {
            let saved = std::fs::read(&bak_path)
                .map_err(|e| ClientError::PlatformError(format!("read resolv.conf backup: {e}")))?;
            let _ = std::fs::remove_file(resolv_path);
            std::fs::write(resolv_path, saved).map_err(|e| {
                ClientError::PlatformError(format!("restore /etc/resolv.conf: {e}"))
            })?;
            let _ = std::fs::remove_file(&bak_path);
            return Ok(());
        }

        // Fallback if backup files were purged: rewrite from journaled `servers`
        // when `/etc/resolv.conf` still points at `10.255.0.1`.
        if let Ok(cur) = std::fs::read_to_string(resolv_path) {
            if parse_resolv_conf(&cur).iter().any(|s| s == "10.255.0.1") && !servers.is_empty() {
                std::fs::write(resolv_path, format_resolv_conf(servers)).map_err(|e| {
                    ClientError::PlatformError(format!("rewrite /etc/resolv.conf: {e}"))
                })?;
            }
        }
        Ok(())
    }

    pub fn reset_dns_dhcp(state_path: &Path, phys_iface: &str) -> Result<()> {
        restore_dns(state_path, "aether0", Some(phys_iface), &[])?;

        let resolv_path = Path::new("/etc/resolv.conf");
        if let Ok(cur) = std::fs::read_to_string(resolv_path) {
            if parse_resolv_conf(&cur).iter().any(|s| s == "10.255.0.1") {
                for candidate in [
                    "/run/systemd/resolve/stub-resolv.conf",
                    "/run/NetworkManager/resolv.conf",
                    "/run/systemd/resolve/resolv.conf",
                ] {
                    if let Ok(alt) = std::fs::read_to_string(candidate) {
                        if !parse_resolv_conf(&alt).iter().any(|s| s == "10.255.0.1") {
                            let _ = std::fs::remove_file(resolv_path);
                            std::os::unix::fs::symlink(candidate, resolv_path).map_err(|e| {
                                ClientError::PlatformError(format!(
                                    "relink /etc/resolv.conf -> {candidate}: {e}"
                                ))
                            })?;
                            return Ok(());
                        }
                    }
                }
                if !phys_iface.is_empty() && find_tool("nmcli").is_file() {
                    let _ = run_checked(
                        "nmcli",
                        &[
                            "device".to_string(),
                            "reapply".to_string(),
                            phys_iface.to_string(),
                        ],
                    );
                }
            }
        }
        Ok(())
    }

    fn delete_jump_all(bin: &str, table: Option<&str>, parent: &str, target_chain: &str) {
        for _ in 0..8 {
            let mut args = vec!["-w".to_string(), "5".to_string()];
            if let Some(t) = table {
                args.push("-t".to_string());
                args.push(t.to_string());
            }
            args.push("-D".to_string());
            args.push(parent.to_string());
            args.push("-j".to_string());
            args.push(target_chain.to_string());
            if !run_ok(bin, &args) {
                break;
            }
        }
    }

    fn ensure_chain(bin: &str, table: Option<&str>, chain: &str) {
        let mut args = vec!["-w".to_string(), "5".to_string()];
        if let Some(t) = table {
            args.push("-t".to_string());
            args.push(t.to_string());
        }
        args.push("-N".to_string());
        args.push(chain.to_string());
        let _ = run_ok(bin, &args);
    }

    fn insert_jump_top(
        bin: &str,
        table: Option<&str>,
        parent: &str,
        target_chain: &str,
    ) -> Result<()> {
        delete_jump_all(bin, table, parent, target_chain);
        let mut args = vec!["-w".to_string(), "5".to_string()];
        if let Some(t) = table {
            args.push("-t".to_string());
            args.push(t.to_string());
        }
        args.push("-I".to_string());
        args.push(parent.to_string());
        args.push("1".to_string());
        args.push("-j".to_string());
        args.push(target_chain.to_string());
        run_checked(bin, &args)?;
        Ok(())
    }

    fn remove_chain_idempotent(
        bin: &str,
        table: Option<&str>,
        parents: &[&str],
        chain: &str,
    ) -> Result<()> {
        for p in parents {
            delete_jump_all(bin, table, p, chain);
        }
        let mut check_args = vec!["-w".to_string(), "5".to_string()];
        if let Some(t) = table {
            check_args.push("-t".to_string());
            check_args.push(t.to_string());
        }
        check_args.extend(["-L".to_string(), chain.to_string(), "-n".to_string()]);
        if !run_ok(bin, &check_args) {
            return Ok(());
        }

        let mut flush_args = vec!["-w".to_string(), "5".to_string()];
        let mut del_args = vec!["-w".to_string(), "5".to_string()];
        if let Some(t) = table {
            flush_args.extend(["-t".to_string(), t.to_string()]);
            del_args.extend(["-t".to_string(), t.to_string()]);
        }
        flush_args.extend(["-F".to_string(), chain.to_string()]);
        del_args.extend(["-X".to_string(), chain.to_string()]);
        run_checked(bin, &flush_args)?;
        run_checked(bin, &del_args)?;
        Ok(())
    }

    pub fn block_ipv6() -> Result<()> {
        if !Path::new("/proc/sys/net/ipv6").exists() {
            return Ok(());
        }
        ensure_chain("ip6tables", None, IPV6_CHAIN);
        for cmd in ipv6_chain_populate_cmds() {
            run_checked("ip6tables", &cmd)?;
        }
        if let Err(e) = insert_jump_top("ip6tables", None, "OUTPUT", IPV6_CHAIN)
            .and_then(|()| insert_jump_top("ip6tables", None, "FORWARD", IPV6_CHAIN))
        {
            let _ = unblock_ipv6();
            return Err(e);
        }
        Ok(())
    }

    pub fn unblock_ipv6() -> Result<()> {
        if !Path::new("/proc/sys/net/ipv6").exists() {
            return Ok(());
        }
        remove_chain_idempotent("ip6tables", None, &["OUTPUT", "FORWARD"], IPV6_CHAIN)
    }

    fn read_ip_forward() -> bool {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
    }

    fn write_ip_forward(enabled: bool) -> Result<()> {
        let val = if enabled { "1\n" } else { "0\n" };
        std::fs::write("/proc/sys/net/ipv4/ip_forward", val).map_err(|e| {
            ClientError::PlatformError(format!("write /proc/sys/net/ipv4/ip_forward: {e}"))
        })
    }

    pub fn enable_lan_gateway(
        tun_name: &str,
        wan_iface: Option<&str>,
        kill_switch: bool,
    ) -> Result<bool> {
        let prev_forward = read_ip_forward();
        write_ip_forward(true)?;

        ensure_chain("iptables", Some("mangle"), MANGLE_CHAIN);
        ensure_chain("iptables", None, FWD_CHAIN);
        ensure_chain("iptables", Some("nat"), NAT_CHAIN);
        ensure_chain("iptables", Some("nat"), DNS_CHAIN);

        let setup = (|| -> Result<()> {
            let mut mangle_supported = true;
            for cmd in lan_gateway_populate_cmds(tun_name, wan_iface, kill_switch) {
                if cmd.windows(2).any(|w| w == ["-t", "mangle"]) {
                    // `xt_TCPMSS` is optional on minimal kernels (and DataPump
                    // already advertises TCP_MSS=1360 on SYN-ACKs).
                    if !run_ok("iptables", &cmd) {
                        mangle_supported = false;
                    }
                } else {
                    run_checked("iptables", &cmd)?;
                }
            }
            if mangle_supported {
                let _ = insert_jump_top("iptables", Some("mangle"), "FORWARD", MANGLE_CHAIN);
            }
            insert_jump_top("iptables", None, "FORWARD", FWD_CHAIN)?;
            insert_jump_top("iptables", Some("nat"), "POSTROUTING", NAT_CHAIN)?;
            insert_jump_top("iptables", Some("nat"), "PREROUTING", DNS_CHAIN)?;
            Ok(())
        })();

        if let Err(e) = setup {
            let _ = disable_lan_gateway(prev_forward);
            return Err(e);
        }
        Ok(prev_forward)
    }

    pub fn disable_lan_gateway(prev_ip_forward: bool) -> Result<()> {
        let r1 = remove_chain_idempotent("iptables", Some("nat"), &["PREROUTING"], DNS_CHAIN);
        let r2 = remove_chain_idempotent("iptables", Some("nat"), &["POSTROUTING"], NAT_CHAIN);
        let r3 = remove_chain_idempotent("iptables", None, &["FORWARD"], FWD_CHAIN);
        let r4 = remove_chain_idempotent("iptables", Some("mangle"), &["FORWARD"], MANGLE_CHAIN);
        if !prev_ip_forward {
            let _ = write_ip_forward(false);
        }
        r1?;
        r2?;
        r3?;
        r4?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use exec::{
    block_ipv6, capture_routes, configure_tun_link, disable_lan_gateway, enable_lan_gateway,
    force_dns, read_dns, reset_dns_dhcp, restore_dns, run_checked, unblock_ipv6,
};
