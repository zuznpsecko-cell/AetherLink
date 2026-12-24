//! Windows network capture/apply helpers: pure parsers + thin executors.
//!
//! `route print -4` and `ipconfig` outputs are parsed without privileges;
//! mutations go through `route`/`netsh` and fail gracefully without admin.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use aetherlink_netstack::tun::Route;

use crate::{ClientError, Result};

/// Parsed IPv4 routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTable {
    /// All captured rows (default stored as `"default"`).
    pub routes: Vec<Route>,
    /// Default gateway, if a default row parsed.
    pub default_gateway: Option<Ipv4Addr>,
    /// Interface IP of the default row, if present.
    pub default_iface_ip: Option<Ipv4Addr>,
}

impl RouteTable {
    /// Default gateway, if captured.
    #[must_use]
    pub fn default_gateway(&self) -> Option<Ipv4Addr> {
        self.default_gateway
    }

    /// Interface IP carrying the default route, if captured.
    #[must_use]
    pub fn default_iface_ip(&self) -> Option<Ipv4Addr> {
        self.default_iface_ip
    }
}

/// Count mask bits (`255.255.255.0` → 24).
fn mask_prefix(mask: Ipv4Addr) -> u32 {
    u32::from(mask).count_ones()
}

/// Parse `route print -4` output.
///
/// Locale-independent by design: section headers are localized
/// (`Active Routes:` vs `Активные маршруты:`), but data rows always look
/// like `dest mask gateway iface metric`. Any line matching that shape is
/// a row; persistent routes doubling as regular rows is harmless because
/// restore is best-effort and re-adding an existing route is a no-op error.
pub fn parse_route_print(output: &str) -> Result<RouteTable> {
    let mut routes = Vec::new();
    let mut default_gateway = None;
    let mut default_iface_ip = None;
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let Ok(dest_ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(mask_ip) = cols[1].parse::<Ipv4Addr>() else {
            continue;
        };
        // On-link labels are localized and may contain spaces. Once the
        // destination and mask are valid, retain the row even if the gateway
        // is text: the first following IPv4 is then the interface address.
        // Silently dropping an unfamiliar row can hide a VPN-bypassing route.
        let gateway = cols[2].parse::<Ipv4Addr>().ok();
        let iface_ip = if gateway.is_some() {
            cols.get(3).and_then(|v| v.parse::<Ipv4Addr>().ok())
        } else {
            cols[2..].iter().find_map(|v| v.parse::<Ipv4Addr>().ok())
        }
        .ok_or_else(|| ClientError::PlatformError(format!("cannot parse route row: {line}")))?;
        let prefix = mask_prefix(mask_ip);
        let dest = if dest_ip.is_unspecified() && prefix == 0 {
            "default".to_string()
        } else {
            format!("{dest_ip}/{prefix}")
        };
        let via = gateway.unwrap_or(iface_ip).to_string();
        if dest == "default" {
            default_gateway = cols[2].parse().ok();
            default_iface_ip = Some(iface_ip);
        }
        routes.push(Route { dest, via });
    }
    Ok(RouteTable {
        routes,
        default_gateway,
        default_iface_ip,
    })
}

/// Strip a trailing parenthesized suffix (`(Preferred)`, `(Основной)`).
fn clean_ip(value: &str) -> &str {
    let v = value.trim();
    if v.ends_with(')') {
        if let Some(pos) = v.rfind('(') {
            return v[..pos].trim();
        }
    }
    v
}

/// Strip a leading interface-type word left over from header parsing.
///
/// Russian headers put the type after the kind word ("Адаптер Ethernet X"),
/// so cutting at "адаптер " leaves "Ethernet X". Known type words are
/// dropped; anything else (including a genuine single-word name like
/// "Ethernet") is kept as-is.
fn strip_iface_type(raw: &str) -> String {
    const TYPES: &[&str] = &[
        "ethernet",
        "wi-fi",
        "wifi",
        "wireless",
        "bluetooth",
        "tunnel",
        "loopback",
        "ppp",
    ];
    let trimmed = raw.trim();
    match trimmed.split_once(char::is_whitespace) {
        Some((first, rest))
            if TYPES.contains(&first.to_lowercase().as_str()) && !rest.trim().is_empty() =>
        {
            rest.trim().to_string()
        }
        _ => trimmed.to_string(),
    }
}

/// Parse `ipconfig /all` output into `(dns_servers, adapter_name → ipv4)`.
///
/// Locale-independent: matches on technical tokens (`DNS`, `IPv4`, absence
/// of dots in header lines) instead of translated labels. Handles DNS
/// continuation lines and `(Preferred)` suffixes.
pub fn parse_ipconfig(output: &str) -> (Vec<String>, HashMap<String, String>) {
    let mut dns = Vec::new();
    let mut ifaces = HashMap::new();
    let mut adapter: Option<String> = None;
    let mut in_dns = false;
    for raw in output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            in_dns = false;
            continue;
        }
        if let Some((label, value)) = trimmed.split_once(':') {
            let upper = label.to_uppercase();
            in_dns = upper.contains("DNS");
            // Header lines carry no dots ("Ethernet adapter X:" in any language).
            if trimmed.ends_with(':') && !label.contains('.') {
                // Adapter name follows the kind word ("adapter"/"адаптер");
                // Russian prefixes the state ("Неизвестный адаптер X") and
                // puts the interface type after it ("Адаптер Ethernet X"),
                // while English puts the type before ("Ethernet adapter X").
                let lower = label.to_lowercase();
                let cut = lower
                    .rfind("adapter ")
                    .map(|p| p + "adapter ".len())
                    .or_else(|| lower.rfind("адаптер ").map(|p| p + "адаптер ".len()));
                let raw = match cut {
                    Some(pos) => label[pos..].trim().to_string(),
                    None => label
                        .split_whitespace()
                        .skip(1)
                        .collect::<Vec<_>>()
                        .join(" "),
                };
                let name = strip_iface_type(&raw);
                if !name.is_empty() {
                    adapter = Some(name);
                }
                continue;
            }
            let value = value.trim();
            let value = clean_ip(value);
            if in_dns {
                if !value.is_empty() && value.parse::<Ipv4Addr>().is_ok() {
                    dns.push(value.to_string());
                }
            } else if upper.contains("IPV4") {
                if let (Some(name), Ok(_)) = (adapter.clone(), value.parse::<Ipv4Addr>()) {
                    ifaces.insert(name, value.to_string());
                }
            }
            continue;
        }
        // Bare continuation line: only meaningful inside a DNS block.
        if in_dns && clean_ip(trimmed).parse::<Ipv4Addr>().is_ok() {
            dns.push(clean_ip(trimmed).to_string());
        } else {
            in_dns = false;
        }
    }
    (dns, ifaces)
}

/// Adapter name owning `iface_ip`, from an already-read `ipconfig` text.
///
/// The single-pass snapshot parses one `ipconfig /all` for both DNS and the
/// default interface name; this is the pure lookup over that text.
#[must_use]
pub fn iface_name_in(ipconfig: &str, iface_ip: Ipv4Addr) -> Option<String> {
    let (_, ifaces) = parse_ipconfig(ipconfig);
    let want = iface_ip.to_string();
    ifaces
        .into_iter()
        .find(|(_, ip)| *ip == want)
        .map(|(name, _)| name)
}

/// Prefix length → dotted mask (`24` → `255.255.255.0`).
pub fn prefix_to_mask(prefix: u8) -> Result<String> {
    if prefix > 32 {
        return Err(ClientError::RoutingError(format!("bad prefix {prefix}")));
    }
    let mask = if prefix == 0 {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix))
    };
    Ok(mask.to_string())
}

/// Validate a `base/prefix` destination for `route` commands.
fn split_cidr(dest: &str) -> Result<(String, String)> {
    let (base, prefix) = dest
        .split_once('/')
        .ok_or_else(|| ClientError::RoutingError(format!("bad dest {dest}")))?;
    base.parse::<Ipv4Addr>()
        .map_err(|_| ClientError::RoutingError(format!("bad dest {dest}")))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| ClientError::RoutingError(format!("bad dest {dest}")))?;
    Ok((base.to_string(), prefix_to_mask(prefix)?))
}

fn check_gateway(gateway: &str) -> Result<()> {
    gateway
        .parse::<Ipv4Addr>()
        .map(|_| ())
        .map_err(|_| ClientError::RoutingError(format!("bad gateway {gateway}")))
}

/// Arg vector for `route add <dest> mask <mask> <gw>`.
pub fn route_add_args(dest_cidr: &str, gateway: &str) -> Result<Vec<String>> {
    let (base, mask) = split_cidr(dest_cidr)?;
    check_gateway(gateway)?;
    Ok(vec![
        "add".to_string(),
        base,
        "mask".to_string(),
        mask,
        gateway.to_string(),
    ])
}

/// Low interface metric for the TUN device.
///
/// Windows derives route metrics from the interface metric; the wintun
/// default (≈5 + surcharges) still loses to DHCP Ethernet (25). Pinning the
/// interface to 1 makes auto and explicit route metrics win.
pub const TUN_IFACE_METRIC: u32 = 1;

/// Arg vector for `route add <dest> mask <mask> <gw> if <idx>`.
///
/// The `if` egress binding is mandatory for TUN-gatewayed routes: without
/// it Windows pins the gateway to the physical NIC (seen live: /1 rows
/// showing the Ethernet interface while the TUN was up) and traffic
/// bypasses the tunnel.
pub fn route_add_if_args(dest_cidr: &str, gateway: &str, ifindex: u32) -> Result<Vec<String>> {
    let mut args = route_add_args(dest_cidr, gateway)?;
    args.push("if".to_string());
    args.push(ifindex.to_string());
    Ok(args)
}

/// Arg vector for `route delete <dest> mask <mask> <gw> if <idx>` (mirrors
/// the add shape so the exact rows are removed).
pub fn route_delete_if_args(dest_cidr: &str, gateway: &str, ifindex: u32) -> Result<Vec<String>> {
    let mut args = route_delete_args(dest_cidr, gateway)?;
    args.push("if".to_string());
    args.push(ifindex.to_string());
    Ok(args)
}

/// Arg vector for `route delete <dest> mask <mask> <gw>`.
pub fn route_delete_args(dest_cidr: &str, gateway: &str) -> Result<Vec<String>> {
    let (base, mask) = split_cidr(dest_cidr)?;
    check_gateway(gateway)?;
    Ok(vec![
        "delete".to_string(),
        base,
        "mask".to_string(),
        mask,
        gateway.to_string(),
    ])
}

/// Arg vector for `netsh interface ip set dnsservers <iface> static <dns>`.
///
/// `validate=no` skips netsh's reachability probe: while forcing the virtual
/// resolver (`10.255.0.1`) nothing answers it yet, and the probe only added
/// latency (and a failure) before the TUN was ready.
#[must_use]
pub fn dns_set_args(iface: &str, dns: &str) -> Vec<String> {
    vec![
        "interface".to_string(),
        "ip".to_string(),
        "set".to_string(),
        "dnsservers".to_string(),
        iface.to_string(),
        "static".to_string(),
        dns.to_string(),
        "validate=no".to_string(),
    ]
}

/// Arg vector for adding a secondary resolver:
/// `netsh interface ip add dnsservers <iface> <dns> index=<n> validate=no`.
#[must_use]
pub fn dns_add_args(iface: &str, dns: &str, index: usize) -> Vec<String> {
    vec![
        "interface".to_string(),
        "ip".to_string(),
        "add".to_string(),
        "dnsservers".to_string(),
        iface.to_string(),
        dns.to_string(),
        format!("index={index}"),
        "validate=no".to_string(),
    ]
}

/// Arg vector for `netsh interface ip set dnsservers <iface> source=dhcp`.
///
/// Self-heal path: a teardown that lost its state file leaves the virtual
/// resolver (`10.255.0.1`) on the physical adapter; DHCP hands it back to the
/// network instead of pinning a dead server as "previous".
#[must_use]
pub fn dns_dhcp_args(iface: &str) -> Vec<String> {
    vec![
        "interface".to_string(),
        "ip".to_string(),
        "set".to_string(),
        "dnsservers".to_string(),
        iface.to_string(),
        "source=dhcp".to_string(),
    ]
}

/// Whether `netsh interface ip show dnsservers` output reports DHCP as the
/// DNS source.
///
/// The output ships localized (EN/RU are what the server runs with): the
/// DHCP marker wins when present, the static marker means the list was
/// pinned by hand. Nothing configured (or an empty probe) reads as DHCP —
/// with no captured list there is nothing to pin, so handing the interface
/// back to the network is the harmless direction.
#[must_use]
pub fn parse_dns_via_dhcp(output: &str) -> bool {
    const DHCP: [&str; 2] = [
        "DNS servers configured through DHCP",
        "DNS-серверы, настроенные через DHCP",
    ];
    const STATIC: [&str; 2] = [
        "Statically Configured DNS servers",
        "Статически настроенные DNS-серверы",
    ];
    if DHCP.iter().any(|m| output.contains(m)) {
        return true;
    }
    if STATIC.iter().any(|m| output.contains(m)) {
        return false;
    }
    // Unknown text with addresses: treat as static (the recorded list is
    // the only thing we can faithfully restore).
    output.trim().is_empty() || output.contains("No DNS servers configured")
}

/// Arg vectors restoring DNS according to the recorded source: a DHCP
/// origin resets with one `source=dhcp` call; a static origin replays the
/// captured list (first `set`, then `add index=N` per extra server).
#[must_use]
pub fn dns_restore_args(iface: &str, servers: &[String], via_dhcp: bool) -> Vec<Vec<String>> {
    if via_dhcp {
        return vec![dns_dhcp_args(iface)];
    }
    servers
        .iter()
        .enumerate()
        .map(|(i, server)| {
            if i == 0 {
                dns_set_args(iface, server)
            } else {
                dns_add_args(iface, server, i + 1)
            }
        })
        .collect()
}

/// Arg vector for `netsh interface ipv4 set interface` metric.
pub fn iface_metric_args(name: &str, metric: u32) -> Result<Vec<String>> {
    if name.is_empty() {
        return Err(ClientError::RoutingError("tun name empty".to_string()));
    }
    Ok(vec![
        "interface".to_string(),
        "ipv4".to_string(),
        "set".to_string(),
        "interface".to_string(),
        format!("name=\"{name}\""),
        format!("metric={metric}"),
    ])
}

/// Arg vector for `netsh interface ipv4 set subinterface <name> mtu=<mtu> store=active`.
///
/// Wintun adapters default to a 65535-byte interface MTU in Windows unless
/// clamped explicitly, causing `tcpip.sys` to emit multi-kilobyte segments
/// that exceed tunnel framing or mis-seed TCP segmentation.
pub fn subiface_mtu_args(name: &str, mtu: u32) -> Result<Vec<String>> {
    if name.is_empty() {
        return Err(ClientError::RoutingError("tun name empty".to_string()));
    }
    let clamped = mtu.clamp(576, 1500);
    Ok(vec![
        "interface".to_string(),
        "ipv4".to_string(),
        "set".to_string(),
        "subinterface".to_string(),
        name.to_string(),
        format!("mtu={clamped}"),
        "store=active".to_string(),
    ])
}

/// Arg vector for `netsh interface set interface` admin state.
///
/// A newborn wintun adapter is disabled (`netsh` answers "interface may be
/// disabled"); enabling is a prerequisite for address assignment.
pub fn iface_admin_args(name: &str, enable: bool) -> Result<Vec<String>> {
    if name.is_empty() {
        return Err(ClientError::RoutingError("tun name empty".to_string()));
    }
    Ok(vec![
        "interface".to_string(),
        "set".to_string(),
        "interface".to_string(),
        format!("name=\"{name}\""),
        format!("admin={}", if enable { "enabled" } else { "disabled" }),
    ])
}

/// Arg vector for `netsh interface ipv4 set address` (wintun-crate pattern).
///
/// Named params with a quoted name; no gateway (point-to-point TUN — a bare
/// `none` gateway is a syntax error, found live). Matches the template the
/// `wintun` crate itself uses in `set_network_addresses_tuple`.
pub fn tun_addr_args(name: &str, ip: &str, prefix: u8) -> Result<Vec<String>> {
    if name.is_empty() {
        return Err(ClientError::RoutingError("tun name empty".to_string()));
    }
    ip.parse::<Ipv4Addr>()
        .map_err(|_| ClientError::RoutingError(format!("bad tun ip {ip}")))?;
    Ok(vec![
        "interface".to_string(),
        "ipv4".to_string(),
        "set".to_string(),
        "address".to_string(),
        format!("name=\"{name}\""),
        "source=static".to_string(),
        format!("address={ip}"),
        format!("mask={}", prefix_to_mask(prefix)?),
    ])
}

/// Run `route print -4` and parse it (read-only, no privileges needed).
pub fn read_route_table() -> Result<RouteTable> {
    let out = super::run_output("route", &["print".to_string(), "-4".to_string()])?;
    if !out.status.success() {
        return Err(ClientError::PlatformError("route print failed".to_string()));
    }
    parse_route_print(&String::from_utf8_lossy(&out.stdout))
}

/// Decode console-command output.
///
/// `ipconfig` under `cmd.exe` redirection writes UTF-16LE with a BOM;
/// spawned directly it emits the OEM console page (IBM866 on RU Windows)
/// with no BOM at all. Sniff BOM → UTF-16LE; valid UTF-8 passes through;
/// otherwise OEM IBM866. `route` output is pure ASCII either way.
#[must_use]
pub fn decode_cmd_output(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFF, 0xFE]) {
        // Odd-length input leaves a trailing byte that is dropped: an
        // incomplete code unit cannot be decoded and the command output is
        // never load-bearing enough to fail on.
        let bytes = &raw[2..];
        let words: Vec<u16> = (0..bytes.len() / 2)
            .map(|i| u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]))
            .collect();
        String::from_utf16_lossy(&words)
    } else if std::str::from_utf8(raw).is_ok() {
        // Safe: just checked.
        String::from_utf8_lossy(raw).into_owned()
    } else {
        encoding_rs::IBM866.decode(raw).0.into_owned()
    }
}

/// Run `ipconfig /all` and return decoded text (read-only, no privileges).
pub fn read_ipconfig_text() -> Result<String> {
    let out = super::run_output("ipconfig", &["/all".to_string()])?;
    if !out.status.success() {
        return Err(ClientError::PlatformError("ipconfig failed".to_string()));
    }
    Ok(decode_cmd_output(&out.stdout))
}

/// Run `ipconfig /all` and return DNS servers (read-only, no privileges needed).
pub fn read_dns() -> Result<Vec<String>> {
    Ok(parse_ipconfig(&read_ipconfig_text()?).0)
}

/// Run `netsh interface ip show dnsservers` and report whether the source
/// is DHCP (read-only, no privileges needed).
pub fn read_dns_via_dhcp() -> Result<bool> {
    let out = super::run_output(
        "netsh",
        &[
            "interface".to_string(),
            "ip".to_string(),
            "show".to_string(),
            "dnsservers".to_string(),
        ],
    )?;
    if !out.status.success() {
        return Err(ClientError::PlatformError(
            "netsh dnsservers failed".to_string(),
        ));
    }
    Ok(parse_dns_via_dhcp(&decode_cmd_output(&out.stdout)))
}

/// Install and verify a persistent outbound IPv6 block in the effective policy.
/// Refuse to start if Windows Firewall or local policy merging is disabled.
/// The lifecycle journals the intent before this command, for crash recovery.
#[must_use]
pub fn ipv6_block_args() -> Vec<String> {
    let script = r#"$ErrorActionPreference = 'Stop';
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore);
if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count -ne 0) { throw 'Windows Firewall profiles must be enabled and allow local rules' }
if (Get-NetFirewallRule -Name 'AetherLink-Block-IPv6' -PolicyStore PersistentStore -ErrorAction SilentlyContinue) { throw 'AetherLink IPv6 rule already exists; run cleanup' }
$specs = @('::/1,8000::/1', '::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '::/0')
$failures = @()
$created = $false
foreach ($spec in $specs) {
  try {
    New-NetFirewallRule -Name 'AetherLink-Block-IPv6' -DisplayName 'AetherLink: block IPv6 while connected' -Direction Outbound -Action Block -RemoteAddress ($spec -split ',') -Profile Any -Enabled True -PolicyStore PersistentStore | Out-Null;
    $created = $true
    break
  } catch {
    $failures += "$spec => $($_.Exception.Message)"
    Get-NetFirewallRule -Name 'AetherLink-Block-IPv6' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  }
}
if (-not $created) { throw "IPv6 block rule could not be created: $($failures -join ' | ')" }
$rule = Get-NetFirewallRule -Name 'AetherLink-Block-IPv6' -PolicyStore ActiveStore -ErrorAction Stop;
if ($rule.Enabled -ne 'True' -or $rule.Action -ne 'Block') { throw 'IPv6 rule is not active' }"#;
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-NoLogo".into(),
        "-Command".into(),
        script.into(),
    ]
}

/// Remove only the rule owned by AetherLink, including after a failed setup.
///
/// A missing rule counts as removed. The lifecycle journals the block before
/// it creates the rule, so a connect refused by [`ipv6_block_args`] (Windows
/// Firewall is off) rolls back a rule that never existed; failing here kept
/// the crash journal and wedged every later connect on "stale state".
#[must_use]
pub fn ipv6_unblock_args() -> Vec<String> {
    let script = r#"$ErrorActionPreference = 'Stop';
# Fail loudly when the firewall service is unreachable, so `down` never drops
# the journal with an Ipv6Block that was not actually removed.
Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Out-Null;
try {
  Get-NetFirewallRule -Name 'AetherLink-Block-IPv6' -PolicyStore PersistentStore -ErrorAction Stop | Remove-NetFirewallRule -ErrorAction Stop
} catch {
  # No such rule is the state we want; any other failure is real. The
  # not-found arrives as CmdletizationQuery_NotFound with the category
  # ObjectNotFound; accept either spelling across Windows versions.
  $id = $_.FullyQualifiedErrorId
  if ($id -notlike 'CmdletizationQuery_NotFound*' -and $_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
}
# A caught error leaves $? false, and -Command exits 1 on it even though
# nothing went wrong (it kept the journal on a real machine): say success.
exit 0;"#;
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-NoLogo".into(),
        "-Command".into(),
        script.into(),
    ]
}
