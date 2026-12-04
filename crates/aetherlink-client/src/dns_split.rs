//! Direct split for domain rules and the built-in RU preset.
//!
//! DNS queries go through the tunnel (DNS_NO_LEAK). The answers come back as
//! ordinary UDP datagrams inside the tunnel; before such an answer is injected
//! into TUN, [`DirectRouter`] looks at its A records and installs a `/32` host
//! route via the physical gateway for every address that must bypass the
//! tunnel. The application then connects directly, so the name is still
//! resolved through the tunnel and never leaks to the ISP (DEC-010 §1.3.6).
//!
//! Routes are installed lazily, only for names the user actually visits, and
//! deduplicated in memory. The RU preset adds two sources: Russian domain
//! suffixes and the RIR-allocated Russian IPv4 ranges. The range list is used
//! as a classifier (not installed wholesale), so a `.com` site hosted in
//! Russia still bypasses the tunnel after its first lookup.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use once_cell::sync::Lazy;

use crate::routing::{Action, Ruleset};
use crate::Result;

/// Domain suffixes that belong to the `ru` preset (wire form, lowercase).
///
/// The `xn--` entries are punycode for `.рф`, `.москва` and `.мск`: DNS names
/// on the wire never carry Cyrillic, so matching the Unicode suffix would
/// never hit.
pub const RU_SUFFIXES: &[&str] = &[
    ".ru",
    ".su",
    ".xn--p1ai",
    ".moscow",
    ".xn--80adxhks",
    ".xn--j1adp",
];

/// Russian services that live outside the Russian country-code TLDs.
pub const RU_DOMAINS: &[&str] = &["yandex.com", "yandex.net", "vk.com"];

/// Embedded RIR allocations (`CC0 1.0`, see the file header).
const RU_IPV4_BLOCKS: &str = include_str!("../data/ru.ipv4");

/// Sorted, merged inclusive IPv4 ranges of the RU preset.
static RU_IPV4: Lazy<Vec<(u32, u32)>> = Lazy::new(|| merge_blocks(parse_blocks(RU_IPV4_BLOCKS)));

/// Parse CIDR lines, ignoring comments and anything malformed.
fn parse_blocks(text: &str) -> Vec<(u32, u32)> {
    let mut blocks = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((base, prefix)) = line.split_once('/') else {
            continue;
        };
        let Ok(base) = base.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(prefix) = prefix.parse::<u8>() else {
            continue;
        };
        if prefix > 32 {
            continue;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let lo = u32::from(base) & mask;
        blocks.push((lo, lo | !mask));
    }
    blocks
}

/// Sort and coalesce touching/overlapping ranges for binary search.
fn merge_blocks(mut blocks: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    blocks.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(blocks.len());
    for (lo, hi) in blocks {
        match merged.last_mut() {
            Some((_, last_hi)) if lo <= last_hi.saturating_add(1) => {
                if hi > *last_hi {
                    *last_hi = hi;
                }
            }
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

/// Whether `ip` is inside the embedded Russian allocation list.
#[must_use]
pub fn ru_ip_contains(ip: Ipv4Addr) -> bool {
    let value = u32::from(ip);
    RU_IPV4
        .binary_search_by(|(lo, hi)| {
            if value < *lo {
                std::cmp::Ordering::Greater
            } else if value > *hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Whether `name` matches the RU domain part of the preset.
#[must_use]
pub fn ru_name_matches(name: &str) -> bool {
    RU_DOMAINS
        .iter()
        .any(|domain| name.eq_ignore_ascii_case(domain))
        || RU_SUFFIXES
            .iter()
            .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

/// Whether a `/32` direct route for `ip` makes sense.
///
/// Blocklists answer with `0.0.0.0`/`127.0.0.1` and local stacks use
/// link-local/multicast/broadcast; routing those through the physical gateway
/// would be wrong even when the name matched a `direct` rule.
fn routable(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

/// One parsed DNS response: the question name plus every IPv4 A record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Question name, lowercased, no trailing dot.
    pub name: String,
    /// All `A` record addresses in the answer section.
    pub ips: Vec<Ipv4Addr>,
}

/// Parse a DNS response payload (`UDP/53`) for its question and `A` records.
///
/// Returns `None` when the payload is not a DNS response or a name is
/// malformed. Unknown record types are skipped; compression pointers are
/// followed. Only the first question is used (every real resolver sends one).
#[must_use]
pub fn parse_a_response(payload: &[u8]) -> Option<DnsAnswer> {
    if payload.len() < 12 || payload[2] & 0x80 == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let (name, consumed) = decode_name(payload, pos)?;
    pos += consumed;
    if name.is_empty() || payload.len() < pos + 4 {
        return None;
    }
    pos += 4; // QTYPE + QCLASS
    for _ in 1..qdcount {
        let (_, consumed) = decode_name(payload, pos)?;
        pos += consumed;
        if payload.len() < pos + 4 {
            return None;
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let (_, consumed) = decode_name(payload, pos)?;
        pos += consumed;
        if payload.len() < pos + 10 {
            return None;
        }
        let rtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let class = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
        let rdlen = u16::from_be_bytes([payload[pos + 8], payload[pos + 9]]) as usize;
        pos += 10;
        if payload.len() < pos + rdlen {
            return None;
        }
        if rtype == 1 && class == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            ));
        }
        pos += rdlen;
    }
    Some(DnsAnswer { name, ips })
}

/// Decode one (possibly compressed) DNS name at `start`.
///
/// Returns the lowercased dotted name and how many bytes the *original*
/// position occupies (a compression pointer counts as two bytes).
fn decode_name(payload: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut consumed = 0;
    let mut jumped = false;
    let mut hops = 0;
    loop {
        hops += 1;
        if hops > 64 {
            return None;
        }
        let len = *payload.get(pos)? as usize;
        if len == 0 {
            if !jumped {
                consumed = pos + 1 - start;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let low = *payload.get(pos + 1)? as usize;
            let target = ((len & 0x3F) << 8) | low;
            if !jumped {
                consumed = pos + 2 - start;
            }
            jumped = true;
            pos = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = payload.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
    }
    Some((labels.join("."), consumed))
}

/// Side-effect seam: install one direct `/32` route.
pub trait HostRouteSink: Send + Sync {
    /// Route `ip` via the physical gateway. `Ok` means the route is in place.
    fn add_direct(&self, ip: Ipv4Addr) -> Result<()>;
}

/// Production sink: `route add` plus the crash-recovery journal.
#[derive(Debug, Clone)]
pub struct WindowsRouteSink {
    gateway: Ipv4Addr,
    state_path: PathBuf,
}

impl WindowsRouteSink {
    /// Sink for a live desktop tunnel.
    #[must_use]
    pub fn new(gateway: Ipv4Addr, state_path: PathBuf) -> Self {
        Self {
            gateway,
            state_path,
        }
    }
}

impl HostRouteSink for WindowsRouteSink {
    fn add_direct(&self, ip: Ipv4Addr) -> Result<()> {
        #[cfg(windows)]
        {
            crate::platform::add_runtime_direct(ip, self.gateway, &self.state_path)
        }
        #[cfg(not(windows))]
        {
            // The fields are only consumed by the Windows route call; touch
            // them here so Linux/Android builds do not trip `dead_code`.
            let _ = (ip, self.gateway, &self.state_path);
            Err(crate::ClientError::PlatformError(
                "desktop direct split routes are Windows-only".to_string(),
            ))
        }
    }
}

#[derive(Default)]
struct Cache {
    /// IPs whose direct route is already installed this session.
    routed: HashSet<Ipv4Addr>,
    /// Question name -> direct (true), explicit tunnel (false), undecided
    /// (`None`, only possible when the RU preset is off).
    names: HashMap<String, Option<bool>>,
}

/// Lazy DNS-answer splitter. Cheap when no name/IP needs a route.
pub struct DirectRouter {
    rules: Ruleset,
    ru: bool,
    sink: Arc<dyn HostRouteSink>,
    cache: Mutex<Cache>,
}

impl DirectRouter {
    /// Build a router over the active rules, optional RU preset and sink.
    #[must_use]
    pub fn new(rules: Ruleset, ru: bool, sink: Arc<dyn HostRouteSink>) -> Self {
        Self {
            rules,
            ru,
            sink,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// Whether the RU preset contributed any decision.
    #[must_use]
    pub fn ru_enabled(&self) -> bool {
        self.ru
    }

    /// Inspect one DNS response and install direct routes for its A records.
    ///
    /// Returns the number of routes newly installed. Callers inject the DNS
    /// packet into TUN only after this returns, so a following connection
    /// already sees the direct route.
    pub fn observe_dns(&self, payload: &[u8]) -> usize {
        let Some(answer) = parse_a_response(payload) else {
            return 0;
        };
        // An explicit `tunnel` rule wins over the RU IP fallback.
        let decision = self.name_decision(&answer.name);
        if decision == Some(false) {
            return 0;
        }
        let name_direct = decision == Some(true);
        let mut installed = 0;
        for ip in answer.ips {
            let direct = name_direct || (self.ru && ru_ip_contains(ip));
            if direct && routable(ip) && self.install(ip) {
                installed += 1;
            }
        }
        installed
    }

    /// Classify a question name once and cache the result.
    fn name_decision(&self, name: &str) -> Option<bool> {
        if let Ok(cache) = self.cache.lock() {
            if let Some(decision) = cache.names.get(name) {
                return *decision;
            }
        }
        let decision = match self.rules.match_rule(name) {
            Some(Action::Direct) => Some(true),
            Some(Action::Tunnel) => Some(false),
            None if self.ru && ru_name_matches(name) => Some(true),
            None => None,
        };
        if let Ok(mut cache) = self.cache.lock() {
            // Bound memory for a long-lived session with unusual traffic.
            if cache.names.len() >= 4096 {
                cache.names.clear();
            }
            cache.names.insert(name.to_string(), decision);
        }
        decision
    }

    /// Install a route once per session (the cache is the dedupe).
    fn install(&self, ip: Ipv4Addr) -> bool {
        if let Ok(mut cache) = self.cache.lock() {
            if !cache.routed.insert(ip) {
                return false;
            }
        }
        match self.sink.add_direct(ip) {
            Ok(()) => {
                aetherlink_netstack::debug_log(&format!("dns-split: direct {ip}/32"));
                true
            }
            Err(e) => {
                aetherlink_netstack::debug_log(&format!("dns-split: direct {ip}/32 failed: {e}"));
                if let Ok(mut cache) = self.cache.lock() {
                    cache.routed.remove(&ip);
                }
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(name: &[&str], ips: &[Ipv4Addr]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // id, flags QR
        buf.extend_from_slice(&[0, 1, 0, ips.len() as u8, 0, 0, 0, 0]);
        for label in name {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        for ip in ips {
            buf.extend_from_slice(&[0xC0, 0x0C]); // pointer to question
            buf.extend_from_slice(&[0, 1, 0, 1]); // A, IN
            buf.extend_from_slice(&[0, 0, 0, 60]); // TTL
            buf.extend_from_slice(&[0, 4]);
            buf.extend_from_slice(&ip.octets());
        }
        buf
    }

    #[test]
    fn parses_question_and_all_a_records() {
        let ips = [Ipv4Addr::new(77, 88, 8, 8), Ipv4Addr::new(5, 255, 255, 1)];
        let answer = parse_a_response(&response(&["Example", "RU"], &ips)).expect("dns");
        assert_eq!(answer.name, "example.ru");
        assert_eq!(answer.ips, ips);
    }

    #[test]
    fn rejects_queries_and_truncated_payloads() {
        let mut query = response(&["example", "ru"], &[]);
        query[2] = 0x01; // QR clear
        assert!(parse_a_response(&query).is_none());
        assert!(parse_a_response(&[0u8; 11]).is_none());
        let full = response(&["example", "ru"], &[Ipv4Addr::new(1, 2, 3, 4)]);
        assert!(parse_a_response(&full[..full.len() - 2]).is_none());
    }

    #[test]
    fn ru_blocks_cover_yandex_and_reject_foreign() {
        assert!(ru_ip_contains(Ipv4Addr::new(77, 88, 8, 8)));
        assert!(!ru_ip_contains(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn ru_names_match_suffixes_exactly() {
        assert!(ru_name_matches("ya.ru"));
        assert!(ru_name_matches("example.xn--p1ai"));
        assert!(ru_name_matches("example.xn--j1adp"));
        assert!(ru_name_matches("vk.com"));
        assert!(!ru_name_matches("ru"));
        assert!(!ru_name_matches("notru.example"));
    }
}
