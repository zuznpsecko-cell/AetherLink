//! Shared RU preset classifier. No routes or DNS lookups are performed here.
//!
//! The allocation snapshot is deliberately a single file consumed by both
//! desktop-client bypass rules and server-side split-egress policy.

use std::net::Ipv4Addr;
use std::sync::LazyLock;

/// Russian suffixes in DNS wire form (IDNs use punycode).
pub const RU_SUFFIXES: &[&str] = &[
    ".ru",
    ".su",
    ".xn--p1ai",
    ".moscow",
    ".xn--80adxhks",
    ".xn--j1adp",
];

/// RU services with domains outside those suffixes.
pub const RU_DOMAINS: &[&str] = &["yandex.com", "yandex.net", "vk.com"];

/// RIR snapshot: source and date are recorded in the file header.
const RU_IPV4_BLOCKS: &str = include_str!("../data/ru.ipv4");

static RU_IPV4: LazyLock<Vec<(u32, u32)>> =
    LazyLock::new(|| merge_blocks(parse_blocks(RU_IPV4_BLOCKS)));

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

/// Whether `ip` belongs to the pinned RU IPv4 allocation snapshot.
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

/// Suffix/name rule, insensitive to DNS case and a terminal dot.
#[must_use]
pub fn ru_name_matches(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    RU_DOMAINS.iter().any(|domain| name.as_str() == *domain)
        || RU_SUFFIXES
            .iter()
            .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_contains_ru_and_excludes_foreign_ipv4() {
        assert!(ru_ip_contains(Ipv4Addr::new(77, 88, 8, 8)));
        assert!(!ru_ip_contains(Ipv4Addr::new(142, 250, 80, 46)));
    }

    #[test]
    fn suffix_match_respects_label_boundary() {
        assert!(ru_name_matches("Ya.RU."));
        assert!(ru_name_matches("yandex.COM"));
        assert!(!ru_name_matches("xru"));
        assert!(!ru_name_matches("site.ru.evil"));
    }
}
