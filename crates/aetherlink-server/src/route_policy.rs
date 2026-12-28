//! Pure per-session split-egress classifier (P1).
//!
//! This is not yet wired to the accept loop. Until the outbound bridge is
//! implemented, server behaviour remains direct-only; no half-working cascade
//! configuration is accepted. Only *verified* DNS responses may call `observe`
//! in the later DNS integration phase.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use aetherlink_core::ru::{ru_ip_contains, ru_name_matches};

use crate::egress::Cidr;

/// The server's egress path, fixed per OPEN (never changed on DATA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Connect from the first server's own address.
    DirectA,
    /// Send to the second authenticated server; no direct fallback.
    UpstreamB,
}

const MAX_IPS: usize = 4096;
const MAX_NAMES_PER_IP: usize = 8;
const MAX_TTL: Duration = Duration::from_secs(3600);

/// Operator-authored exceptions (validated by the config layer in P2).
#[derive(Clone, Default)]
pub struct RouteOverrides {
    pub direct_cidrs: Vec<Cidr>,
    pub upstream_cidrs: Vec<Cidr>,
    pub direct_domains: Vec<String>,
    pub upstream_domains: Vec<String>,
}

fn matches_domain(list: &[String], observed: &str) -> bool {
    let observed = observed.to_ascii_lowercase();
    list.iter().any(|rule| {
        let rule = rule.trim_end_matches('.').to_ascii_lowercase();
        observed == rule
            || observed
                .strip_suffix(rule.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

struct Observation {
    name: String,
    ru: bool,
    expires: Instant,
}

/// DNS observations belonging to exactly one incoming authenticated session.
///
/// An IP alone cannot prove the hostname used by a TCP connection. Mixed
/// observations choose B. If the bounded cache overflows, choose B for ALL
/// flows rather than risk classifying a RU IP without contradictory evidence.
#[derive(Default)]
pub struct RoutePolicy {
    observed: HashMap<Ipv4Addr, Vec<Observation>>,
    overrides: RouteOverrides,
    saturated: bool,
}

impl RoutePolicy {
    /// Lose confidence in DNS classification after a bounded-tracker overflow.
    /// All further decisions go to B; never use an incomplete RU-IP fallback.
    pub fn invalidate(&mut self) {
        self.saturated = true;
        self.observed.clear();
    }

    /// Construct a fresh classifier for one authenticated session.
    #[must_use]
    pub fn new(overrides: RouteOverrides) -> Self {
        Self {
            observed: HashMap::new(),
            overrides,
            saturated: false,
        }
    }

    /// Record a verified DNS response's IP/name/TTL. Authentication, query
    /// matching and DNS parsing are the caller's responsibility (P5).
    pub fn observe(&mut self, ip: Ipv4Addr, name: &str, ttl: Duration, now: Instant) {
        // Loopback observations are kept: they only select the path, while
        // the mandatory egress policy still refuses private/metadata targets
        // unless the operator explicitly allowed them.
        if self.saturated || ttl.is_zero() || ip.is_unspecified() {
            return;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || name.len() > 253 {
            return;
        }
        let Some(expires) = now.checked_add(ttl.min(MAX_TTL)) else {
            return;
        };
        if !self.observed.contains_key(&ip) && self.observed.len() >= MAX_IPS {
            self.observed.retain(|_, names| {
                names.retain(|entry| entry.expires > now);
                !names.is_empty()
            });
            if self.observed.len() >= MAX_IPS {
                self.invalidate();
                return;
            }
        }
        let names = self.observed.entry(ip).or_default();
        names.retain(|entry| entry.expires > now);
        if let Some(existing) = names.iter_mut().find(|entry| entry.name == name) {
            existing.expires = expires;
            return;
        }
        if names.len() >= MAX_NAMES_PER_IP {
            self.invalidate();
            return;
        }
        names.push(Observation {
            ru: ru_name_matches(&name),
            name,
            expires,
        });
    }

    /// Choose at OPEN, using the snapshot if no unambiguous DNS name is known.
    #[must_use]
    pub fn decide(&self, ip: IpAddr, now: Instant) -> Decision {
        if self.saturated {
            return Decision::UpstreamB;
        }
        let names = match ip {
            IpAddr::V4(v4) => self.observed.get(&v4),
            IpAddr::V6(_) => None,
        };
        // Explicit upstream exceptions win even if an explicit direct CIDR
        // also matches. Observed names never come from other client sessions.
        if self
            .overrides
            .upstream_cidrs
            .iter()
            .any(|cidr| cidr.contains(ip))
            || names.is_some_and(|names| {
                names.iter().any(|entry| {
                    entry.expires > now
                        && matches_domain(&self.overrides.upstream_domains, &entry.name)
                })
            })
        {
            return Decision::UpstreamB;
        }
        if self
            .overrides
            .direct_cidrs
            .iter()
            .any(|cidr| cidr.contains(ip))
            || names.is_some_and(|names| {
                names.iter().any(|entry| {
                    entry.expires > now
                        && matches_domain(&self.overrides.direct_domains, &entry.name)
                })
            })
        {
            return Decision::DirectA;
        }
        if let IpAddr::V4(v4) = ip {
            if let Some(names) = names {
                let mut ru = false;
                let mut non_ru = false;
                for entry in names.iter().filter(|entry| entry.expires > now) {
                    if entry.ru {
                        ru = true;
                    } else {
                        non_ru = true;
                    }
                }
                if non_ru {
                    return Decision::UpstreamB;
                }
                if ru {
                    return Decision::DirectA;
                }
            }
            if ru_ip_contains(v4) {
                return Decision::DirectA;
            }
        }
        Decision::UpstreamB
    }

    /// Classify an OPEN that already carries a domain name instead of an IP.
    ///
    /// No lookup is performed here (DEC-022): explicit operator exceptions
    /// win, then the shared RU suffix/name preset, and everything else goes
    /// to B. The per-IP TTL observations cannot be consulted for a name that
    /// the client did not resolve through our virtual DNS.
    #[must_use]
    pub fn decide_name(&self, name: &str, _now: Instant) -> Decision {
        if self.saturated {
            return Decision::UpstreamB;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if matches_domain(&self.overrides.upstream_domains, &name) {
            return Decision::UpstreamB;
        }
        if matches_domain(&self.overrides.direct_domains, &name) {
            return Decision::DirectA;
        }
        if ru_name_matches(&name) {
            Decision::DirectA
        } else {
            Decision::UpstreamB
        }
    }
}
