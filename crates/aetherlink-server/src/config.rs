//! Server configuration: §8 schema with required-field validation.
//!
//! Parsed once at the boundary (`Server::new`); interior code receives the
//! typed value and never re-validates.

use crate::{Result, ServerError};

/// Keys the core accepts in the `server:` section. Anything else is an
/// error: a typo'd security knob (`deny_privat`, `psk` misspelled in the
/// wrong section) must not silently fall back to a default.
const SERVER_KEYS: &[&str] = &[
    "listen",
    "tls_cert",
    "tls_key",
    "psk",
    "local_static_root",
    "canonical_host",
    "canonical_links",
    "dns_upstream",
    "max_streams",
    "max_connections",
    "max_connections_per_ip",
    "egress",
    "blocked_domains",
    "blocked_domains_file",
    "blocklist_enabled",
    "cascade",
];

/// Reject any key outside `allowed` in a table section.
fn reject_unknown_keys(doc: &serde_json::Value, allowed: &[&str], section: &str) -> Result<()> {
    let Some(map) = doc.as_object() else {
        return Err(ServerError::ConfigError(format!(
            "{section} must be a table"
        )));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ServerError::ConfigError(format!(
                "unknown {section} key '{key}'"
            )));
        }
    }
    Ok(())
}

/// Validated server configuration.
///
/// `Debug` is manual: the derived form printed the PSK.
#[derive(Clone)]
pub struct ServerConfig {
    /// Listen address (`host:port`).
    pub listen: String,
    /// TLS certificate path.
    pub tls_cert: String,
    /// TLS key path.
    pub tls_key: String,
    /// Pre-shared key (required, at least `MIN_PSK_LEN` bytes; never logged).
    pub psk: String,
    /// Static web root for the G2 fallback (a multi-page site, served by
    /// `static_site`; `index.html` is required, everything else is optional).
    pub local_static_root: String,
    /// Fixed canonical host for the fallback's `<link rel="canonical">` and
    /// for requests that arrive without a usable `Host` header.
    ///
    /// Optional: without it the host comes from the request, like a plain
    /// vhost. Set it when the decoy must not follow the `Host` a prober
    /// chooses.
    pub canonical_host: Option<String>,
    /// Whether the fallback's pages get a `<link rel="canonical">` added.
    ///
    /// **Off by default**: the files in `deploy/linux/fallback/` already carry
    /// their own canonical links, and the server must not add a second one.
    pub canonical_links: bool,
    /// DNS upstreams, primary first.
    pub dns_upstream: Vec<String>,
    /// Max concurrent streams per connection.
    pub max_streams: usize,
    /// Max concurrently served connections (DoS bound: one thread each).
    pub max_connections: usize,
    /// Max concurrently *established* connections from one source IP.
    /// 0 = unlimited (the historical behaviour; configs predating the key
    /// keep it). The shipped example recommends a finite cap so one
    /// authenticated peer cannot fill every global slot.
    pub max_connections_per_ip: usize,
    /// Inline blocked suffixes (`full:` prefix = exact host).
    pub blocked_domains: Vec<String>,
    /// Optional path to a flat blocklist file (category-ads-all format).
    pub blocked_domains_file: Option<String>,
    /// Master switch (default true). False = no blocking at all.
    pub blocklist_enabled: bool,
    /// Which resolved addresses the relay may dial (DEC-021).
    pub egress: crate::egress::EgressPolicy,
    /// Optional split egress (DEC-030). `None` keeps direct-only behaviour.
    pub cascade: Option<CascadeConfig>,
}

/// Manual `Debug`: the PSK is never printed.
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("listen", &self.listen)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("psk", &"***")
            .field("local_static_root", &self.local_static_root)
            .field("canonical_host", &self.canonical_host)
            .field("canonical_links", &self.canonical_links)
            .field("dns_upstream", &self.dns_upstream)
            .field("max_streams", &self.max_streams)
            .field("max_connections", &self.max_connections)
            .field("max_connections_per_ip", &self.max_connections_per_ip)
            .field("blocked_domains", &self.blocked_domains)
            .field("blocked_domains_file", &self.blocked_domains_file)
            .field("blocklist_enabled", &self.blocklist_enabled)
            .field("egress", &self.egress)
            .field("cascade", &self.cascade)
            .finish()
    }
}

fn required_str(doc: &serde_json::Value, field: &str) -> Result<String> {
    doc.get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ServerError::ConfigError(format!("missing {field}")))
}

/// Next-hop credentials and certificate policy, distinct from inbound AUTH.
#[derive(Clone)]
pub struct UpstreamConfig {
    pub server_addr: String,
    pub outer_sni: String,
    pub psk: String,
    pub ca_pem: Option<String>,
}

impl std::fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamConfig")
            .field("server_addr", &self.server_addr)
            .field("outer_sni", &self.outer_sni)
            .field("psk", &"***")
            .field("ca_pem", &self.ca_pem.as_ref().map(|_| "***"))
            .finish()
    }
}

/// Parsed opt-in policy. Not a full client config: the server must not open a
/// TUN or change its host's default route in order to connect to B.
#[derive(Clone)]
pub struct CascadeConfig {
    pub upstream: UpstreamConfig,
    pub overrides: crate::route_policy::RouteOverrides,
}

impl std::fmt::Debug for CascadeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CascadeConfig")
            .field("upstream", &self.upstream)
            .field("direct_cidrs", &self.overrides.direct_cidrs.len())
            .field("upstream_cidrs", &self.overrides.upstream_cidrs.len())
            .field("direct_domains", &self.overrides.direct_domains.len())
            .field("upstream_domains", &self.overrides.upstream_domains.len())
            .finish()
    }
}

/// Host:port without DNS lookup (resolution must not block config parsing).
fn endpoint(value: &str, field: &str) -> Result<(String, u16)> {
    let (raw_host, raw_port) = value
        .rsplit_once(':')
        .ok_or_else(|| ServerError::ConfigError(format!("{field} must be host:port")))?;
    let port = raw_port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0 || field == "listen")
        .ok_or_else(|| ServerError::ConfigError(format!("{field} port invalid")))?;
    let bracketed = raw_host.starts_with('[') && raw_host.ends_with(']');
    let host = if bracketed {
        &raw_host[1..raw_host.len() - 1]
    } else {
        raw_host
    };
    let valid_ip = host.parse::<std::net::IpAddr>().ok();
    let valid_dns = host.is_ascii()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if host.is_empty()
        || host.chars().any(char::is_whitespace)
        || (raw_host.starts_with('[') != raw_host.ends_with(']'))
        || (bracketed && !valid_ip.is_some_and(|ip| ip.is_ipv6()))
        || (!bracketed && host.contains(':'))
        || (valid_ip.is_none() && !valid_dns)
    {
        return Err(ServerError::ConfigError(format!("{field} host invalid")));
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn string_entries(doc: &serde_json::Value, key: &str) -> Result<Vec<String>> {
    let Some(value) = doc.get(key) else {
        return Ok(Vec::new());
    };
    let list = value
        .as_array()
        .ok_or_else(|| ServerError::ConfigError(format!("cascade.{key} must be an array")))?;
    list.iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                ServerError::ConfigError(format!("cascade.{key} entries must be strings"))
            })
        })
        .collect()
}

impl CascadeConfig {
    fn parse(doc: &serde_json::Value, listen: &str) -> Result<Self> {
        reject_unknown_keys(
            doc,
            &[
                "mode",
                "upstream",
                "direct_cidrs",
                "upstream_cidrs",
                "direct_domains",
                "upstream_domains",
            ],
            "cascade",
        )?;
        if doc.get("mode").and_then(serde_json::Value::as_str) != Some("ru_direct_other_upstream") {
            return Err(ServerError::ConfigError("cascade.mode invalid".to_string()));
        }
        let upstream = doc
            .get("upstream")
            .ok_or_else(|| ServerError::ConfigError("cascade.upstream missing".to_string()))?;
        reject_unknown_keys(
            upstream,
            &["server_addr", "outer_sni", "psk", "ca_pem"],
            "cascade.upstream",
        )?;
        let server_addr = required_str(upstream, "server_addr")?;
        let outer_sni = required_str(upstream, "outer_sni")?;
        let psk = required_str(upstream, "psk")?;
        if psk.len() < aetherlink_crypto::MIN_PSK_LEN || aetherlink_crypto::is_placeholder_psk(&psk)
        {
            return Err(ServerError::ConfigError(
                "cascade.upstream.psk invalid".to_string(),
            ));
        }
        let (host, port) = endpoint(&server_addr, "cascade.upstream.server_addr")?;
        aetherlink_core::tls::server_name(&outer_sni).map_err(|_| {
            ServerError::ConfigError("cascade.upstream.outer_sni invalid".to_string())
        })?;
        let (own_host, own_port) = endpoint(listen, "listen")?;
        let loopback = |s: &str| {
            s == "localhost"
                || s.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        };
        let wildcard = |s: &str| s == "0.0.0.0" || s == "::";
        let local_listener_name = |s: &str| loopback(s) || wildcard(s);
        if port == own_port
            && (host == own_host || (local_listener_name(&host) && local_listener_name(&own_host)))
        {
            return Err(ServerError::ConfigError(
                "cascade upstream points at own listener".to_string(),
            ));
        }
        let ca_pem = match upstream.get("ca_pem") {
            None => None,
            Some(v) => {
                let pem = v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                    ServerError::ConfigError("cascade.upstream.ca_pem invalid".to_string())
                })?;
                aetherlink_core::tls::system_client_config_with_ca(Some(pem)).map_err(|_| {
                    ServerError::ConfigError("cascade.upstream.ca_pem invalid".to_string())
                })?;
                Some(pem.to_string())
            }
        };
        let cidrs = |key| -> Result<Vec<crate::egress::Cidr>> {
            string_entries(doc, key)?
                .iter()
                .map(|s| {
                    crate::egress::Cidr::parse(s)
                        .ok_or_else(|| ServerError::ConfigError(format!("cascade.{key} bad CIDR")))
                })
                .collect()
        };
        let domains = |key| -> Result<Vec<String>> {
            string_entries(doc, key)?
                .iter()
                .map(|s| {
                    let name = s.trim_end_matches('.');
                    let (host, _) = endpoint(&format!("{name}:443"), &format!("cascade.{key}"))?;
                    if host.parse::<std::net::IpAddr>().is_ok() {
                        return Err(ServerError::ConfigError(format!(
                            "cascade.{key} requires domain"
                        )));
                    }
                    Ok(host)
                })
                .collect()
        };
        Ok(Self {
            upstream: UpstreamConfig {
                server_addr,
                outer_sni,
                psk,
                ca_pem,
            },
            overrides: crate::route_policy::RouteOverrides {
                direct_cidrs: cidrs("direct_cidrs")?,
                upstream_cidrs: cidrs("upstream_cidrs")?,
                direct_domains: domains("direct_domains")?,
                upstream_domains: domains("upstream_domains")?,
            },
        })
    }
}

impl ServerConfig {
    /// Parse + validate from a JSON value.
    ///
    /// Accepts both the §8 nested shape (`{server: {...}}`) and a flat table.
    pub fn parse(root: &serde_json::Value) -> Result<Self> {
        // Nested shape only: flat FFI documents are the section itself.
        if root.get("server").is_some() {
            reject_unknown_keys(root, &["server"], "root")?;
        }
        let doc = root.get("server").unwrap_or(root);
        reject_unknown_keys(doc, SERVER_KEYS, "server")?;
        let listen = required_str(doc, "listen")?;
        let psk = required_str(doc, "psk")?;
        // Length only — the value itself never goes into an error or a log.
        if psk.len() < aetherlink_crypto::MIN_PSK_LEN {
            return Err(ServerError::ConfigError(format!(
                "psk too short: need at least {} bytes",
                aetherlink_crypto::MIN_PSK_LEN
            )));
        }
        if aetherlink_crypto::is_placeholder_psk(&psk) {
            return Err(ServerError::ConfigError(
                "psk is the shipped example placeholder; generate a unique \
                 secret (e.g. 32 random bytes, base64) -- refusing to start \
                 with a public known secret"
                    .to_string(),
            ));
        }
        let local_static_root = required_str(doc, "local_static_root")?;
        let canonical_host = doc
            .get("canonical_host")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_string);
        let canonical_links = match doc.get("canonical_links") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                ServerError::ConfigError("canonical_links must be a boolean".to_string())
            })?,
        };
        let tls_cert = doc
            .get("tls_cert")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let tls_key = doc
            .get("tls_key")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        // Present-but-malformed lists are errors, not defaults: a
        // non-string entry used to vanish via `filter_map`, silently
        // shrinking the upstream set (or the blocklist) the operator set.
        let string_list = |field: &str| -> Result<Vec<String>> {
            match doc.get(field) {
                None => Ok(Vec::new()),
                Some(v) => {
                    let arr = v.as_array().ok_or_else(|| {
                        ServerError::ConfigError(format!("{field} must be an array"))
                    })?;
                    arr.iter()
                        .map(|item| {
                            item.as_str().map(str::to_string).ok_or_else(|| {
                                ServerError::ConfigError(format!("{field} entries must be strings"))
                            })
                        })
                        .collect()
                }
            }
        };
        let dns_upstream = if doc.get("dns_upstream").is_none() {
            vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()]
        } else {
            string_list("dns_upstream")?
        };
        if dns_upstream.is_empty() {
            return Err(ServerError::ConfigError("empty dns_upstream".to_string()));
        }
        let blocked_domains = string_list("blocked_domains")?;
        let blocked_domains_file = doc
            .get("blocked_domains_file")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let blocklist_enabled = match doc.get("blocklist_enabled") {
            None => true,
            Some(v) => v.as_bool().ok_or_else(|| {
                ServerError::ConfigError("blocklist_enabled must be a boolean".to_string())
            })?,
        };
        let egress = parse_egress(doc.get("egress"))?;
        let cascade = doc
            .get("cascade")
            .map(|v| CascadeConfig::parse(v, &listen))
            .transpose()?;
        Ok(Self {
            listen,
            tls_cert,
            tls_key,
            psk,
            local_static_root,
            canonical_host,
            canonical_links,
            dns_upstream,
            blocked_domains,
            blocked_domains_file,
            blocklist_enabled,
            egress,
            cascade,
            // Zero would refuse every stream; clamp like `max_connections`.
            max_streams: (doc
                .get("max_streams")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(crate::accept::DEFAULT_MAX_STREAMS as u64)
                as usize)
                .max(1),
            max_connections: doc
                .get("max_connections")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(crate::accept::DEFAULT_MAX_CONNECTIONS as u64)
                .max(1) as usize,
            // 0 = unlimited on purpose (no clamp): configs without the key
            // keep the historical behaviour; the example recommends 64.
            max_connections_per_ip: doc
                .get("max_connections_per_ip")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize,
        })
    }
}

/// Parse + validate a server config document (shared JSON→YAML boundary).
pub fn parse(raw: &str) -> Result<()> {
    let doc = aetherlink_core::config::parse_document(raw)
        .map_err(|e| ServerError::ConfigError(e.to_string()))?;
    ServerConfig::parse(&doc).map(|_| ())
}

/// Parse the optional `egress` block (DEC-021).
///
/// Defaults matter here: a server started from a config that predates this
/// block must still be protected, so `deny_private` is `true` unless the
/// operator writes `false`. A malformed CIDR is a hard error — silently
/// ignoring it would widen the policy without anyone noticing.
fn parse_egress(doc: Option<&serde_json::Value>) -> Result<crate::egress::EgressPolicy> {
    let Some(doc) = doc else {
        return Ok(crate::egress::EgressPolicy::new(
            true,
            Vec::new(),
            Vec::new(),
        ));
    };
    reject_unknown_keys(doc, &["deny_private", "allow", "deny"], "egress")?;
    let deny_private = match doc.get("deny_private") {
        None => true,
        Some(v) => v.as_bool().ok_or_else(|| {
            ServerError::ConfigError("egress.deny_private must be a boolean".to_string())
        })?,
    };
    let allow = parse_cidrs(doc.get("allow"), "egress.allow")?;
    let deny = parse_cidrs(doc.get("deny"), "egress.deny")?;
    Ok(crate::egress::EgressPolicy::new(deny_private, allow, deny))
}

/// Parse a CIDR list; every entry must be a valid range.
fn parse_cidrs(doc: Option<&serde_json::Value>, field: &str) -> Result<Vec<crate::egress::Cidr>> {
    let Some(arr) = doc.and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };
    arr.iter()
        .map(|v| {
            let spec = v
                .as_str()
                .ok_or_else(|| ServerError::ConfigError(format!("{field}: not a string")))?;
            crate::egress::Cidr::parse(spec)
                .ok_or_else(|| ServerError::ConfigError(format!("{field}: bad CIDR {spec:?}")))
        })
        .collect()
}
