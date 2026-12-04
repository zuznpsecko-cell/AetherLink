//! Client configuration: §8 schema with required-field validation.
//!
//! Parsed once at the boundary (`Client::new`); interior code receives the
//! typed value and never re-validates.

use crate::android_plan::{validate_split, AndroidSplit, SplitMode};
use crate::routing::Ruleset;
use crate::{ClientError, Result};

/// Validated client configuration.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `host:port` of the server.
    pub server_addr: String,
    /// SNI presented outside (defaults to the host part).
    pub outer_sni: String,
    /// Pre-shared key (required, at least `MIN_PSK_LEN` bytes; never logged).
    pub psk: String,
    /// Frame padding multiple.
    pub pad_multiple: usize,
    /// Idle keepalive PING interval, seconds (> 0, default 15).
    pub keepalive_s: u64,
    /// TUN MTU.
    pub mtu: u32,
    /// Kill-switch (complex behavior lands in the platform task).
    pub kill_switch: bool,
    /// Restore network on exit.
    pub restore_on_exit: bool,
    /// RFC1918 direct without explicit rules.
    pub include_private_lan_direct: bool,
    /// FIXED `tunnel`: any other value is rejected.
    pub dns_mode: String,
    /// Routing rules (default LAN rules included).
    pub rules: Ruleset,
    /// Built-in `ru` bypass preset: Russian suffixes and RIR allocations are
    /// resolved through the tunnel and then routed direct by `/32`.
    pub ru_preset: bool,
    /// Inline PEM CA for Android: the app cannot read the system trust store.
    pub tls_ca_pem: Option<String>,
    /// Android per-app / per-destination split selection.
    pub android_split: AndroidSplit,
    /// Android: carve RFC1918 out of `0.0.0.0/0` (defaults to
    /// `full_tunnel.include_private_lan_direct`).
    pub android_lan_direct: bool,
    /// Keep the Wintun adapter installed between sessions instead of deleting
    /// and recreating it (`full_tunnel.reuse_adapter`, default `false`). Only
    /// saves the create step in a long-lived host; the adapter is removed on
    /// uninstall via `remove-adapter`.
    pub reuse_adapter: bool,
    /// WiFi hotspot sharing the tunnelled traffic (Linux only at apply
    /// time; parsing is platform-neutral so one config works everywhere).
    pub hotspot: HotspotConfig,
}

/// WiFi hotspot: share tunnelled traffic over a local access point.
///
/// Applied by `RealPlatform::hotspot_up` on Linux (NetworkManager + NAT
/// into the TUN); other platforms reject `enabled` at bring-up. Validated
/// here so a bad SSID/password fails at config load, not mid-connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotspotConfig {
    /// Start the hotspot together with the tunnel.
    pub enabled: bool,
    /// AP name (1..=32 bytes while enabled).
    pub ssid: String,
    /// WPA2-PSK passphrase (8..=63 characters while enabled).
    pub password: String,
    /// WiFi interface name; empty = first NetworkManager WiFi device.
    pub iface: String,
}

impl Default for HotspotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ssid: "AetherLink".to_string(),
            password: String::new(),
            iface: String::new(),
        }
    }
}

fn required_str(doc: &serde_json::Value, field: &str) -> Result<String> {
    doc.get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ClientError::ConfigError(format!("missing {field}")))
}

fn parse_port(server_addr: &str) -> Result<(String, u16)> {
    let (host, port) = server_addr
        .rsplit_once(':')
        .ok_or_else(|| ClientError::ConfigError("server_addr must be host:port".to_string()))?;
    if host.is_empty() {
        return Err(ClientError::ConfigError(
            "server_addr host empty".to_string(),
        ));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| ClientError::ConfigError("server_addr port invalid".to_string()))?;
    if port == 0 {
        return Err(ClientError::ConfigError(
            "server_addr port invalid".to_string(),
        ));
    }
    Ok((host.to_string(), port))
}

impl ClientConfig {
    /// Parse + validate a client config document from a JSON value.
    ///
    /// Accepts both the §8 nested shape (`{client: {...}}`) and a flat
    /// table (FFI callers passing pre-extracted sections).
    pub fn parse(root: &serde_json::Value) -> Result<Self> {
        let inner = root.get("client").unwrap_or(root);
        // Section inheritance: file-level `full_tunnel`/`routing` apply when
        // the `client:` section does not define them (the shipped example
        // layout). Without this, root sections are silently dropped.
        let mut doc = inner.clone();
        if let Some(map) = doc.as_object_mut() {
            for key in ["full_tunnel", "routing", "hotspot"] {
                if !map.contains_key(key) {
                    if let Some(section) = root.get(key) {
                        map.insert(key.to_string(), section.clone());
                    }
                }
            }
        }
        Self::parse_flat(&doc)
    }

    /// Parse + validate a flat client config table.
    pub fn parse_flat(doc: &serde_json::Value) -> Result<Self> {
        let server_addr = required_str(doc, "server_addr")?;
        let (host, _port) = parse_port(&server_addr)?;
        let psk = required_str(doc, "psk")?;
        // Length only — the value itself never goes into an error or a log.
        if psk.len() < aetherlink_crypto::MIN_PSK_LEN {
            return Err(ClientError::ConfigError(format!(
                "psk too short: need at least {} bytes",
                aetherlink_crypto::MIN_PSK_LEN
            )));
        }
        let dns_mode = doc
            .get("dns_mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tunnel")
            .to_string();
        if dns_mode != "tunnel" {
            return Err(ClientError::ConfigError(
                "dns_mode must be tunnel (v1.5 only supports tunnel)".to_string(),
            ));
        }
        let outer_sni = doc
            .get("outer_sni")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&host)
            .to_string();
        let pad_multiple = doc
            .get("pad_multiple")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(128) as usize;
        if pad_multiple == 0 {
            return Err(ClientError::ConfigError(
                "pad_multiple must be > 0".to_string(),
            ));
        }
        // Idle PING interval; the client drops a transport whose (echoing)
        // server stays silent for 3 intervals after one. 0 would busy-loop.
        let keepalive_s = doc
            .get("keepalive_s")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(15);
        if keepalive_s == 0 {
            return Err(ClientError::ConfigError(
                "keepalive_s must be > 0".to_string(),
            ));
        }
        let full = doc.get("full_tunnel");
        let get_bool = |obj: Option<&serde_json::Value>, key: &str, def: bool| {
            obj.and_then(|o| o.get(key))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(def)
        };
        let mtu = full
            .and_then(|o| o.get("mtu"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(1400) as u32;
        let mut rules =
            Ruleset::with_private_lan_direct(get_bool(full, "include_private_lan_direct", true));
        let routing = doc.get("routing");
        if let Some(rule_docs) = routing
            .and_then(|r| r.get("rules"))
            .and_then(serde_json::Value::as_array)
        {
            for rule_doc in rule_docs {
                parse_rule(&mut rules, rule_doc)?;
            }
        }
        let ru_preset = parse_presets(routing)?;
        let android = parse_android(doc.get("android"), rules.include_private_lan_direct)?;
        let hotspot = parse_hotspot(doc.get("hotspot"))?;
        Ok(ClientConfig {
            server_addr,
            outer_sni,
            psk,
            pad_multiple,
            keepalive_s,
            mtu,
            kill_switch: get_bool(full, "kill_switch", false),
            restore_on_exit: get_bool(full, "restore_on_exit", true),
            include_private_lan_direct: rules.include_private_lan_direct,
            dns_mode,
            tls_ca_pem: parse_tls_ca(doc.get("tls"))?,
            android_split: android.0,
            android_lan_direct: android.1,
            rules,
            ru_preset,
            reuse_adapter: get_bool(full, "reuse_adapter", false),
            hotspot,
        })
    }
} // impl ClientConfig

/// `hotspot` section: optional, defaults off, validated only when enabled
/// (an unused SSID/password must not block an unrelated config edit).
fn parse_hotspot(section: Option<&serde_json::Value>) -> Result<HotspotConfig> {
    let Some(section) = section else {
        return Ok(HotspotConfig::default());
    };
    if section.get("enabled").is_some_and(|v| !v.is_boolean()) {
        let msg = "hotspot.enabled must be a boolean".to_string();
        return Err(ClientError::ConfigError(msg));
    }
    let enabled = section
        .get("enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let ssid = section
        .get("ssid")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("AetherLink")
        .to_string();
    let password = section
        .get("password")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let iface = section
        .get("iface")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    if !iface.is_empty() && iface.len() > 15 {
        let len = iface.len();
        let msg = format!("hotspot.iface must be at most 15 bytes, got {len}");
        return Err(ClientError::ConfigError(msg));
    }
    if enabled {
        if ssid.is_empty() || ssid.len() > 32 {
            let len = ssid.len();
            let msg = format!("hotspot.ssid must be 1..=32 bytes when enabled, got {len}");
            return Err(ClientError::ConfigError(msg));
        }
        if !(8..=63).contains(&password.len()) {
            let len = password.len();
            let msg = format!(
                "hotspot.password must be 8..=63 characters when enabled, got {len}"
            );
            return Err(ClientError::ConfigError(msg));
        }
    }
    Ok(HotspotConfig {
        enabled,
        ssid,
        password,
        iface,
    })
}

/// `routing.presets`: built-in bypass sets, validated by name.
fn parse_presets(routing: Option<&serde_json::Value>) -> Result<bool> {
    let Some(presets) = routing.and_then(|r| r.get("presets")) else {
        return Ok(false);
    };
    let presets = presets
        .as_array()
        .ok_or_else(|| ClientError::ConfigError("routing.presets must be an array".to_string()))?;
    let mut ru = false;
    for preset in presets {
        match preset.as_str() {
            Some("ru") => ru = true,
            Some(other) => {
                return Err(ClientError::ConfigError(format!(
                    "unknown routing preset {other:?} (known: ru)"
                )));
            }
            None => {
                return Err(ClientError::ConfigError(
                    "routing.presets must contain strings".to_string(),
                ));
            }
        }
    }
    Ok(ru)
}

/// Optional `client.tls.ca_pem`: validated as PEM, kept verbatim.
fn parse_tls_ca(tls: Option<&serde_json::Value>) -> Result<Option<String>> {
    let Some(pem) = tls.and_then(|section| section.get("ca_pem")) else {
        return Ok(None);
    };
    let text = pem.as_str().ok_or_else(|| {
        ClientError::ConfigError("client.tls.ca_pem must be a string".to_string())
    })?;
    let mut reader = std::io::Cursor::new(text.as_bytes());
    match rustls_pemfile::certs(&mut reader) {
        Ok(certs) if !certs.is_empty() => Ok(Some(text.to_string())),
        _ => Err(ClientError::ConfigError(
            "client.tls.ca_pem is not a valid PEM certificate".to_string(),
        )),
    }
}

/// `android.split` + `android.use_full_tunnel_lan_direct`.
fn parse_android(
    android: Option<&serde_json::Value>,
    default_lan_direct: bool,
) -> Result<(AndroidSplit, bool)> {
    let Some(section) = android else {
        return Ok((AndroidSplit::default(), default_lan_direct));
    };
    let split = match section.get("split") {
        Some(split) if !split.is_null() => {
            let mode = match split
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("all")
            {
                "all" => SplitMode::All,
                "allow" => SplitMode::Allow,
                "deny" => SplitMode::Deny,
                "subnets" => SplitMode::Subnets,
                other => {
                    return Err(ClientError::ConfigError(format!(
                        "android.split.mode must be all|allow|deny|subnets, got {other:?}"
                    )))
                }
            };
            AndroidSplit {
                mode,
                apps: string_list(split.get("apps"), "android.split.apps")?,
                subnets: string_list(split.get("subnets"), "android.split.subnets")?,
            }
        }
        _ => AndroidSplit::default(),
    };
    validate_split(&split)?;
    let lan_direct = section
        .get("use_full_tunnel_lan_direct")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(default_lan_direct);
    Ok((split, lan_direct))
}

fn string_list(value: Option<&serde_json::Value>, field: &str) -> Result<Vec<String>> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    ClientError::ConfigError(format!("{field} must contain strings"))
                })
            })
            .collect(),
        Some(_) => Err(ClientError::ConfigError(format!(
            "{field} must be an array"
        ))),
    }
}

/// Parse one routing rule document into the ruleset (via `Rule::from_doc`).
fn parse_rule(rules: &mut Ruleset, doc: &serde_json::Value) -> Result<()> {
    let rule = crate::routing::Rule::from_doc(doc).map_err(|e| match e {
        ClientError::RoutingError(msg) => ClientError::ConfigError(msg),
        other => other,
    })?;
    rules.add_rule(&rule.name, rule.action, rule.matcher, rule.priority);
    Ok(())
}
