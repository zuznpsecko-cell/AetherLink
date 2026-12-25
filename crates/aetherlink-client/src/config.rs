//! Client configuration: §8 schema with required-field validation.
//!
//! Parsed once at the boundary (`Client::new`); interior code receives the
//! typed value and never re-validates.

use crate::android_plan::{validate_split, AndroidSplit, SplitMode};
use crate::routing::{Action, Ruleset};
use crate::{ClientError, Result};

/// Keys the core accepts in the `client:` section. Anything else is an
/// error (see [`reject_unknown_keys`]): a typo must never silently fall
/// back to a default, least of all for flags that look protective.
/// `endpoints`/`active_endpoint` are host-only (Windows GUI) and ignored
/// here; `wintun_dll_path` is read by the .NET hosts, preserved verbatim.
const CLIENT_KEYS: &[&str] = &[
    "server_addr",
    "outer_sni",
    "psk",
    "pad_multiple",
    "keepalive_s",
    "dns_mode",
    "wintun_dll_path",
    "active_endpoint",
    "endpoints",
    "tls",
    "android",
    "full_tunnel",
    "routing",
    "hotspot",
];

/// Keys accepted in the `full_tunnel:` section.
const FULL_TUNNEL_KEYS: &[&str] = &[
    "enabled",
    "mtu",
    "dns_mode",
    "kill_switch",
    "restore_on_exit",
    "include_private_lan_direct",
    "reuse_adapter",
];

/// Reject any key outside `allowed` in a table section.
///
/// Manual `Value` parsing used to ignore unknown keys, so a typo (or a
/// key written into the wrong section) silently changed nothing while
/// looking configured. Fail at the boundary instead, naming the key.
fn reject_unknown_keys(
    doc: &serde_json::Value,
    allowed: &[&str],
    section: &str,
) -> Result<()> {
    let Some(map) = doc.as_object() else {
        return Err(ClientError::ConfigError(format!(
            "{section} must be a table"
        )));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ClientError::ConfigError(format!(
                "unknown {section} key '{key}'"
            )));
        }
    }
    Ok(())
}

/// Boolean section field, strict: a present non-boolean is an error, not
/// the default (the old lenient read treated `"yes"` as absent).
fn section_bool(
    section: Option<&serde_json::Value>,
    key: &str,
    def: bool,
    section_name: &str,
) -> Result<bool> {
    match section.and_then(|s| s.get(key)) {
        None => Ok(def),
        Some(v) => v.as_bool().ok_or_else(|| {
            ClientError::ConfigError(format!("{section_name}.{key} must be a boolean"))
        }),
    }
}

/// Validated client configuration.
///
/// `Debug` is manual: the derived form printed the PSK.
#[derive(Clone)]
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
    /// Kill-switch. Not enforced by the core in v1.5: parsing accepts only
    /// `false` and refuses `true` loudly instead of silently running
    /// without the protection the user asked for.
    pub kill_switch: bool,
    /// Restore network on exit. `down` always restores in v1.5, so parsing
    /// accepts only `true` and refuses `false` loudly.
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

/// Manual `Debug`: the PSK and the inline CA are never printed (the CA's
/// presence is reported, not its contents). A `{:?}` of the whole config
/// must be safe to paste into a bug report.
impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_addr", &self.server_addr)
            .field("outer_sni", &self.outer_sni)
            .field("psk", &"***")
            .field("pad_multiple", &self.pad_multiple)
            .field("keepalive_s", &self.keepalive_s)
            .field("mtu", &self.mtu)
            .field("kill_switch", &self.kill_switch)
            .field("restore_on_exit", &self.restore_on_exit)
            .field(
                "include_private_lan_direct",
                &self.include_private_lan_direct,
            )
            .field("dns_mode", &self.dns_mode)
            .field("rules", &self.rules)
            .field("ru_preset", &self.ru_preset)
            .field("tls_ca_pem", &self.tls_ca_pem.is_some())
            .field("android_split", &self.android_split)
            .field("android_lan_direct", &self.android_lan_direct)
            .field("reuse_adapter", &self.reuse_adapter)
            .field("hotspot", &self.hotspot)
            .finish()
    }
}

/// WiFi hotspot: share tunnelled traffic over a local access point.
///
/// Applied by `RealPlatform::hotspot_up` on Linux (NetworkManager + NAT
/// into the TUN); other platforms reject `enabled` at bring-up. Validated
/// here so a bad SSID/password fails at config load, not mid-connect.
#[derive(Clone, PartialEq, Eq)]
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

/// Manual `Debug`: the WPA2 password is never printed.
impl std::fmt::Debug for HotspotConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotspotConfig")
            .field("enabled", &self.enabled)
            .field("ssid", &self.ssid)
            .field("password", &"***")
            .field("iface", &self.iface)
            .finish()
    }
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
        // Nested shape only: flat FFI documents carry their keys at the
        // top level and are validated as the client section itself.
        if root.get("client").is_some() {
            reject_unknown_keys(
                root,
                &["client", "full_tunnel", "routing", "hotspot"],
                "root",
            )?;
        }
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
        reject_unknown_keys(doc, CLIENT_KEYS, "client")?;
        validate_endpoints(doc)?;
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
        if aetherlink_crypto::is_placeholder_psk(&psk) {
            return Err(ClientError::ConfigError(
                "psk is the shipped example placeholder; generate a unique \
                 secret (e.g. 32 random bytes, base64) -- refusing to start \
                 with a public known secret"
                    .to_string(),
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
        if pad_multiple > 65536 {
            return Err(ClientError::ConfigError(
                "pad_multiple must be <= 65536".to_string(),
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
        if let Some(section) = full {
            reject_unknown_keys(section, FULL_TUNNEL_KEYS, "full_tunnel")?;
        }
        // Options the core accepts in the file but (in v1.5) cannot honour
        // must fail loudly instead of being silently ignored: a user who
        // set them believes the protection exists.
        if !section_bool(full, "enabled", true, "full_tunnel")? {
            return Err(ClientError::ConfigError(
                "full_tunnel.enabled=false is not supported: the v1.5 client \
                 is always a full tunnel; set enabled=true or remove the key"
                    .to_string(),
            ));
        }
        let kill_switch = section_bool(full, "kill_switch", false, "full_tunnel")?;
        if kill_switch {
            return Err(ClientError::ConfigError(
                "full_tunnel.kill_switch=true is not supported in v1.5: the \
                 core does not enforce a kill-switch yet; refusing to start \
                 rather than running without it -- set kill_switch=false"
                    .to_string(),
            ));
        }
        let restore_on_exit = section_bool(full, "restore_on_exit", true, "full_tunnel")?;
        if !restore_on_exit {
            return Err(ClientError::ConfigError(
                "full_tunnel.restore_on_exit=false is not supported in v1.5: \
                 down always restores routes/DNS; set restore_on_exit=true \
                 or remove the key"
                    .to_string(),
            ));
        }
        // `dns_mode` historically lives in two places: the shipped example
        // and the Windows GUI write `full_tunnel.dns_mode`, FFI documents
        // use `client.dns_mode`. Accept either, but reject a conflict and
        // any non-"tunnel" value (previously the full_tunnel copy was
        // silently ignored and the client-level default won).
        let dns_at = |value: Option<&serde_json::Value>, where_: &str| -> Result<Option<String>> {
            match value {
                None => Ok(None),
                Some(v) => v.as_str().map(|s| Some(s.to_string())).ok_or_else(|| {
                    ClientError::ConfigError(format!("{where_}.dns_mode must be a string"))
                }),
            }
        };
        let dns_client = dns_at(doc.get("dns_mode"), "client")?;
        let dns_full = dns_at(
            full.and_then(|f| f.get("dns_mode")),
            "full_tunnel",
        )?;
        if let (Some(a), Some(b)) = (&dns_client, &dns_full) {
            if a != b {
                return Err(ClientError::ConfigError(format!(
                    "conflicting dns_mode: client.dns_mode={a:?} vs full_tunnel.dns_mode={b:?}"
                )));
            }
        }
        let dns_mode = dns_client.or(dns_full).unwrap_or_else(|| "tunnel".to_string());
        if dns_mode != "tunnel" {
            return Err(ClientError::ConfigError(
                "dns_mode must be tunnel (v1.5 only supports tunnel)".to_string(),
            ));
        }
        // MTU range matches the netstack TUN validation, but is checked
        // here at the boundary -- a bad value used to fail deep into bring-up.
        let mtu = match full.and_then(|f| f.get("mtu")) {
            None => 1400,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| {
                    ClientError::ConfigError(
                        "full_tunnel.mtu must be an integer in 1280..=9000".to_string(),
                    )
                })?;
                if !(1280..=9000).contains(&n) {
                    return Err(ClientError::ConfigError(format!(
                        "full_tunnel.mtu must be 1280..=9000, got {n}"
                    )));
                }
                n as u32
            }
        };
        let include_private_lan_direct =
            section_bool(full, "include_private_lan_direct", true, "full_tunnel")?;
        let reuse_adapter = section_bool(full, "reuse_adapter", false, "full_tunnel")?;
        let mut rules = Ruleset::with_private_lan_direct(include_private_lan_direct);
        let routing = doc.get("routing");
        if let Some(section) = routing {
            reject_unknown_keys(
                section,
                &["default_action", "presets", "rules"],
                "routing",
            )?;
        }
        // `routing.default_action` was written by the GUI/example but never
        // read (the ruleset hardcoded `tunnel`). Honour it now.
        rules.default_action = match routing.and_then(|r| r.get("default_action")) {
            None => Action::Tunnel,
            Some(v) => match v.as_str() {
                Some("tunnel") => Action::Tunnel,
                Some("direct") => Action::Direct,
                Some(other) => {
                    return Err(ClientError::ConfigError(format!(
                        "routing.default_action must be tunnel|direct, got {other:?}"
                    )));
                }
                None => {
                    return Err(ClientError::ConfigError(
                        "routing.default_action must be a string".to_string(),
                    ));
                }
            },
        };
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
            kill_switch,
            restore_on_exit,
            include_private_lan_direct: rules.include_private_lan_direct,
            dns_mode,
            tls_ca_pem: parse_tls_ca(doc.get("tls"))?,
            android_split: android.0,
            android_lan_direct: android.1,
            rules,
            ru_preset,
            reuse_adapter,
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
    reject_unknown_keys(section, &["enabled", "ssid", "password", "iface"], "hotspot")?;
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
            let msg = format!("hotspot.password must be 8..=63 characters when enabled, got {len}");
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

/// `client.endpoints`: host-only GUI state (the core reads the mirrored
/// active profile). Ignored semantically, but its shape is validated so a
/// malformed list fails here instead of being silently dropped.
fn validate_endpoints(doc: &serde_json::Value) -> Result<()> {
    let Some(rows) = doc.get("endpoints") else {
        return Ok(());
    };
    let Some(rows) = rows.as_array() else {
        return Err(ClientError::ConfigError(
            "client.endpoints must be an array".to_string(),
        ));
    };
    for row in rows {
        reject_unknown_keys(
            row,
            &["name", "server_addr", "outer_sni", "psk", "ca_pem"],
            "client.endpoints[]",
        )?;
    }
    Ok(())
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
    if let Some(section) = tls {
        reject_unknown_keys(section, &["ca_pem"], "client.tls")?;
    }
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
    reject_unknown_keys(
        section,
        &["split", "use_full_tunnel_lan_direct"],
        "android",
    )?;
    let split = match section.get("split") {
        Some(split) if !split.is_null() => {
            if !split.is_object() {
                return Err(ClientError::ConfigError(
                    "android.split must be a table".to_string(),
                ));
            }
            reject_unknown_keys(split, &["mode", "apps", "subnets"], "android.split")?;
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
