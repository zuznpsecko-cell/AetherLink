//! AetherLink client library
//!
//! Provides client-side functionality: full tunnel lifecycle, routing rules,
//! DNS override, crash recovery, and platform-specific implementations.

pub mod android_plan;
pub mod cleanup;
pub mod config;
pub mod dns;
pub mod lifecycle;
pub mod platform;
pub mod pump;
pub mod routing;
pub mod threads;

use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};

use aetherlink_core::CoreError;
use aetherlink_mux::MuxError;
use aetherlink_netstack::tun::TunPackets;
use aetherlink_netstack::NetstackError;
use thiserror::Error;

use crate::platform::Platform as _;

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Netstack error: {0}")]
    Netstack(#[from] NetstackError),

    #[error("Mux error: {0}")]
    Mux(#[from] MuxError),

    #[error("Routing error: {0}")]
    RoutingError(String),

    #[error("DNS error: {0}")]
    DnsError(String),

    #[error("Cleanup error: {0}")]
    CleanupError(String),

    #[error("Config error: {0}")]
    ConfigError(String),

    #[error("Platform error: {0}")]
    PlatformError(String),

    /// A leftover state file (previous run died without teardown) blocks
    /// `up`. Distinct from a generic platform error so FFI hosts can
    /// auto-recover (force_cleanup + retry) instead of just reporting.
    #[error("Stale tunnel state: {0}")]
    StaleState(String),

    /// Android refused `VpnService.protect()` for the transport socket.
    /// Connecting anyway would route the server connection into our own TUN.
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Client handle: validated config + lifecycle state.
pub struct Client {
    config: config::ClientConfig,
    up: bool,
    /// Peer resolved and pinned before changing desktop DNS/routes.
    desktop_peer: Option<SocketAddr>,
    pump: Option<threads::PumpHandle>,
    platform: platform::RealPlatform,
    /// Android: transport connected by `android_connect`, parked until the
    /// host detaches the `establish()` fd and calls `android_attach_tun_with`.
    pending: Option<lifecycle::ConnectedTunnel>,
}

impl Client {
    /// Create from a config document (validated once, at the boundary).
    pub fn new(doc: serde_json::Value) -> Result<Self> {
        Ok(Self {
            config: config::ClientConfig::parse(&doc)?,
            up: false,
            desktop_peer: None,
            pump: None,
            platform: platform::RealPlatform::new(),
            pending: None,
        })
    }

    /// Create from an already-validated config (tests, embeds).
    #[must_use]
    pub fn new_config(config: config::ClientConfig) -> Self {
        Self {
            config,
            up: false,
            desktop_peer: None,
            pump: None,
            platform: platform::RealPlatform::new(),
            pending: None,
        }
    }

    /// Bring the tunnel up against the real platform (idempotent).
    pub fn up(&mut self) -> Result<()> {
        if self.up {
            return Ok(());
        }
        self.desktop_peer = Some(lifecycle::up_resolved(&mut self.platform, &self.config)?);
        self.up = true;
        Ok(())
    }

    /// Bring the tunnel up against an explicit platform (tests).
    pub fn up_on(&mut self, platform: &mut dyn platform::Platform) -> Result<()> {
        if self.up {
            return Ok(());
        }
        self.desktop_peer = Some(lifecycle::up_resolved(platform, &self.config)?);
        self.up = true;
        Ok(())
    }

    /// Bring the tunnel down (safe no-op when not up).
    pub fn down(&mut self) -> Result<()> {
        self.stop_pump();
        lifecycle::down(&mut self.platform)?;
        self.desktop_peer = None;
        self.up = false;
        Ok(())
    }

    /// Attach pump threads over an established stream (W4).
    ///
    /// `tun` is shared with the caller; `tx` seals TUN->wire, `rx` opens
    /// wire->TUN (session traffic keys). Idempotent: second call is a no-op
    /// until `stop_pump`/`down`.
    pub fn start_pump<T>(
        &mut self,
        tun: Arc<Mutex<T>>,
        stream: TcpStream,
        tx: [u8; 32],
        rx: [u8; 32],
    ) -> Result<()>
    where
        T: TunPackets + Send + 'static,
    {
        if self.pump.is_some() {
            return Ok(());
        }
        let pad = self.config.pad_multiple;
        let handle = threads::spawn_pump(tun, stream, tx, rx, pad)
            .map_err(|e| ClientError::PlatformError(format!("pump spawn: {e}")))?;
        self.pump = Some(handle);
        Ok(())
    }

    /// Stop pump threads, if running (idempotent).
    pub fn stop_pump(&mut self) {
        if let Some(mut handle) = self.pump.take() {
            handle.stop();
        }
    }

    /// Attach the live transport: connect (TLS+AUTH) and pump TUN<->session.
    ///
    /// Requires a prior `up()` holding the TUN handle. Fails closed (no
    /// bytes move) when the server is unreachable or AUTH rejects us.
    /// Installs transparent transport auto-reconnect pinned to the already
    /// resolved server `SocketAddr` + `outer_sni` so middlebox/DPI `TCP RST`
    /// drops (`WSAECONNRESET 10054`) or brief network blips heal in ~150ms
    /// without dropping Wintun, routes, or DNS or deadlocking on tunnel DNS.
    pub fn attach_transport(
        &mut self,
        verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    ) -> Result<()> {
        if self.pump.is_some() {
            return Ok(());
        }
        let tun = self
            .platform
            .tun_handle()
            .ok_or_else(|| ClientError::PlatformError("no live TUN (up first)".to_string()))?;
        let mut reconnect_cfg = self.transport_config();
        let tunnel = lifecycle::connect(&reconnect_cfg, verifier.clone())?;
        if let Ok(peer) = tunnel.stream.sock.peer_addr() {
            reconnect_cfg.server_addr = peer.to_string();
        }
        let opts = threads::TlsPumpOptions::from_config(&self.config);
        let handle = threads::spawn_pump_tls_with(
            tun,
            tunnel,
            opts,
            Some(move || lifecycle::connect(&reconnect_cfg, verifier.clone())),
        )
        .map_err(|e| ClientError::PlatformError(format!("tls pump spawn: {e}")))?;
        self.pump = Some(handle);
        Ok(())
    }

    /// Preserve configured SNI/identity while dialing only the route-pinned IP.
    fn transport_config(&self) -> config::ClientConfig {
        let mut config = self.config.clone();
        if let Some(peer) = self.desktop_peer {
            config.server_addr = peer.to_string();
        }
        config
    }

    /// Full bring-up: platform `up` + transport attach; rolls the platform
    /// back down when the transport fails so no half-tunnel survives.
    pub fn up_full(
        &mut self,
        verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    ) -> Result<()> {
        if self.up {
            return Ok(());
        }
        self.desktop_peer = Some(lifecycle::up_resolved(&mut self.platform, &self.config)?);
        // Only flush Windows' negative DNS cache once requests can actually
        // cross the tunnel. Flushing before the pump starts can immediately
        // repopulate it with failures from background application lookups.
        if let Err(e) = self
            .attach_transport(verifier)
            .and_then(|()| self.platform.flush_dns_cache())
        {
            self.stop_pump();
            let _ = lifecycle::down(&mut self.platform);
            self.desktop_peer = None;
            self.up = false;
            return Err(e);
        }
        self.up = true;
        Ok(())
    }

    /// Attach the pump inside an established TLS session (production path).
    ///
    /// Takes a `lifecycle::connect` tunnel: session mux/keys move into the
    /// pump thread. Idempotent like `start_pump`.
    pub fn start_pump_tls<T>(
        &mut self,
        tun: Arc<Mutex<T>>,
        tunnel: lifecycle::ConnectedTunnel,
    ) -> Result<()>
    where
        T: TunPackets + Send + 'static,
    {
        if self.pump.is_some() {
            return Ok(());
        }
        let opts = threads::TlsPumpOptions::from_config(&self.config);
        let handle = threads::spawn_pump_tls_with(tun, tunnel, opts, None::<threads::NoReconnect>)
            .map_err(|e| ClientError::PlatformError(format!("tls pump spawn: {e}")))?;
        self.pump = Some(handle);
        Ok(())
    }

    /// Whether the tunnel is up.
    #[must_use]
    pub fn is_up(&self) -> bool {
        self.up
    }

    /// Android step 1: connect the transport, protecting the socket first.
    ///
    /// `VpnService.protect()` must run on the socket before it connects, so
    /// the server address does not take the tunnel route. The connected
    /// transport stays parked (no pump, `up == false`) until the host detaches
    /// the `establish()` fd and calls [`Client::android_attach_tun_with`].
    pub fn android_connect<P>(
        &mut self,
        verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
        protector: P,
    ) -> Result<()>
    where
        P: Fn(lifecycle::SocketHandle) -> bool,
    {
        if self.pump.is_some() || self.pending.is_some() {
            return Ok(());
        }
        let tunnel = lifecycle::connect_protected(
            &self.config,
            verifier,
            lifecycle::CONNECT_TIMEOUT,
            protector,
        )?;
        self.pending = Some(tunnel);
        Ok(())
    }

    /// Android step 2: bridge the parked transport with the detached TUN fd.
    ///
    /// Fails when `android_connect` did not run: attaching to a transport that
    /// does not exist would leave the host with a live interface, no pump, and
    /// no route back.
    pub fn android_attach_tun_with<T>(&mut self, tun: Arc<Mutex<T>>) -> Result<()>
    where
        T: TunPackets + Send + 'static,
    {
        if self.pump.is_some() {
            return Ok(());
        }
        let tunnel = self.pending.take().ok_or_else(|| {
            ClientError::PlatformError(
                "android_connect must run before attaching the tun".to_string(),
            )
        })?;
        let opts = threads::TlsPumpOptions::from_config(&self.config);
        let handle = threads::spawn_pump_tls_with(tun, tunnel, opts, None::<threads::NoReconnect>)
            .map_err(|e| ClientError::PlatformError(format!("tls pump spawn: {e}")))?;
        self.pump = Some(handle);
        self.up = true;
        Ok(())
    }

    /// Android disconnect: stop the pump, drop a parked transport, report
    /// down. The host closes the `VpnService` interface afterwards (Android
    /// owns routes/DNS for the tun, Rust owns only the fd).
    pub fn android_disconnect(&mut self) -> Result<()> {
        self.stop_pump();
        self.pending = None;
        self.up = false;
        Ok(())
    }

    /// Plan JSON the host applies to `VpnService.Builder`.
    pub fn android_plan(&self) -> Result<String> {
        crate::android_plan::plan_json(&self.config)
    }

    /// Status JSON for the JNI `clientStatus` call.
    pub fn android_status(&self) -> Result<String> {
        self.status()
    }

    /// Status snapshot as a JSON document (no secrets).
    ///
    /// `pump_alive` is false when the tunnel is up but its pump is gone
    /// (wire or TUN thread ended). Routes and DNS still point into the TUN
    /// in that state, so the host must tear it down rather than show "Up".
    pub fn status(&self) -> Result<String> {
        let pump_error = self.pump.as_ref().and_then(|p| p.exit_reason());
        serde_json::to_string(&serde_json::json!({
            "up": self.up,
            "pump_alive": self.pump.as_ref().is_some_and(|p| p.is_alive()),
            "pump_error": pump_error,
            "server": self.config.server_addr,
            "server_peer": self.desktop_peer,
            "dns_mode": self.config.dns_mode,
        }))
        .map_err(|e| ClientError::PlatformError(format!("status encode: {e}")))
    }

    /// Serialize the current rule list as JSON (FFI `rules_list`).
    pub fn rules_json(&self) -> Result<String> {
        serde_json::to_string(&self.config.rules.rules())
            .map_err(|e| ClientError::RoutingError(format!("rules encode: {e}")))
    }

    /// Replace the complete rule list from rule documents
    /// (`{rules: [...]}`); validated atomically before replacing.
    pub fn set_rules(&mut self, doc: &serde_json::Value) -> Result<()> {
        let arr = doc
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| ClientError::RoutingError("rules needs a rules array".to_string()))?;
        let mut rules = Vec::with_capacity(arr.len());
        for rule_doc in arr {
            rules.push(routing::Rule::from_doc(rule_doc)?);
        }
        self.config.rules.replace_rules(rules)
    }

    /// Revalidate the current rule list (FFI `rules_reload`).
    pub fn reload_rules(&self) -> Result<()> {
        for rule in self.config.rules.rules() {
            rule.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod desktop_dns_tests {
    use super::*;

    #[test]
    fn desktop_transport_uses_pinned_ip_without_changing_sni_or_profile() {
        let mut client = Client::new(serde_json::json!({
            "server_addr": "never-resolve-after-up.invalid:8443",
            "outer_sni": "tls.example.com",
            "psk": "test-only-psk-0123456789",
        }))
        .expect("client");
        client.desktop_peer = Some("192.0.2.10:8443".parse().expect("peer"));

        let transport = client.transport_config();

        assert_eq!(transport.server_addr, "192.0.2.10:8443");
        assert_eq!(transport.outer_sni, "tls.example.com");
        assert_eq!(
            client.config.server_addr,
            "never-resolve-after-up.invalid:8443"
        );
    }
}
