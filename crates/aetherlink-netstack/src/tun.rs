//! TUN device management + bring-up safety planning (§5).
//!
//! Pure parts (snapshot persistence, rollback planning, privilege probe)
//! are implemented and tested here. Real device ioctls (TUN fd, Wintun
//! session, route/DNS application) land in the platform task; until then
//! `open` fails gracefully with a privilege error instead of panicking.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Persist `raw` so a crash mid-write can never leave a torn file behind:
/// write a sibling temp file, fsync it, then rename over the target (and
/// fsync the directory on Unix so the rename itself is durable).
///
/// This file is the crash-recovery journal: exactly the file that must
/// survive power loss, so a plain `fs::write` (truncate-then-write) was
/// the worst possible choice -- a torn write read back as corrupt JSON
/// and `force_cleanup` had nothing left to replay.
fn write_atomic(path: &Path, raw: &str) -> Result<()> {
    // Unique temp name per call (pid + sequence): two threads journaling the
    // same path must never write into one shared temp file.
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.to_path_buf();
    tmp.set_extension(format!("tmp{}-{seq}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(raw.as_bytes())?;
            f.sync_all()?;
        }
        if std::fs::rename(&tmp, path).is_err() {
            // Windows can transiently refuse replacing the destination while
            // a scanner/indexer holds it; one remove + retry keeps the save
            // alive instead of failing the whole bring-up. The synced temp
            // is already the complete new journal at this point.
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)?;
        }
        #[cfg(unix)]
        {
            if let Some(parent) = path.parent() {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(NetstackError::Io)
}

use crate::{NetstackError, Result};

/// Attempts for each step of a Wintun bring-up (friendly-name sync, `netsh`
/// enable/metric/address). The OS registers a newborn adapter asynchronously,
/// so the first attempts may fail; ten attempts with [`bringup_backoff`]
/// cover the same 5.55 s budget as the old fixed 10 × 500 ms, but the common
/// newborn-adapter case succeeds in tens of milliseconds.
pub const BRINGUP_ATTEMPTS: u32 = 10;

/// Fixed GUID for the AetherLink Wintun adapter (UUIDv4).
///
/// Generated once as `07d1ebc5-ab49-47f2-97b5-3558c9803b31`. Windows keys the
/// network profile by adapter GUID, so a fresh random GUID on every `up` piled
/// up "Network 2, 3, …" profiles. Never change this value: a new GUID starts
/// the pile again.
pub const AETHER_ADAPTER_GUID: u128 = 0x07d1_ebc5_ab49_47f2_97b5_3558_c980_3b31;

/// Attempts to create the adapter with [`AETHER_ADAPTER_GUID`] before falling
/// back to a random GUID (the old behavior). Only `create_adapter` (Windows)
/// uses it; gated so Linux/Android builds do not trip `dead_code`.
#[cfg(windows)]
const GUID_CREATE_ATTEMPTS: u32 = 3;

/// Delay before the next bring-up attempt: `50, 100, 200, 400, 800, 1000…` ms.
///
/// Only the gaps between attempts are returned (attempt `0` is the first
/// retry); callers must not sleep after the last attempt. The nine gaps sum to
/// 5.55 s, no less than the previous fixed 500 ms schedule.
#[must_use]
pub fn bringup_backoff(attempt: u32) -> std::time::Duration {
    const SCHEDULE_MS: [u64; 9] = [50, 100, 200, 400, 800, 1000, 1000, 1000, 1000];
    let ms = SCHEDULE_MS
        .get(attempt as usize)
        .copied()
        .unwrap_or_else(|| SCHEDULE_MS[SCHEDULE_MS.len() - 1]);
    std::time::Duration::from_millis(ms)
}

/// One routing table entry worth snapshotting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// Destination (`default` or `ip[/prefix]`).
    pub dest: String,
    /// Gateway (`via`).
    pub via: String,
}

/// Pre-`up` network state: routes + DNS. Persisted to the state file so
/// `force_cleanup` can restore after a crash or reboot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Routing table entries to restore.
    pub routes: Vec<Route>,
    /// System DNS servers to restore.
    pub dns_servers: Vec<String>,
    /// Whether the captured DNS list came from DHCP (Windows `netsh`
    /// source probe). State files written before this field existed load
    /// as `false` — the old behaviour: restore the recorded list as-is.
    #[serde(default)]
    pub dns_via_dhcp: bool,
}

impl Snapshot {
    /// Persist to the state file (pretty JSON, atomically: see
    /// [`write_atomic`]).
    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| NetstackError::TunError(format!("snapshot encode: {e}")))?;
        write_atomic(path, &raw)
    }

    /// Load a persisted snapshot.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).map_err(NetstackError::Io)?;
        serde_json::from_slice(&raw)
            .map_err(|e| NetstackError::TunError(format!("snapshot decode: {e}")))
    }
}

/// One applied bring-up change (appended in application order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppliedChange {
    /// Persistent Windows firewall rule blocking outbound IPv6.
    Ipv6Block,
    /// TUN device created.
    TunUp(String),
    /// Server-IP pin route via physical gateway.
    PinnedRoute(String),
    /// Custom direct rule route (`ip`, `base/prefix` or `lo-hi` display).
    DirectRoute(String),
    /// Default route redirected into TUN.
    DefaultViaTun,
    /// System DNS overridden (previous servers carried for restore).
    DnsOverride(Vec<String>),
    /// WiFi hotspot started (Linux). Journaled last so rollback stops it
    /// first, while the TUN its NAT points into still exists.
    HotspotUp,
}

/// One restore step (executed in plan order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOp {
    /// Remove the AetherLink IPv6 firewall rule.
    RemoveIpv6Block,
    /// Remove default-via-TUN route.
    RemoveDefaultViaTun,
    /// Remove server-IP pin route.
    RemovePinnedRoute(String),
    /// Destroy TUN device.
    TunDown(String),
    /// Restore previous DNS servers.
    RestoreDns(Vec<String>),
    /// Stop the WiFi hotspot and remove its NAT/forwarding rules.
    StopHotspot,
}

/// Plan rollback: strict reverse of application order so DNS/routes come
/// back in a safe sequence (default route first, device last).
#[must_use]
pub fn rollback_plan(log: &[AppliedChange]) -> Vec<RestoreOp> {
    log.iter()
        .rev()
        .map(|change| match change {
            AppliedChange::Ipv6Block => RestoreOp::RemoveIpv6Block,
            AppliedChange::TunUp(name) => RestoreOp::TunDown(name.clone()),
            AppliedChange::PinnedRoute(ip) => RestoreOp::RemovePinnedRoute(ip.clone()),
            AppliedChange::DirectRoute(dest) => RestoreOp::RemovePinnedRoute(dest.clone()),
            AppliedChange::DefaultViaTun => RestoreOp::RemoveDefaultViaTun,
            AppliedChange::DnsOverride(servers) => RestoreOp::RestoreDns(servers.clone()),
            AppliedChange::HotspotUp => RestoreOp::StopHotspot,
        })
        .collect()
}

/// Previous default gateway from a snapshot, if one was captured.
///
/// Shared by bring-up (pin/direct routes go via it) and rollback (pin and
/// direct removals need the same gateway back).
#[must_use]
pub fn previous_gateway(snap: &Snapshot) -> Option<std::net::Ipv4Addr> {
    snap.routes
        .iter()
        .find(|r| r.dest == "default")
        .and_then(|r| r.via.parse().ok())
}

/// Crash-recovery state: pre-up snapshot plus the applied-change log.
///
/// `down`/`force_cleanup` replay `rollback_plan(applied)` so recovery works
/// even when the applying process is gone (only the file survives).
/// `dns_iface` is the physical interface DNS was forced on: a fresh
/// `cleanup` cannot re-derive it (the default route may point elsewhere by
/// then, e.g. another VPN came up), so it is persisted, not re-looked-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpState {
    /// Network state before `up`.
    pub snapshot: Snapshot,
    /// Mutations applied, in order (empty prefix = nothing applied yet).
    pub applied: Vec<AppliedChange>,
    /// Physical interface whose DNS was overridden.
    pub dns_iface: String,
    /// TUN adapter Win32 ifIndex at `up` time (egress binding for deletes
    /// after a crash, when no live handle exists).
    pub tun_ifindex: Option<u32>,
}

impl UpState {
    /// Persist to the state file (pretty JSON, atomically: see
    /// [`write_atomic`]).
    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| NetstackError::TunError(format!("state encode: {e}")))?;
        write_atomic(path, &raw)
    }

    /// Load persisted state.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).map_err(NetstackError::Io)?;
        serde_json::from_slice(&raw)
            .map_err(|e| NetstackError::TunError(format!("state decode: {e}")))
    }
}

/// Packet I/O over a TUN device (W3 bridge contract).
///
/// `FakeTun` in tests implements this in memory; the real `TunInterface`
/// drives wintun on Windows (Linux ioctls land in the platform task).
/// `Send` so the handle crosses into pump threads.
pub trait TunPackets: Send {
    /// Non-blocking receive: `Ok(None)` means no packet queued.
    fn try_recv(&mut self) -> Result<Option<Vec<u8>>>;
    /// Send one raw IP packet into the device.
    fn send_packet(&mut self, pkt: &[u8]) -> Result<()>;
}

/// TUN interface handle (owns the driver session on Windows).
pub struct TunInterface {
    /// Interface name.
    pub name: String,
    /// Interface MTU.
    pub mtu: u32,
    /// Live Wintun session; `None` until the platform task wires packet I/O.
    #[cfg(windows)]
    session: Option<std::sync::Arc<wintun::Session>>,
    /// Adapter handle, retained so `delete` needs no name lookup
    /// (open-by-name is unreliable across runs; the handle is exact).
    #[cfg(windows)]
    adapter: Option<std::sync::Arc<wintun::Adapter>>,
    /// Linux: fd-backed device (`TUNSETIFF` in `open_linux`). `None` after
    /// `delete`/`park`; the interface exists exactly while this lives.
    #[cfg(target_os = "linux")]
    tun: Option<crate::android_tun::AndroidTun>,
}

impl std::fmt::Debug for TunInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunInterface")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

/// Adapter handle kept alive across sessions (`full_tunnel.reuse_adapter`).
///
/// Wintun removes an adapter when the handle that created it closes, so
/// skipping `delete` on a dropped `TunInterface` is not enough: the handle
/// itself must stay open. Parking it lets the next `up` start a session and
/// skip create + friendly-name sync; `remove` closes it for real.
pub struct ReusableAdapter {
    name: String,
    mtu: u32,
    #[cfg(windows)]
    adapter: std::sync::Arc<wintun::Adapter>,
    /// Linux: the live `/dev/net/tun` descriptor. Holding it keeps the
    /// interface installed, which is exactly what "park" means on Windows.
    #[cfg(target_os = "linux")]
    tun: Option<crate::android_tun::AndroidTun>,
}

impl std::fmt::Debug for ReusableAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReusableAdapter")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

impl ReusableAdapter {
    /// Name of the parked adapter.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Start a new session on the parked adapter (no create, no rename).
    pub fn resume(self) -> Result<TunInterface> {
        #[cfg(windows)]
        {
            let session = self
                .adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| {
                    NetstackError::TunError(format!(
                        "wintun reuse session failed (Administrator?): {e}"
                    ))
                })?;
            crate::debug_log(&format!("wintun reused parked adapter '{}'", self.name));
            Ok(TunInterface {
                name: self.name,
                mtu: self.mtu,
                session: Some(std::sync::Arc::new(session)),
                adapter: Some(self.adapter),
            })
        }
        #[cfg(target_os = "linux")]
        {
            let tun = self.tun.ok_or_else(|| {
                NetstackError::TunError(format!("tun resume '{}': no device held", self.name))
            })?;
            crate::debug_log(&format!("tun resumed parked '{}'", self.name));
            Ok(TunInterface {
                name: self.name,
                mtu: self.mtu,
                tun: Some(tun),
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }

    /// Close the adapter, removing it from the host (idempotent by nature:
    /// a handle that is already gone simply drops).
    pub fn remove(self) -> Result<()> {
        #[cfg(windows)]
        {
            let name = self.name.clone();
            match std::sync::Arc::try_unwrap(self.adapter) {
                Ok(adapter) => adapter
                    .delete()
                    .map_err(|e| NetstackError::TunError(format!("wintun delete '{name}': {e}"))),
                Err(_) => Err(NetstackError::TunError(format!(
                    "wintun delete '{name}': handle still shared"
                ))),
            }
        }
        #[cfg(target_os = "linux")]
        {
            // Dropping the parked handle closes the descriptor; without
            // IFF_PERSIST the kernel removes the interface with it.
            crate::debug_log(&format!("tun parked '{}' removed", self.name));
            Ok(())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }
}

// wintun::Session must cross into the pump thread later; prove it now.
#[cfg(windows)]
fn _assert_session_send(session: wintun::Session) -> impl Send {
    session
}

/// TUN creation parameters, validated before any privilege is touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    /// Interface name (`aether0`; ≤15 bytes, Linux IFNAMSIZ).
    pub name: String,
    /// MTU, 1280..=9000.
    pub mtu: u32,
}

impl TunConfig {
    /// Validate name + MTU without touching the OS.
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 15 {
            return Err(NetstackError::TunError(format!(
                "bad tun name {:?} (1..=15 bytes)",
                self.name
            )));
        }
        if !(1280..=9000).contains(&self.mtu) {
            return Err(NetstackError::TunError(format!(
                "bad mtu {} (1280..=9000)",
                self.mtu
            )));
        }
        Ok(())
    }
}

impl TunInterface {
    /// Open a TUN device. Requires root/CAP_NET_ADMIN (Linux) or admin +
    /// `wintun.dll` (Windows); without them returns a privilege error.
    ///
    /// Real ioctls (`/dev/net/tun` TUNSETIFF, Wintun adapter + session)
    /// land in the platform task, which also gets to run them; until then
    /// this validates first and fails gracefully instead of panicking.
    pub fn open(name: &str) -> Result<Self> {
        Self::open_with(&TunConfig {
            name: name.to_string(),
            mtu: crate::DEFAULT_MTU as u32,
        })
    }

    /// Open with explicit parameters (validated, then driver attempt).
    pub fn open_with(config: &TunConfig) -> Result<Self> {
        config.validate()?;
        #[cfg(windows)]
        return Self::open_windows(config);
        #[cfg(target_os = "linux")]
        return Self::open_linux(config);
        #[cfg(not(any(windows, target_os = "linux")))]
        return Err(NetstackError::TunError(
            "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task".to_string(),
        ));
    }

    /// Linux open: `/dev/net/tun` + `TUNSETIFF` (`IFF_TUN | IFF_NO_PI`),
    /// handing the descriptor to the shared fd packet path. Needs
    /// CAP_NET_ADMIN; both failure modes name the missing privilege so the
    /// unprivileged-probe contract stays honest.
    #[cfg(target_os = "linux")]
    fn open_linux(config: &TunConfig) -> Result<Self> {
        use std::os::fd::{AsRawFd, IntoRawFd};
        use std::os::unix::fs::OpenOptionsExt as _;

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .map_err(|e| {
                NetstackError::TunError(format!(
                    "open /dev/net/tun (need root/CAP_NET_ADMIN privilege): {e}"
                ))
            })?;
        // Zeroed `ifreq`: name into `ifr_name`, flags into the union slot.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, byte) in ifr.ifr_name.iter_mut().zip(config.name.as_bytes()) {
            *slot = *byte as libc::c_char;
        }
        // The union member is `ifru_flags` in `libc` (the C macro form is
        // `ifr_flags`); writing `ifr_flags` here does not compile.
        ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut ifr) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(NetstackError::TunError(format!(
                "TUNSETIFF {} (need root/CAP_NET_ADMIN privilege): {err}",
                config.name
            )));
        }
        let tun = unsafe {
            crate::android_tun::AndroidTun::attach(file.into_raw_fd(), config.mtu as usize)
        }
        .map_err(|e| NetstackError::TunError(format!("tun attach {}: {e}", config.name)))?;
        crate::debug_log(&format!("tun '{}' opened (/dev/net/tun)", config.name));
        Ok(Self {
            name: config.name.clone(),
            mtu: config.mtu,
            tun: Some(tun),
        })
    }

    /// Windows open: load wintun.dll (next to the exe, then CWD), open or
    /// create the adapter (needs Administrator), start a ring session.
    #[cfg(windows)]
    fn open_windows(config: &TunConfig) -> Result<Self> {
        let wintun_started = std::time::Instant::now();
        let lib = Self::load_wintun()?;
        crate::timing("wintun_load", wintun_started);
        crate::debug_log(&format!("wintun loaded for '{}'", config.name));
        let open_started = std::time::Instant::now();
        let mut created = false;
        let adapter = match wintun::Adapter::open(&lib, &config.name) {
            Ok(adapter) => {
                crate::debug_log(&format!("wintun open existing '{}'", config.name));
                adapter
            }
            Err(e) => {
                crate::debug_log(&format!(
                    "wintun open '{}' missed ({e}), creating",
                    config.name
                ));
                created = true;
                create_adapter(&lib, &config.name)?
            }
        };
        crate::timing(
            &format!("wintun_open_or_create(created={created})"),
            open_started,
        );
        // Wintun keeps an internal name ("aether0") apart from the Friendly
        // Name `netsh` addresses ("Local Area Connection N" by default).
        // Align them so `netsh interface ip set address` finds the device;
        // the OS registers renames asynchronously, hence retries.
        let mut last_err = String::new();
        let mut named = false;
        let mut rename_retries = 0u32;
        let rename_started = std::time::Instant::now();
        for attempt in 0..BRINGUP_ATTEMPTS {
            match adapter.get_name() {
                Ok(current) if current == config.name => {
                    crate::debug_log(&format!(
                        "wintun friendly name already '{}' (attempt {attempt})",
                        config.name
                    ));
                    rename_retries = attempt;
                    named = true;
                    break;
                }
                Ok(current) => {
                    crate::debug_log(&format!(
                        "wintun friendly name is '{current}', renaming to '{}' (attempt {attempt})",
                        config.name
                    ));
                    match adapter.set_name(&config.name) {
                        Ok(()) => {
                            rename_retries = attempt;
                            named = true;
                            break;
                        }
                        Err(e) => {
                            last_err = format!("rename: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("get_name: {e}");
                }
            }
            // Sleep only before the next attempt, never after the last.
            if attempt + 1 < BRINGUP_ATTEMPTS {
                std::thread::sleep(bringup_backoff(attempt));
            }
        }
        if !named {
            return Err(NetstackError::TunError(format!(
                "wintun adapter '{}' friendly-name sync failed: {last_err}",
                config.name
            )));
        }
        crate::timing(
            &format!("wintun_rename(retries={rename_retries})"),
            rename_started,
        );
        let session = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| {
                NetstackError::TunError(format!("wintun session failed (Administrator?): {e}"))
            })?;
        Ok(Self {
            name: config.name.clone(),
            mtu: config.mtu,
            session: Some(std::sync::Arc::new(session)),
            adapter: Some(adapter),
        })
    }
}

/// Create the adapter with [`AETHER_ADAPTER_GUID`], retrying the short window
/// where the previous device is still being deleted, then fall back to a
/// random GUID (old behavior) with a log instead of failing the connect.
#[cfg(windows)]
fn create_adapter(lib: &wintun::Wintun, name: &str) -> Result<std::sync::Arc<wintun::Adapter>> {
    let mut last_err = String::new();
    for attempt in 0..GUID_CREATE_ATTEMPTS {
        match wintun::Adapter::create(lib, name, "AetherLink", Some(AETHER_ADAPTER_GUID)) {
            Ok(adapter) => {
                crate::debug_log(&format!("wintun created '{name}' with the fixed GUID"));
                return Ok(adapter);
            }
            Err(e) => {
                last_err = format!("{e}");
                crate::debug_log(&format!(
                    "wintun fixed-GUID create '{name}' attempt {attempt} failed: {last_err}"
                ));
                if attempt + 1 < GUID_CREATE_ATTEMPTS {
                    std::thread::sleep(bringup_backoff(attempt));
                }
            }
        }
    }
    crate::debug_log(&format!(
        "wintun fixed GUID failed ({last_err}), falling back to a random GUID"
    ));
    wintun::Adapter::create(lib, name, "AetherLink", None).map_err(|e| {
        NetstackError::TunError(format!(
            "wintun adapter '{name}' needs Administrator rights: {e}"
        ))
    })
}

impl TunInterface {
    /// Name of the live interface (`dev {name}` targets on Linux).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Win32 interface index of the held adapter (for `route ... if N`
    /// egress binding: Windows otherwise pins TUN-gatewayed routes to the
    /// physical NIC and traffic bypasses the tunnel — seen live).
    pub fn adapter_index(&self) -> Result<u32> {
        #[cfg(windows)]
        {
            self.adapter
                .as_ref()
                .ok_or_else(|| NetstackError::TunError("no adapter held".to_string()))?
                .get_adapter_index()
                .map_err(|e| NetstackError::TunError(format!("adapter index: {e}")))
        }
        #[cfg(target_os = "linux")]
        {
            let c_name = std::ffi::CString::new(self.name.as_str())
                .map_err(|e| NetstackError::TunError(format!("iface name: {e}")))?;
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if idx == 0 {
                let err = std::io::Error::last_os_error();
                Err(NetstackError::TunError(format!(
                    "if_nametoindex {}: {err}",
                    self.name
                )))
            } else {
                Ok(idx)
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }

    /// End the session but keep the adapter installed for the next `up`
    /// (`full_tunnel.reuse_adapter`).
    ///
    /// Returns the parked handle; drop it to close the adapter, or call
    /// [`ReusableAdapter::remove`] to delete it explicitly.
    pub fn park(self) -> Result<ReusableAdapter> {
        #[cfg(windows)]
        {
            // Rebind as mutable here, not in the signature: on non-Windows
            // targets `self` is never mutated and `mut self` trips
            // `unused_mut` (a hard error under `clippy -D warnings`).
            let mut this = self;
            let adapter = this.adapter.take().ok_or_else(|| {
                NetstackError::TunError(format!("wintun park '{}': no adapter held", this.name))
            })?;
            // Ends the ring session (device goes dark); the adapter stays.
            this.session = None;
            crate::debug_log(&format!("wintun parked adapter '{}' for reuse", this.name));
            Ok(ReusableAdapter {
                name: this.name.clone(),
                mtu: this.mtu,
                adapter,
            })
        }
        #[cfg(target_os = "linux")]
        {
            // Same rebind as the Windows arm: keep `mut` off the signature so
            // targets without a mutating arm do not trip `unused_mut`.
            // Keeping the descriptor open keeps the interface installed; the
            // session simply moves into the parked handle.
            let mut this = self;
            let tun = this.tun.take().ok_or_else(|| {
                NetstackError::TunError(format!("tun park '{}': no device held", this.name))
            })?;
            crate::debug_log(&format!("tun parked '{}' (fd kept open)", this.name));
            Ok(ReusableAdapter {
                name: this.name.clone(),
                mtu: this.mtu,
                tun: Some(tun),
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }

    /// End the session and delete the wintun adapter (no accumulation).
    ///
    /// Consumes the handle: session drops first (device goes dark), then the
    /// last adapter ref unwraps for deletion. A foreign adapter (none held)
    /// is left alone — crash recovery deletes nothing it didn't open.
    pub fn delete(self) -> Result<()> {
        #[cfg(windows)]
        {
            let name = self.name.clone();
            drop(self.session);
            match self.adapter {
                Some(a) => match std::sync::Arc::try_unwrap(a) {
                    Ok(adapter) => adapter.delete().map_err(|e| {
                        NetstackError::TunError(format!("wintun delete '{name}': {e}"))
                    }),
                    Err(_) => Err(NetstackError::TunError(format!(
                        "wintun delete '{name}': handle still shared"
                    ))),
                },
                None => Ok(()),
            }
        }
        #[cfg(target_os = "linux")]
        {
            // Dropping the fd-backed handle closes the descriptor; without
            // IFF_PERSIST the kernel removes the interface with it.
            crate::debug_log(&format!("tun '{}' device closed", self.name));
            Ok(())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }
}

impl TunPackets for TunInterface {
    fn try_recv(&mut self) -> Result<Option<Vec<u8>>> {
        #[cfg(windows)]
        {
            let sess = self
                .session
                .as_ref()
                .ok_or_else(|| NetstackError::TunError("wintun session not open".to_string()))?;
            sess.try_receive()
                .map(|opt| {
                    opt.map(|p| {
                        let b = p.bytes().to_vec();
                        if crate::debug::debug_enabled() {
                            crate::debug_log(&format!("tun: recv {}B", b.len()));
                        }
                        b
                    })
                })
                .map_err(|e| {
                    crate::debug_log(&format!("tun: recv failed: {e}"));
                    NetstackError::TunError(format!("wintun recv: {e}"))
                })
        }
        #[cfg(target_os = "linux")]
        {
            // The fd path already maps EAGAIN to `Ok(None)` and validates
            // framing, so the pump sees the same contract as on Android.
            self.tun
                .as_mut()
                .ok_or_else(|| NetstackError::TunError("tun not open".to_string()))?
                .try_recv()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }

    fn send_packet(&mut self, pkt: &[u8]) -> Result<()> {
        #[cfg(windows)]
        {
            let sess = self
                .session
                .as_ref()
                .ok_or_else(|| NetstackError::TunError("wintun session not open".to_string()))?;
            let len = u16::try_from(pkt.len()).map_err(|_| {
                NetstackError::InvalidPacket(format!("packet too large {}", pkt.len()))
            })?;
            let mut slot = sess.allocate_send_packet(len).map_err(|e| {
                crate::debug_log(&format!("tun: alloc send failed: {e}"));
                NetstackError::TunError(format!("wintun alloc send: {e}"))
            })?;
            slot.bytes_mut().copy_from_slice(pkt);
            sess.send_packet(slot);
            if crate::debug::debug_enabled() {
                crate::debug_log(&format!("tun: sent {}B", pkt.len()));
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            self.tun
                .as_mut()
                .ok_or_else(|| NetstackError::TunError("tun not open".to_string()))?
                .send_packet(pkt)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = pkt;
            let _ = self;
            Err(NetstackError::TunError(
                "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task"
                    .to_string(),
            ))
        }
    }
}

impl TunInterface {
    /// Load wintun.dll: first next to the current executable (installed
    /// layout), then by default search rules (dev CWD).
    #[cfg(windows)]
    fn load_wintun() -> Result<wintun::Wintun> {
        let mut tried = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let path = dir.join("wintun.dll");
                tried.push(path.to_string_lossy().into_owned());
                match unsafe { wintun::load_from_path(&path) } {
                    Ok(lib) => return Ok(lib),
                    Err(e) => {
                        tried.push(format!("{e}"));
                    }
                }
            }
        }
        match unsafe { wintun::load() } {
            Ok(lib) => Ok(lib),
            Err(e) => Err(NetstackError::TunError(format!(
                "wintun.dll load failed (tried {}): {e}",
                tried.join(", ")
            ))),
        }
    }
}

/// Remove the installed Wintun adapter by name (`remove-adapter`).
///
/// Idempotent: an adapter that is already gone is success, so an uninstall
/// that runs twice (or after a host crash) never fails. Requires the driver
/// and `wintun.dll`; callers may fall back to `pnputil` when this errors.
pub fn remove_adapter(name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let lib = TunInterface::load_wintun()?;
        match wintun::Adapter::open(&lib, name) {
            Ok(adapter) => {
                match std::sync::Arc::try_unwrap(adapter) {
                    Ok(adapter) => adapter.delete(),
                    Err(_) => Ok(()),
                }
                .map_err(|e| NetstackError::TunError(format!("wintun delete '{name}': {e}")))?;
                crate::debug_log(&format!("wintun removed adapter '{name}'"));
                Ok(())
            }
            Err(e) => {
                crate::debug_log(&format!("wintun adapter '{name}' already absent: {e}"));
                Ok(())
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        // Nothing persistent to remove: the interface vanishes with its
        // descriptor, which no crashed process can have left open.
        crate::debug_log(&format!("tun adapter '{name}' already absent (linux)"));
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = name;
        Err(NetstackError::TunError(
            "need root/CAP_NET_ADMIN: /dev/net/tun ioctls land in the platform task".to_string(),
        ))
    }
}
