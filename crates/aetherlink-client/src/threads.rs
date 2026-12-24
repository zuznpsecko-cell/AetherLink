//! Pump threads: TUN<->wire bridge on two background threads (Phase W4).
//!
//! `spawn_pump` takes a shared TUN handle plus a connected stream (localhost
//! TCP in tests; the same framing helpers serve a TLS stream in production).
//! TUN->wire seals with `tx`, wire->TUN opens with `rx` (session traffic
//! keys). `stop()` is idempotent and joins; the wire thread's 200ms read
//! timeout keeps it stoppable, EOF/transport errors end it fail-closed.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::BytesMut;

use aetherlink_frame::{codec::FrameHeader, FRAME_HEADER_SIZE};
use aetherlink_mux::manager::SealedFrame;
use aetherlink_netstack::tun::TunPackets;
use aetherlink_protocol::FrameType;

use crate::dns_split::DirectRouter;
use crate::lifecycle::ConnectedTunnel;
use crate::pump::DataPump;

/// Read timeout so the plain-TCP wire thread polls the stop flag instead of blocking.
const READ_TIMEOUT: Duration = Duration::from_millis(10);
/// Idle poll sleep when neither TUN nor non-blocking TLS socket made progress.
const TLS_IDLE_POLL: Duration = Duration::from_millis(1);
/// Bound for one frame body across stalls (fail closed eventually).
const BODY_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle sleep in the plain-TCP TUN->wire loop.
const TUN_IDLE: Duration = Duration::from_millis(10);
/// Absurd ciphertext length: fail closed instead of allocating.
const MAX_WIRE_BODY: usize = 65535 + 1024;
/// Write stall bound on the plain-TCP pump.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard stall bound on the non-blocking TLS socket when zero encrypted bytes
/// move across the kernel send buffer for an extended period (dead cable/path).
const TLS_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Soft upper bound on frames held in the client TLS outbox at once so `DataPump`
/// backpressure (`in_flight` / advertised TCP window) paces local sockets smoothly.
const TLS_OUTBOX_MAX: usize = 512;
/// Maximum mux bytes coalesced into a single `rustls::Writer` batch so normal
/// MTU frames pack cleanly into one 16 KiB TLS 1.3 record without splitting
/// a 24-byte `FrameHeader` across two TLS records.
const TLS_BATCH_FRAMES: usize = 32;
const TLS_BATCH_BYTES: usize = 16 * 1024;

/// The outbound batch currently owned by `TlsTxState`. It remains active until
/// both the plaintext suffix is empty and rustls has flushed its ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxBatchKind {
    Frames(usize),
    Keepalive,
}

/// Persistent outbound plaintext and the metadata of the batch it belongs to.
///
/// `buf` always contains only the unaccepted suffix. A batch is not completed
/// until that suffix is empty *and* rustls has no ciphertext left to flush;
/// this keeps frame/ACK and keepalive confirmation behind socket delivery.
struct TlsTxState {
    buf: BytesMut,
    batch: Option<TxBatchKind>,
}

impl TlsTxState {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(TLS_BATCH_BYTES + 2048),
            batch: None,
        }
    }

    fn is_active(&self) -> bool {
        self.batch.is_some()
    }

    fn plain(&self) -> &[u8] {
        &self.buf
    }

    /// Start a frame batch without removing anything from `outbox`.
    fn start_frames(&mut self, outbox: &VecDeque<SealedFrame>) {
        if self.is_active() || !self.buf.is_empty() {
            return;
        }
        let mut frames_in_batch = 0usize;
        for f in outbox.iter().take(TLS_BATCH_FRAMES) {
            let wire_len = FRAME_HEADER_SIZE + f.ciphertext.len();
            if frames_in_batch > 0 && self.buf.len() + wire_len > TLS_BATCH_BYTES {
                break;
            }
            f.header.encode(&mut self.buf);
            self.buf.extend_from_slice(&f.ciphertext);
            frames_in_batch += 1;
        }
        if frames_in_batch > 0 {
            self.batch = Some(TxBatchKind::Frames(frames_in_batch));
        }
    }

    /// Start the idle PING in the same persistent buffer as data frames.
    fn start_keepalive(&mut self) {
        if self.is_active() || !self.buf.is_empty() {
            return;
        }
        // Keepalive PING has an empty, unsealed body: generation is not a
        // nonce input here, 0 is correct.
        FrameHeader {
            length: 16,
            frame_type: FrameType::Ping,
            flags: 0,
            stream_id: 0,
            sequence: 0,
            generation: 0,
        }
        .encode(&mut self.buf);
        self.buf.extend_from_slice(&[0u8; 16]);
        self.batch = Some(TxBatchKind::Keepalive);
    }

    /// Drop exactly the accepted prefix, retaining the unaccepted suffix.
    fn consume(&mut self, accepted: usize) -> std::io::Result<()> {
        if accepted > self.buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "TLS writer accepted too many bytes",
            ));
        }
        let _ = self.buf.split_to(accepted);
        Ok(())
    }

    /// Complete a batch only after both plaintext and socket writes drained.
    fn finish_if_drained(&mut self, socket_drained: bool) -> Option<TxBatchKind> {
        if socket_drained && self.buf.is_empty() {
            self.batch.take()
        } else {
            None
        }
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.batch = None;
    }
}

/// Default idle mux `PING` interval (`client.keepalive_s` overrides it).
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(15);
/// Keepalive intervals a PING may stay unanswered (no byte at all from the
/// server) before the transport is declared dead.
pub const KEEPALIVE_MISSES: u32 = 3;

/// Config-derived tunables of the TLS pump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsPumpOptions {
    /// Frame padding multiple (`client.pad_multiple`).
    pub pad: usize,
    /// Idle PING interval (`client.keepalive_s`).
    pub keepalive: Duration,
}

impl TlsPumpOptions {
    /// `pad` with the default keepalive.
    #[must_use]
    pub fn new(pad: usize) -> Self {
        Self {
            pad,
            keepalive: DEFAULT_KEEPALIVE,
        }
    }

    /// Padding and keepalive from a validated client config.
    #[must_use]
    pub fn from_config(config: &crate::config::ClientConfig) -> Self {
        Self {
            pad: config.pad_multiple,
            // `parse` rejects 0; a hand-built config must not turn the idle
            // PING into a busy loop either.
            keepalive: Duration::from_secs(config.keepalive_s.max(1)),
        }
    }

    /// Silence after an unanswered PING that ends the transport.
    #[must_use]
    pub fn dead_after(&self) -> Duration {
        self.keepalive.saturating_mul(KEEPALIVE_MISSES)
    }
}

/// `reconnect` type for a TLS pump that never re-dials.
pub type NoReconnect = fn() -> crate::Result<ConnectedTunnel>;

/// Dead-peer bookkeeping for the TLS pump.
///
/// Only armed once the server has echoed a PING: servers that predate the
/// echo never answer, and timing them out would drop every idle session.
/// Any byte from the server proves it alive; the clock starts at the first
/// PING sent since then.
#[derive(Debug, Default)]
struct PeerLiveness {
    echoes_ping: bool,
    unanswered_since: Option<Instant>,
}

impl PeerLiveness {
    /// A keepalive PING left in full.
    fn ping_sent(&mut self, now: Instant) {
        self.unanswered_since.get_or_insert(now);
    }

    /// Bytes arrived from the server.
    fn heard_from_peer(&mut self) {
        self.unanswered_since = None;
    }

    /// A PING came back: the server echoes, so silence now means trouble.
    fn echo_seen(&mut self) {
        self.echoes_ping = true;
    }

    /// `Some(silence)` once an echoing server stayed silent past `dead_after`.
    fn dead(&self, now: Instant, dead_after: Duration) -> Option<Duration> {
        let silent = now.saturating_duration_since(self.unanswered_since?);
        (self.echoes_ping && silent >= dead_after).then_some(silent)
    }
}

/// Write one sealed frame: 24B header + ciphertext.
///
/// `io::Result` (not the crate error) so callers keep `ErrorKind`
/// (timeouts vs EOF); protocol misuse cannot happen here by construction.
pub fn write_sealed<W: Write>(
    w: &mut W,
    header: &FrameHeader,
    ciphertext: &[u8],
) -> std::io::Result<()> {
    let mut hb = BytesMut::with_capacity(FRAME_HEADER_SIZE + ciphertext.len());
    header.encode(&mut hb);
    hb.extend_from_slice(ciphertext);
    w.write_all(&hb)?;
    w.flush()
}

/// Read one sealed frame (blocking; set a read timeout to stay stoppable).
///
/// Truncated headers, undecodable headers and absurd lengths are
/// `InvalidData`: fail closed, never allocate-and-wait on attacker lengths.
pub fn read_sealed<R: Read>(r: &mut R) -> std::io::Result<(FrameHeader, Vec<u8>)> {
    use std::io::{Error, ErrorKind};
    let mut hb = [0u8; FRAME_HEADER_SIZE];
    let hdr_start = std::time::Instant::now();
    let mut hb_filled = 0usize;
    while hb_filled < FRAME_HEADER_SIZE {
        match r.read(&mut hb[hb_filled..]) {
            Ok(0) => {
                if hb_filled == 0 {
                    return Err(Error::new(ErrorKind::UnexpectedEof, "header eof"));
                }
                return Err(Error::new(ErrorKind::UnexpectedEof, "truncated header"));
            }
            Ok(n) => hb_filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                if hb_filled == 0 {
                    return Err(e);
                }
                if hdr_start.elapsed() > BODY_TOTAL_TIMEOUT {
                    return Err(Error::new(ErrorKind::TimedOut, "header stall"));
                }
            }
            Err(e) => return Err(e),
        }
    }
    let mut hbuf = BytesMut::from(&hb[..]);
    let header = FrameHeader::decode(&mut hbuf)
        .map_err(|e| Error::new(ErrorKind::InvalidData, format!("bad frame header: {e}")))?;
    if header.length as usize > MAX_WIRE_BODY {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("absurd frame length {}", header.length),
        ));
    }
    // Body: tolerate stalls past the read quantum (a 64KB body is many
    // TCP segments; any gap tripping the timeout must resume, not abort —
    // seen live: "body eof, closing" killed healthy sessions). Position is
    // tracked so resumed reads never lose bytes. Bounded: a peer dribbling
    // forever still fails closed, just later.
    let mut ct = vec![0u8; header.length as usize];
    let start = std::time::Instant::now();
    let mut filled = 0;
    while filled < ct.len() {
        match r.read(&mut ct[filled..]) {
            Ok(0) => {
                return Err(Error::new(ErrorKind::UnexpectedEof, "body eof"));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                if start.elapsed() > BODY_TOTAL_TIMEOUT {
                    return Err(Error::new(ErrorKind::TimedOut, "body stall"));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok((header, ct))
}

/// Running pump: flip the flag + join (idempotent, also on drop).
pub struct PumpHandle {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// Second handle to the active wire socket, used only to unblock threads
    /// on `stop()` (updated across transparent TLS auto-reconnects).
    sock: Arc<Mutex<Option<TcpStream>>>,
    /// Non-secret diagnostic recorded when a pump thread exits on its own.
    exit_reason: Arc<Mutex<Option<String>>>,
}

impl PumpHandle {
    /// Signal stop and join all threads; safe to call twice.
    pub fn stop(&mut self) {
        aetherlink_netstack::debug_log("pump: stop requested");
        self.stop.store(true, Ordering::SeqCst);
        // Shut the socket first: a thread parked in a read/write on a dead
        // peer wakes up with an error instead of holding the join hostage.
        if let Ok(mut guard) = self.sock.lock() {
            if let Some(sock) = guard.take() {
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        }
        while let Some(h) = self.threads.pop() {
            let _ = h.join();
        }
        aetherlink_netstack::debug_log("pump: stopped");
    }

    /// True while every pump thread is still running. A finished thread
    /// means the wire or TUN side ended: the session is dead even though
    /// routes/DNS are still applied, so callers must tear it down.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        !self.threads.is_empty() && self.threads.iter().all(|h| !h.is_finished())
    }

    /// Non-secret diagnostic explaining why the pump exited, if known.
    #[must_use]
    pub fn exit_reason(&self) -> Option<String> {
        self.exit_reason.lock().ok().and_then(|g| g.clone())
    }
}

impl Drop for PumpHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawn TUN->wire and wire->TUN threads over `stream`.
///
/// The stream needs a read timeout (set here); `tun` is shared behind its
/// mutex with the caller. Tampered wire frames are dropped without killing
/// the loop; transport EOF/errors end the wire thread fail-closed.
pub fn spawn_pump<T>(
    tun: Arc<Mutex<T>>,
    stream: TcpStream,
    tx: [u8; 32],
    rx: [u8; 32],
    pad: usize,
) -> std::io::Result<PumpHandle>
where
    T: TunPackets + Send + 'static,
{
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let read_side = stream.try_clone()?;
    let shutdown_side = stream.try_clone()?;
    let mut write_side = stream;
    let stop = Arc::new(AtomicBool::new(false));
    let pump = Arc::new(Mutex::new(DataPump::new_split(tx, rx, pad)));
    aetherlink_netstack::debug_log(&format!("pump: spawned (pad {pad})"));

    // TUN -> wire: drain TUN, seal, write.
    let (stop_tun, pump_tun, tun_tun) = (Arc::clone(&stop), Arc::clone(&pump), Arc::clone(&tun));
    let tun_thread = std::thread::spawn(move || {
        while !stop_tun.load(Ordering::SeqCst) {
            // `None` = lock poisoned (fatal); `Some(Err(..))` = one bad
            // packet, which must never end the session.
            let frames = (|| {
                let mut tun_guard = tun_tun.lock().ok()?;
                let mut pump_guard = pump_tun.lock().ok()?;
                Some(pump_guard.poll_once(&mut *tun_guard))
            })();
            match frames {
                Some(Err(e)) => {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: tun drain error: {e}, continuing"
                    ));
                    std::thread::sleep(TUN_IDLE);
                }
                Some(Ok(fs)) => {
                    if !fs.is_empty() {
                        aetherlink_netstack::debug_log(&format!(
                            "pump: tun->wire {} frame(s)",
                            fs.len()
                        ));
                    }
                    let mut ok = true;
                    for f in &fs {
                        if write_sealed(&mut write_side, &f.header, &f.ciphertext).is_err() {
                            aetherlink_netstack::debug_log(
                                "pump: wire write failed, tun thread ends",
                            );
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                    // These frames are gone: free the upload buffer and
                    // confirm them to the app (never confirm earlier — see
                    // DataPump::flush_acks).
                    {
                        let mut pump_guard = pump_tun.lock().ok();
                        let mut tun_guard = tun_tun.lock().ok();
                        if let (Some(p), Some(t)) =
                            (pump_guard.as_deref_mut(), tun_guard.as_deref_mut())
                        {
                            p.frames_written(fs.len());
                            p.flush_acks(t);
                        }
                    }
                    if fs.is_empty() {
                        std::thread::sleep(TUN_IDLE);
                    }
                }
                None => {
                    aetherlink_netstack::debug_log("pump: lock failed, tun thread ends");
                    break;
                }
            }
        }
        aetherlink_netstack::debug_log("pump: tun thread joined");
    });

    // Wire -> TUN: read, open, inject; timeouts just re-poll the stop flag.
    let (stop_wire, pump_wire, tun_wire) = (Arc::clone(&stop), Arc::clone(&pump), tun);
    let wire_thread = std::thread::spawn(move || {
        let mut reader = read_side;
        loop {
            if stop_wire.load(Ordering::SeqCst) {
                break;
            }
            match read_sealed(&mut reader) {
                Ok((header, ct)) => {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: wire {:?} id={} len={}",
                        header.frame_type, header.stream_id, header.length
                    ));
                    let injected = (|| {
                        let mut tun_guard = tun_wire.lock().ok()?;
                        let mut pump_guard = pump_wire.lock().ok()?;
                        Some(pump_guard.receive_mux(&header, &ct, &mut *tun_guard))
                    })();
                    match injected {
                        Some(Ok(())) => aetherlink_netstack::debug_log("pump: wire->tun injected"),
                        // Tamper/unknown id dropped, loop lives.
                        Some(Err(e)) => aetherlink_netstack::debug_log(&format!(
                            "pump: wire frame dropped: {e}"
                        )),
                        None => {
                            aetherlink_netstack::debug_log("pump: lock failed, wire thread ends");
                            break; // lock poisoned: fail closed
                        }
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(e) => {
                    aetherlink_netstack::debug_log(&format!("pump: wire read failed ({e}), ends"));
                    break;
                }
            }
        }
        aetherlink_netstack::debug_log("pump: wire thread joined");
    });

    Ok(PumpHandle {
        stop,
        threads: vec![tun_thread, wire_thread],
        sock: Arc::new(Mutex::new(Some(shutdown_side))),
        exit_reason: Arc::new(Mutex::new(None)),
    })
}

/// Push queued TLS records from `stream.conn` out to the non-blocking socket.
///
/// `WouldBlock`/`TimedOut` on a temporarily full kernel send buffer is normal
/// during upload bursts and NEVER kills the session unless zero bytes move for
/// longer than `TLS_WRITE_STALL_TIMEOUT`.
fn flush_tls_writes(
    stream: &mut aetherlink_core::tls::ClientTlsStream,
    stalled_since: &mut Option<Instant>,
) -> std::io::Result<usize> {
    use std::io::{Error, ErrorKind};
    let mut written = 0usize;
    while stream.conn.wants_write() {
        match stream.conn.write_tls(&mut stream.sock) {
            Ok(0) => {
                return Err(Error::new(ErrorKind::WriteZero, "tls socket write zero"));
            }
            Ok(n) => {
                written += n;
                *stalled_since = None;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                let since = *stalled_since.get_or_insert_with(Instant::now);
                if since.elapsed() > TLS_WRITE_STALL_TIMEOUT {
                    return Err(Error::new(ErrorKind::TimedOut, "tls write stalled"));
                }
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if !stream.conn.wants_write() {
        *stalled_since = None;
    }
    Ok(written)
}

/// Write as much of `plain` as possible into the rustls plaintext buffer.
///
/// A short result is normal when the socket or rustls's 256 KiB buffer is
/// full. The caller must retain the unaccepted suffix and retry it; rebuilding
/// the original frame or batch would duplicate the accepted prefix. The final
/// socket flush is deliberately left to the caller so a batch is confirmed
/// only after its ciphertext has actually reached the socket.
fn write_tls_prefix(
    stream: &mut aetherlink_core::tls::ClientTlsStream,
    plain: &[u8],
    stalled_since: &mut Option<Instant>,
) -> std::io::Result<usize> {
    use std::io::ErrorKind;
    let mut written = 0usize;
    while written < plain.len() {
        flush_tls_writes(stream, stalled_since)?;
        if stream.conn.wants_write() {
            return Ok(written);
        }
        match stream.conn.writer().write(&plain[written..]) {
            Ok(0) => {
                // rustls reports a full internal buffer with `Ok(0)`, rather
                // than `WouldBlock`. Keep the unaccepted suffix and retry on
                // the next pump turn instead of killing an otherwise healthy
                // session. The caller consumes only the prefix accepted above.
                return Ok(written);
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                // Flush once, then yield. The persistent caller buffer will
                // retry the same suffix on the next turn; this also prevents
                // a spin if rustls keeps returning WouldBlock.
                flush_tls_writes(stream, stalled_since)?;
                return Ok(written);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(written)
}

/// Spawn the non-blocking full-duplex pump inside an established TLS session.
///
/// Runs both directions non-blockingly on a single owner thread:
/// - Upload frames are pulled from TUN without holding `tun.lock()` across
///   socket syscalls, coalesced into full TLS 1.3 records, and only confirmed
///   (`frames_written` + `flush_acks`) as ciphertext actually enters the socket.
/// - Download TLS records are drained continuously even when the upload socket
///   send buffer is full (`WouldBlock`), decoding multiple frames per turn from
///   a persistent `BytesMut` buffer without head-of-line stalls.
pub fn spawn_pump_tls<T>(
    tun: Arc<Mutex<T>>,
    tunnel: ConnectedTunnel,
    pad: usize,
) -> std::io::Result<PumpHandle>
where
    T: TunPackets + Send + 'static,
{
    spawn_pump_tls_with(tun, tunnel, TlsPumpOptions::new(pad), None::<NoReconnect>)
}

/// Spawn the non-blocking full-duplex TLS pump with optional automatic transport
/// re-dialing (`reconnect`) on unexpected outer TCP/TLS drops (`os error 10054`,
/// CGNAT timeout, middlebox reset, or transient link loss).
pub fn spawn_pump_tls_resilient<T, R>(
    tun: Arc<Mutex<T>>,
    tunnel: ConnectedTunnel,
    pad: usize,
    reconnect: Option<R>,
) -> std::io::Result<PumpHandle>
where
    T: TunPackets + Send + 'static,
    R: Fn() -> crate::Result<ConnectedTunnel> + Send + 'static,
{
    spawn_pump_tls_with(tun, tunnel, TlsPumpOptions::new(pad), reconnect)
}

/// [`spawn_pump_tls_resilient`] with every config-derived tunable
/// (production path: `TlsPumpOptions::from_config`).
///
/// Keepalive: after `opts.keepalive` without upload frames the pump sends a
/// PING; once the server has shown it echoes PINGs, `opts.dead_after()` of
/// total silence after one ends the transport ("keepalive timeout"), which
/// triggers the transparent reconnect when `reconnect` is set.
pub fn spawn_pump_tls_with<T, R>(
    tun: Arc<Mutex<T>>,
    tunnel: ConnectedTunnel,
    opts: TlsPumpOptions,
    reconnect: Option<R>,
) -> std::io::Result<PumpHandle>
where
    T: TunPackets + Send + 'static,
    R: Fn() -> crate::Result<ConnectedTunnel> + Send + 'static,
{
    spawn_pump_tls_with_router(tun, tunnel, opts, reconnect, None)
}

/// [`spawn_pump_tls_with`] plus a lazy DNS split for domain rules / RU preset.
///
/// The router observes DNS answers inside the pump; it survives transparent
/// transport reconnects and keeps its route/name caches for the whole session.
pub fn spawn_pump_tls_with_router<T, R>(
    tun: Arc<Mutex<T>>,
    tunnel: ConnectedTunnel,
    opts: TlsPumpOptions,
    reconnect: Option<R>,
    router: Option<Arc<DirectRouter>>,
) -> std::io::Result<PumpHandle>
where
    T: TunPackets + Send + 'static,
    R: Fn() -> crate::Result<ConnectedTunnel> + Send + 'static,
{
    use std::io::ErrorKind;

    let TlsPumpOptions { pad, keepalive } = opts;
    let dead_after = opts.dead_after();

    let ConnectedTunnel { mut stream, sess } = tunnel;
    let _ = stream.sock.set_nodelay(true);
    let _ = stream.sock.set_read_timeout(None);
    let _ = stream.sock.set_write_timeout(None);
    let shutdown_side = stream.sock.try_clone()?;
    stream.sock.set_nonblocking(true)?;

    let sock_slot = Arc::new(Mutex::new(Some(shutdown_side)));
    let sock_loop = Arc::clone(&sock_slot);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let exit_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let exit_loop = Arc::clone(&exit_reason);
    aetherlink_netstack::debug_log("pump: tls nonblocking thread spawned");
    let thread = std::thread::spawn(move || {
        const RECONNECT_BACKOFF_MS: [u64; 8] = [50, 150, 300, 600, 1000, 1500, 2000, 2500];

        let record_exit = |reason: String| {
            aetherlink_netstack::debug_log(&format!("pump: tls exit: {reason}"));
            if let Ok(mut g) = exit_loop.lock() {
                if g.is_none() {
                    *g = Some(reason);
                }
            }
        };

        let mut pump = DataPump::with_mux_router(
            sess.mux,
            *sess.keys.tx_key(),
            *sess.keys.rx_key(),
            pad,
            router,
        );
        let mut outbox: VecDeque<SealedFrame> = VecDeque::with_capacity(TLS_OUTBOX_MAX);
        let mut tx_state = TlsTxState::new();
        let mut rx_buf = BytesMut::with_capacity(65536);
        let mut write_stalled_since: Option<Instant> = None;
        let mut rx_partial_since: Option<Instant> = None;
        let mut last_tx = Instant::now();
        let mut liveness = PeerLiveness::default();

        // Drain any post-handshake plaintext bytes buffered alongside ServerAuthOk.
        if let Ok(state) = stream.conn.process_new_packets() {
            let avail = state.plaintext_bytes_to_read();
            if avail > 0 {
                let start = rx_buf.len();
                rx_buf.resize(start + avail, 0);
                let _ = stream.conn.reader().read_exact(&mut rx_buf[start..]);
            }
        }

        'session: loop {
            let drop_reason: String = 'pump: loop {
                if stop_loop.load(Ordering::SeqCst) {
                    break 'session;
                }
                let mut progressed = false;

                // 1. Drain any pending encrypted TLS bytes into the OS TCP socket.
                match flush_tls_writes(&mut stream, &mut write_stalled_since) {
                    Ok(n) => {
                        if n > 0 {
                            progressed = true;
                        }
                    }
                    Err(e) => {
                        break 'pump format!("tls socket write failed: {e}");
                    }
                }

                // 2. Always drain inbound TUN packets into `outbox` and flush
                //    immediate `RCV.NXT + RCV.WND` ACKs so local `tcpip.sys` streams
                //    pace smoothly on window updates without false 10ms RTO livelocks
                //    and interactive flows are never head-of-line blocked in Wintun.
                match tun.lock() {
                    Ok(mut guard) => match pump.poll_once(&mut *guard) {
                        Ok(frames) => {
                            if !frames.is_empty() {
                                progressed = true;
                                if aetherlink_netstack::debug::debug_enabled() {
                                    aetherlink_netstack::debug_log(&format!(
                                        "pump: tls tun->outbox {} frame(s)",
                                        frames.len()
                                    ));
                                }
                                outbox.extend(frames);
                            }
                            pump.flush_acks(&mut *guard);
                        }
                        Err(e) => {
                            aetherlink_netstack::debug_log(&format!(
                                "pump: tls tun drain error: {e}, continuing"
                            ));
                            pump.flush_acks(&mut *guard);
                        }
                    },
                    Err(_) => {
                        record_exit("tun mutex poisoned".to_string());
                        break 'session;
                    }
                }

                // 3. Build and write one outbound batch at a time. `tx_state`
                //    always owns only the unaccepted suffix of that batch;
                //    frames stay in `outbox` until their complete ciphertext
                //    has been flushed to the socket. This is what makes a
                //    WouldBlock in the middle of a frame safe to retry.
                if !tx_state.is_active() && !stream.conn.wants_write() {
                    if !outbox.is_empty() {
                        tx_state.start_frames(&outbox);
                    } else if last_tx.elapsed() >= keepalive {
                        tx_state.start_keepalive();
                    }
                }

                if tx_state.is_active()
                    && !tx_state.plain().is_empty()
                    && !stream.conn.wants_write()
                {
                    let accepted = match write_tls_prefix(
                        &mut stream,
                        tx_state.plain(),
                        &mut write_stalled_since,
                    ) {
                        Ok(n) => n,
                        Err(e) => break 'pump format!("tls plaintext writer failed: {e}"),
                    };
                    if let Err(e) = tx_state.consume(accepted) {
                        break 'pump format!("tls plaintext writer failed: {e}");
                    }
                    if accepted > 0 {
                        progressed = true;
                    }
                    if tx_state.plain().is_empty() {
                        // Do not confirm the batch while rustls still owns
                        // ciphertext that could not be written to the socket.
                        match flush_tls_writes(&mut stream, &mut write_stalled_since) {
                            Ok(_) => {}
                            Err(e) => break 'pump format!("tls socket write failed: {e}"),
                        }
                    }
                }

                // A short plaintext write is not delivery. Only a drained
                // rustls buffer completes the batch and releases its frames,
                // ACKs, or keepalive state. `wants_write()` covers ciphertext,
                // but not plaintext buffered while the handshake is still in
                // progress, so do not confirm a batch in that state either.
                let socket_drained = !stream.conn.wants_write() && !stream.conn.is_handshaking();
                if let Some(batch) = tx_state.finish_if_drained(socket_drained) {
                    match batch {
                        TxBatchKind::Frames(frame_count) => {
                            if outbox.len() < frame_count {
                                record_exit("outbox lost frames during TLS write".to_string());
                                break 'session;
                            }
                            match tun.lock() {
                                Ok(mut guard) => {
                                    for _ in 0..frame_count {
                                        outbox.pop_front();
                                    }
                                    pump.frames_written(frame_count);
                                    pump.flush_acks(&mut *guard);
                                }
                                Err(_) => {
                                    record_exit("tun mutex poisoned".to_string());
                                    break 'session;
                                }
                            }
                            last_tx = Instant::now();
                            progressed = true;
                        }
                        TxBatchKind::Keepalive => {
                            last_tx = Instant::now();
                            liveness.ping_sent(last_tx);
                            progressed = true;
                        }
                    }
                }

                // 5. Non-blocking read of available TLS records + exact buffered plaintext.
                //    `process_new_packets()` + `read_exact` MUST run inside every `Ok(_)`
                //    iteration so `rustls`'s ~16.6 KB `DeframerVecBuffer` never fills up
                //    during a multi-record burst (which otherwise causes `read_tls` to pass
                //    `&mut []` to `TcpStream::read` and get a false `Ok(0)` EOF!).
                let mut peer_eof: Option<String> = None;
                for _ in 0..32 {
                    match stream.conn.read_tls(&mut stream.sock) {
                        Ok(0) => {
                            peer_eof = Some("server closed TLS connection (EOF)".to_string());
                            break;
                        }
                        Ok(_) => {
                            progressed = true;
                            rx_partial_since = None;
                            liveness.heard_from_peer();
                            match stream.conn.process_new_packets() {
                                Ok(state) => {
                                    let avail = state.plaintext_bytes_to_read();
                                    if avail > 0 {
                                        let start = rx_buf.len();
                                        rx_buf.resize(start + avail, 0);
                                        if let Err(e) =
                                            stream.conn.reader().read_exact(&mut rx_buf[start..])
                                        {
                                            peer_eof =
                                                Some(format!("tls plaintext read failed: {e}"));
                                            break;
                                        }
                                    }
                                }
                                Err(e) => {
                                    peer_eof = Some(format!("tls protocol error: {e}"));
                                    break;
                                }
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::TimedOut =>
                        {
                            break;
                        }
                        Err(e) => {
                            peer_eof = Some(format!("tls socket read failed: {e}"));
                            break;
                        }
                    }
                }

                // 6. Decode all complete mux frames from `rx_buf` and inject them.
                let mut decoded: Vec<(FrameHeader, BytesMut)> = Vec::new();
                let mut fatal: Option<String> = None;
                while rx_buf.len() >= FRAME_HEADER_SIZE {
                    let mut hdr_slice = BytesMut::from(&rx_buf[..FRAME_HEADER_SIZE]);
                    let header = match FrameHeader::decode(&mut hdr_slice) {
                        Ok(h) => h,
                        Err(e) => {
                            fatal = Some(format!("bad frame header from server: {e}"));
                            break;
                        }
                    };
                    if header.length as usize > MAX_WIRE_BODY {
                        fatal = Some(format!("absurd frame length {}", header.length));
                        break;
                    }
                    let total = FRAME_HEADER_SIZE + header.length as usize;
                    if rx_buf.len() < total {
                        let since = *rx_partial_since.get_or_insert_with(Instant::now);
                        if since.elapsed() > BODY_TOTAL_TIMEOUT {
                            fatal = Some("frame body stalled past 30s".to_string());
                        }
                        break;
                    }
                    rx_partial_since = None;
                    let _ = rx_buf.split_to(FRAME_HEADER_SIZE);
                    let ct = rx_buf.split_to(header.length as usize);
                    decoded.push((header, ct));
                }

                if let Some(reason) = fatal {
                    break 'pump reason;
                }

                if !decoded.is_empty() {
                    match tun.lock() {
                        Ok(mut guard) => {
                            let dbg = aetherlink_netstack::debug::debug_enabled();
                            for (header, ct) in &decoded {
                                if dbg {
                                    aetherlink_netstack::debug_log(&format!(
                                        "pump: tls wire {:?} id={} len={}",
                                        header.frame_type, header.stream_id, header.length
                                    ));
                                }
                                if header.frame_type == FrameType::Ping {
                                    liveness.echo_seen();
                                }
                                if let Err(e) = pump.receive_mux(header, ct, &mut *guard) {
                                    aetherlink_netstack::debug_log(&format!(
                                        "pump: tls frame dropped: {e}"
                                    ));
                                }
                            }
                            pump.flush_acks(&mut *guard);
                        }
                        Err(_) => {
                            record_exit("tun mutex poisoned".to_string());
                            break 'session;
                        }
                    }
                }

                if let Some(reason) = peer_eof {
                    break 'pump reason;
                }

                // 7. Dead peer: an echoing server went silent after a PING.
                if let Some(silent) = liveness.dead(Instant::now(), dead_after) {
                    break 'pump format!(
                        "keepalive timeout: no reply from server for {} ms",
                        silent.as_millis()
                    );
                }

                if !progressed {
                    if pump.expects_ack(Instant::now()) {
                        std::thread::yield_now();
                    } else {
                        std::thread::sleep(TLS_IDLE_POLL);
                    }
                }
            };

            if stop_loop.load(Ordering::SeqCst) {
                break 'session;
            }

            let Some(ref dial) = reconnect else {
                record_exit(drop_reason);
                break 'session;
            };

            aetherlink_netstack::debug_log(&format!(
                "pump: transport dropped ({drop_reason}), attempting transparent reconnect"
            ));
            let mut last_err = String::new();
            let mut recovered = false;
            for (attempt, delay_ms) in RECONNECT_BACKOFF_MS.iter().copied().enumerate() {
                let deadline = Instant::now() + Duration::from_millis(delay_ms);
                while Instant::now() < deadline {
                    if stop_loop.load(Ordering::SeqCst) {
                        break 'session;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if stop_loop.load(Ordering::SeqCst) {
                    break 'session;
                }
                match dial() {
                    Ok(ConnectedTunnel {
                        stream: mut new_stream,
                        sess: new_sess,
                    }) => {
                        let _ = new_stream.sock.set_nodelay(true);
                        let _ = new_stream.sock.set_read_timeout(None);
                        let _ = new_stream.sock.set_write_timeout(None);
                        let Ok(cloned_sock) = new_stream.sock.try_clone() else {
                            last_err = "try_clone failed on reconnected socket".to_string();
                            continue;
                        };
                        if let Err(e) = new_stream.sock.set_nonblocking(true) {
                            last_err = format!("set_nonblocking failed: {e}");
                            continue;
                        }
                        if let Ok(mut slot) = sock_loop.lock() {
                            *slot = Some(cloned_sock);
                        }
                        outbox.clear();
                        tx_state.clear();
                        rx_buf.clear();
                        write_stalled_since = None;
                        rx_partial_since = None;
                        last_tx = Instant::now();
                        // New transport (possibly a restarted server): learn
                        // its echo support again before timing it out.
                        liveness = PeerLiveness::default();
                        if let Ok(state) = new_stream.conn.process_new_packets() {
                            let avail = state.plaintext_bytes_to_read();
                            if avail > 0 {
                                rx_buf.resize(avail, 0);
                                let _ = new_stream.conn.reader().read_exact(&mut rx_buf[..avail]);
                            }
                        }
                        match tun.lock() {
                            Ok(mut guard) => {
                                pump.reset_transport(
                                    new_sess.mux,
                                    *new_sess.keys.tx_key(),
                                    *new_sess.keys.rx_key(),
                                    &mut *guard,
                                );
                            }
                            Err(_) => {
                                record_exit("tun mutex poisoned".to_string());
                                break 'session;
                            }
                        }
                        stream = new_stream;
                        aetherlink_netstack::debug_log(&format!(
                            "pump: transparent reconnect succeeded on attempt {}",
                            attempt + 1
                        ));
                        recovered = true;
                        break;
                    }
                    Err(e) => {
                        last_err = e.to_string();
                        aetherlink_netstack::debug_log(&format!(
                            "pump: reconnect attempt {} failed: {last_err}",
                            attempt + 1
                        ));
                    }
                }
            }
            if !recovered {
                record_exit(format!("{drop_reason} (reconnect failed: {last_err})"));
                break 'session;
            }
        }
        aetherlink_netstack::debug_log("pump: tls thread joined");
    });
    Ok(PumpHandle {
        stop,
        threads: vec![thread],
        sock: sock_slot,
        exit_reason,
    })
}

#[cfg(test)]
mod read_tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    /// Yields the header whole, then the body one byte per 300ms
    /// (past the 200ms read quantum): the frame must still assemble.
    struct Dribble {
        chunks: std::collections::VecDeque<Vec<u8>>,
    }
    impl Read for Dribble {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.chunks.pop_front() {
                None => Err(Error::new(ErrorKind::TimedOut, "drip")),
                Some(c) => {
                    let n = c.len().min(buf.len());
                    buf[..n].copy_from_slice(&c[..n]);
                    if c.len() > n {
                        self.chunks.push_front(c[n..].to_vec());
                    }
                    if n == 0 {
                        // Stall without EOF: must not abort the frame.
                        std::thread::sleep(Duration::from_millis(300));
                        return Err(Error::new(ErrorKind::TimedOut, "drip"));
                    }
                    Ok(n)
                }
            }
        }
    }

    #[test]
    fn dribbled_body_assembles() {
        use aetherlink_protocol::FrameType;
        let header = FrameHeader {
            length: 3,
            frame_type: FrameType::Data,
            flags: 0,
            stream_id: 7,
            sequence: 1,
            generation: 0,
        };
        let mut hb = BytesMut::new();
        header.encode(&mut hb);
        let mut chunks = std::collections::VecDeque::new();
        chunks.push_back(hb.to_vec());
        chunks.push_back(vec![]); // 300ms stall, then byte by byte
        chunks.push_back(b"A".to_vec());
        chunks.push_back(vec![]);
        chunks.push_back(b"B".to_vec());
        chunks.push_back(vec![]);
        chunks.push_back(b"C".to_vec());
        let mut r = Dribble { chunks };
        let (h, ct) = read_sealed(&mut r).expect("frame assembles");
        assert_eq!(h.stream_id, 7);
        assert_eq!(ct, b"ABC");
    }
}

#[cfg(test)]
mod tls_tx_state_tests {
    use super::*;

    fn sealed(payload: &[u8], stream_id: u16) -> SealedFrame {
        SealedFrame {
            header: FrameHeader {
                length: payload.len() as u32,
                frame_type: FrameType::Data,
                flags: 0,
                stream_id,
                sequence: 0,
                generation: 0,
            },
            ciphertext: payload.to_vec(),
        }
    }

    fn accept_prefix(state: &mut TlsTxState, written: &mut Vec<u8>, count: usize) {
        let count = count.min(state.plain().len());
        written.extend_from_slice(&state.plain()[..count]);
        state.consume(count).expect("valid accepted prefix");
    }

    #[test]
    fn partial_frame_batch_replays_only_the_unaccepted_suffix() {
        let outbox = VecDeque::from(vec![sealed(b"alpha", 1), sealed(b"beta", 2)]);
        let mut state = TlsTxState::new();
        state.start_frames(&outbox);
        let expected = state.plain().to_vec();
        let mut written = Vec::new();

        // A new TUN turn must not rebuild the batch while its suffix is pending.
        state.start_frames(&outbox);
        assert_eq!(state.plain(), expected.as_slice());

        // Split inside a header, inside a frame body, and across a frame
        // boundary. The accepted bytes must equal the original stream once.
        for chunk in [3, FRAME_HEADER_SIZE + 1, 5] {
            accept_prefix(&mut state, &mut written, chunk);
            assert_eq!(outbox.len(), 2, "partial writes must not pop frames");
            assert_eq!(state.finish_if_drained(true), None);
        }

        let remaining = state.plain().len();
        accept_prefix(&mut state, &mut written, remaining);
        assert!(state.plain().is_empty());
        assert_eq!(written.as_slice(), expected.as_slice());
        assert_eq!(state.finish_if_drained(false), None);
        assert_eq!(state.finish_if_drained(true), Some(TxBatchKind::Frames(2)));
        assert_eq!(state.finish_if_drained(true), None);
    }

    #[test]
    fn partial_keepalive_is_not_confirmed_or_duplicated() {
        let mut state = TlsTxState::new();
        state.start_keepalive();
        let expected = state.plain().to_vec();
        let mut written = Vec::new();

        accept_prefix(&mut state, &mut written, FRAME_HEADER_SIZE + 4);
        assert!(!state.plain().is_empty());
        assert_eq!(state.finish_if_drained(true), None);
        assert_eq!(written.as_slice(), &expected[..FRAME_HEADER_SIZE + 4]);

        let remaining = state.plain().len();
        accept_prefix(&mut state, &mut written, remaining);
        assert!(state.plain().is_empty());
        assert_eq!(written.as_slice(), expected.as_slice());
        assert_eq!(state.finish_if_drained(false), None);
        assert_eq!(state.finish_if_drained(true), Some(TxBatchKind::Keepalive));
        assert_eq!(state.finish_if_drained(true), None);
    }
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    const DEAD: Duration = Duration::from_secs(45);

    #[test]
    fn silence_without_echo_support_never_kills() {
        // Given: a server that has never echoed (predates the echo)
        let mut live = PeerLiveness::default();
        let t0 = Instant::now();
        live.ping_sent(t0);
        // Then: even far past the bound the transport is left alone.
        assert_eq!(live.dead(t0 + DEAD * 10, DEAD), None);
    }

    #[test]
    fn echoing_server_silent_past_bound_is_dead() {
        let mut live = PeerLiveness::default();
        live.echo_seen();
        let t0 = Instant::now();
        live.ping_sent(t0);
        // A later PING does not restart the clock.
        live.ping_sent(t0 + DEAD / 3);
        assert_eq!(live.dead(t0 + DEAD - Duration::from_millis(1), DEAD), None);
        assert_eq!(live.dead(t0 + DEAD, DEAD), Some(DEAD));
    }

    #[test]
    fn any_byte_from_server_clears_the_clock() {
        let mut live = PeerLiveness::default();
        live.echo_seen();
        let t0 = Instant::now();
        live.ping_sent(t0);
        live.heard_from_peer();
        assert_eq!(live.dead(t0 + DEAD * 2, DEAD), None);
        // The next PING starts a fresh window.
        live.ping_sent(t0 + DEAD * 2);
        assert_eq!(live.dead(t0 + DEAD * 2 + DEAD / 2, DEAD), None);
        assert!(live.dead(t0 + DEAD * 3, DEAD).is_some());
    }

    #[test]
    fn options_follow_config_keepalive() {
        let parse = |extra: serde_json::Value| {
            let mut doc = serde_json::json!({
                "server_addr": "example.com:443",
                "psk": "unit-test-psk-0123456789",
            });
            if let (Some(map), Some(more)) = (doc.as_object_mut(), extra.as_object()) {
                map.extend(more.clone());
            }
            crate::config::ClientConfig::parse(&doc).expect("valid config")
        };
        // Default: 15 s interval, dead after 3 silent intervals.
        let opts = TlsPumpOptions::from_config(&parse(serde_json::json!({})));
        assert_eq!(opts, TlsPumpOptions::new(128));
        assert_eq!(opts.keepalive, DEFAULT_KEEPALIVE);
        assert_eq!(opts.dead_after(), Duration::from_secs(45));
        // Configured: `keepalive_s` and `pad_multiple` reach the pump.
        let mut cfg = parse(serde_json::json!({"keepalive_s": 25, "pad_multiple": 64}));
        let opts = TlsPumpOptions::from_config(&cfg);
        assert_eq!(opts.keepalive, Duration::from_secs(25));
        assert_eq!(opts.pad, 64);
        assert_eq!(opts.dead_after(), Duration::from_secs(75));
        // A hand-built zero never becomes a busy loop.
        cfg.keepalive_s = 0;
        assert_eq!(
            TlsPumpOptions::from_config(&cfg).keepalive,
            Duration::from_secs(1)
        );
    }
}
