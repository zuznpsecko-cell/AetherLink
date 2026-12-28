//! Per-inbound-session split-egress bridge.
//!
//! The accept loop classifies each OPEN once and never changes the path of a
//! live flow. Flows assigned to B are driven by one dedicated worker per
//! incoming client session. That worker owns the independent TLS+AUTH session
//! to B and the [`CascadeMux`] that re-encrypts/decrypts every frame; no raw
//! ciphertext crosses between the two sessions and no TUN or host route is
//! touched on A.
//!
//! All channels are bounded. The inbound loop only uses `try_send` toward B,
//! so a slow or dead B cannot stop RU flows; on overflow the B session is
//! dropped and only its bound flows are closed. New B flows during backoff
//! are refused rather than sent direct.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::sync::mpsc::{self, SyncSender, TryRecvError, TrySendError};
use std::time::{Duration, Instant};

use aetherlink_core::tls::ClientTlsStream;
use aetherlink_frame::codec::FrameHeader;
use aetherlink_frame::FRAME_HEADER_SIZE;
use aetherlink_protocol::FrameType;
use bytes::BytesMut;

use crate::cascade_mux::CascadeMux;
use crate::config::{CascadeConfig, UpstreamConfig};
use crate::debug::debug_log;
use crate::dns_observe::DnsCorrelation;
use crate::egress::EgressPolicy;
use crate::route_policy::{Decision, RoutePolicy};
use crate::upstream;

const COMMAND_QUEUE: usize = 256;
const EVENT_QUEUE: usize = 256;
const BACKOFF_MIN: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
const UPSTREAM_POLL: Duration = Duration::from_millis(2);
const UPSTREAM_WRITE_STALL: Duration = Duration::from_secs(10);
const UPSTREAM_KEEPALIVE: Duration = Duration::from_secs(10);
const PREFLIGHT_RESOLVE_BUDGET: Duration = Duration::from_secs(3);
const MAX_WIRE_BODY: usize = aetherlink_crypto::MAX_FRAME_PAYLOAD
    + aetherlink_crypto::DEFAULT_PAD_MULTIPLE
    + aetherlink_crypto::AEAD_TAG_LEN;
const MAX_INCOMING: usize = 128 * 1024;

/// A flow whose path was fixed to B at OPEN.
#[derive(Clone, Debug)]
pub struct CascadeFlow {
    pub generation: u32,
    pub is_udp: bool,
    pub target: String,
    pub port: u16,
    pub virtual_dns: bool,
}

/// Flow that must be closed on the client side without any direct fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowFailure {
    pub inbound_id: u16,
    pub generation: u32,
    pub is_udp: bool,
}

/// Authenticated plaintext reply from B, ready to be re-sealed for the client.
#[derive(Debug)]
pub struct CascadeReply {
    pub inbound_id: u16,
    pub generation: u32,
    pub is_udp: bool,
    pub payload: Vec<u8>,
}

/// Non-blocking result of polling B for one inbound session.
#[derive(Default)]
pub struct PolledCascade {
    pub replies: Vec<CascadeReply>,
    pub closed: Vec<FlowFailure>,
}

enum UpstreamCommand {
    Open {
        inbound_id: u16,
        generation: u32,
        target: String,
        port: u16,
        is_udp: bool,
        virtual_dns: bool,
    },
    Payload {
        inbound_id: u16,
        generation: u32,
        payload: Vec<u8>,
        is_udp: bool,
    },
    Reset {
        inbound_id: u16,
        generation: u32,
    },
    WindowUpdate {
        inbound_id: u16,
        total: u32,
    },
}

enum CascadeEvent {
    Connected,
    Disconnected(String),
    Reply {
        inbound_id: u16,
        generation: u32,
        is_udp: bool,
        payload: Vec<u8>,
    },
    Closed {
        inbound_id: u16,
        generation: u32,
    },
}

struct UpstreamHandle {
    tx: SyncSender<UpstreamCommand>,
    rx: mpsc::Receiver<CascadeEvent>,
}

/// State owned by one incoming authenticated tunnel session.
pub struct CascadeSession {
    config: CascadeConfig,
    egress: EgressPolicy,
    routes: RoutePolicy,
    dns: DnsCorrelation,
    flows: HashMap<u16, CascadeFlow>,
    upstream: Option<UpstreamHandle>,
    next_attempt: Instant,
    failures: u32,
}

impl CascadeSession {
    #[must_use]
    pub fn new(config: CascadeConfig, egress: EgressPolicy) -> Self {
        let routes = RoutePolicy::new(config.overrides.clone());
        Self {
            config,
            egress,
            routes,
            dns: DnsCorrelation::default(),
            flows: HashMap::new(),
            upstream: None,
            next_attempt: Instant::now(),
            failures: 0,
        }
    }

    /// Decide the single egress path for a newly authenticated OPEN.
    #[must_use]
    pub fn decide(
        &self,
        host: &str,
        _port: u16,
        is_udp: bool,
        virtual_dns: bool,
        now: Instant,
    ) -> Decision {
        if is_udp && virtual_dns {
            return Decision::UpstreamB;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.routes.decide(ip, now)
        } else {
            self.routes.decide_name(host, now)
        }
    }

    #[must_use]
    pub fn flow(&self, inbound_id: u16) -> Option<&CascadeFlow> {
        self.flows.get(&inbound_id)
    }

    #[must_use]
    pub fn is_upstream(&self, inbound_id: u16) -> bool {
        self.flows.contains_key(&inbound_id)
    }

    fn note_failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(8);
        let delay = BACKOFF_MIN.saturating_mul(1u32 << shift).min(BACKOFF_MAX);
        self.next_attempt = now + delay;
    }

    fn ensure_upstream(&mut self, now: Instant) -> Result<(), String> {
        if self.upstream.is_some() {
            return Ok(());
        }
        if now < self.next_attempt {
            return Err("cascade upstream B unavailable (backoff)".to_string());
        }
        let (cmd_tx, cmd_rx) = mpsc::sync_channel(COMMAND_QUEUE);
        let (evt_tx, evt_rx) = mpsc::sync_channel(EVENT_QUEUE);
        let config = self.config.upstream.clone();
        let egress = self.egress.clone();
        let spawned = std::thread::Builder::new()
            .name("cascade-B".to_string())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    worker_main(&config, &egress, cmd_rx, evt_tx);
                }));
            });
        match spawned {
            Ok(_) => {
                self.upstream = Some(UpstreamHandle {
                    tx: cmd_tx,
                    rx: evt_rx,
                });
                Ok(())
            }
            Err(e) => {
                self.note_failure(now);
                Err(format!("cascade B worker spawn failed: {e}"))
            }
        }
    }

    /// Drop the B session and return every bound flow that must be closed.
    fn drop_upstream(&mut self, now: Instant) -> Vec<FlowFailure> {
        self.upstream.take();
        let failures: Vec<FlowFailure> = self
            .flows
            .drain()
            .map(|(inbound_id, flow)| FlowFailure {
                inbound_id,
                generation: flow.generation,
                is_udp: flow.is_udp,
            })
            .collect();
        for failure in &failures {
            self.dns.forget_flow(failure.inbound_id, failure.generation);
        }
        self.note_failure(now);
        failures
    }

    /// Admit a flow fixed to B. Any error carries flows that must be closed
    /// on the client side; it never falls back to A's direct relay.
    #[allow(clippy::too_many_arguments)]
    pub fn open_flow(
        &mut self,
        inbound_id: u16,
        generation: u32,
        target: String,
        port: u16,
        is_udp: bool,
        virtual_dns: bool,
        now: Instant,
    ) -> Result<(), Vec<FlowFailure>> {
        if !virtual_dns {
            if let Ok(ip) = target.parse::<IpAddr>() {
                if self.egress.check(ip).is_err() {
                    debug_log(&format!(
                        "cascade: open id={inbound_id} refused by egress policy before B"
                    ));
                    return Err(vec![FlowFailure {
                        inbound_id,
                        generation,
                        is_udp,
                    }]);
                }
            }
        }
        if let Err(why) = self.ensure_upstream(now) {
            debug_log(&format!("cascade: open id={inbound_id} refused: {why}"));
            return Err(vec![FlowFailure {
                inbound_id,
                generation,
                is_udp,
            }]);
        }
        self.flows.insert(
            inbound_id,
            CascadeFlow {
                generation,
                is_udp,
                target: target.clone(),
                port,
                virtual_dns,
            },
        );
        let Some(handle) = self.upstream.as_ref() else {
            return Err(vec![FlowFailure {
                inbound_id,
                generation,
                is_udp,
            }]);
        };
        let command = UpstreamCommand::Open {
            inbound_id,
            generation,
            target,
            port,
            is_udp,
            virtual_dns,
        };
        match handle.tx.try_send(command) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                debug_log("cascade: B command queue unavailable, closing bound flows");
                Err(self.drop_upstream(now))
            }
        }
    }

    /// Re-encrypt and enqueue one plaintext payload; never waits for B.
    pub fn send_payload(
        &mut self,
        inbound_id: u16,
        generation: u32,
        payload: Vec<u8>,
        is_udp: bool,
        now: Instant,
    ) -> Result<(), Vec<FlowFailure>> {
        let Some(flow) = self.flows.get(&inbound_id) else {
            return Ok(());
        };
        if flow.generation != generation || flow.is_udp != is_udp {
            return Ok(());
        }
        let Some(handle) = self.upstream.as_ref() else {
            return Err(self.drop_upstream(now));
        };
        let command = UpstreamCommand::Payload {
            inbound_id,
            generation,
            payload,
            is_udp,
        };
        match handle.tx.try_send(command) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                debug_log(&format!(
                    "cascade: B queue full/disconnected on id={inbound_id}, closing B-bound flows"
                ));
                Err(self.drop_upstream(now))
            }
        }
    }

    /// Translate a client WINDOW_UPDATE to B's independent stream id.
    pub fn window_update(&mut self, inbound_id: u16, total: u32, now: Instant) -> Vec<FlowFailure> {
        if !self.flows.contains_key(&inbound_id) {
            return Vec::new();
        }
        let Some(handle) = self.upstream.as_ref() else {
            return self.drop_upstream(now);
        };
        match handle
            .tx
            .try_send(UpstreamCommand::WindowUpdate { inbound_id, total })
        {
            Ok(()) => Vec::new(),
            Err(_) => self.drop_upstream(now),
        }
    }

    /// Remove one B-bound flow and tell B to stop its relay. If the bounded
    /// queue cannot accept the reset, the whole B session is dropped and the
    /// remaining flows are returned for closure.
    pub fn reset_flow(
        &mut self,
        inbound_id: u16,
        generation: Option<u32>,
        now: Instant,
    ) -> Vec<FlowFailure> {
        let Some(flow) = self.flows.get(&inbound_id) else {
            if let Some(generation) = generation {
                self.dns.forget_flow(inbound_id, generation);
            }
            return Vec::new();
        };
        if generation.is_some_and(|g| g != flow.generation) {
            return Vec::new();
        }
        let flow = self.flows.remove(&inbound_id).expect("flow checked above");
        self.dns.forget_flow(inbound_id, flow.generation);
        let Some(handle) = self.upstream.as_ref() else {
            return Vec::new();
        };
        match handle.tx.try_send(UpstreamCommand::Reset {
            inbound_id,
            generation: flow.generation,
        }) {
            Ok(()) => Vec::new(),
            Err(_) => self.drop_upstream(now),
        }
    }

    /// Register a DNS query only for a live virtual-DNS flow of this session.
    pub fn register_dns_query(
        &mut self,
        inbound_id: u16,
        generation: u32,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        let is_virtual = self
            .flows
            .get(&inbound_id)
            .is_some_and(|flow| flow.generation == generation && flow.virtual_dns);
        if !is_virtual {
            return false;
        }
        self.dns
            .register_query(inbound_id, generation, payload, now, &mut self.routes)
    }

    /// Feed a reply to the correlation only after B's TLS+AEAD opened it.
    pub fn observe_dns_reply(
        &mut self,
        inbound_id: u16,
        generation: u32,
        payload: &[u8],
        now: Instant,
    ) {
        let is_virtual = self
            .flows
            .get(&inbound_id)
            .is_some_and(|flow| flow.generation == generation && flow.virtual_dns);
        if is_virtual {
            let _ = self
                .dns
                .observe_reply(inbound_id, generation, payload, now, &mut self.routes);
        }
    }

    /// Drain replies/closure events without blocking the inbound loop.
    pub fn poll(&mut self, now: Instant) -> PolledCascade {
        let mut out = PolledCascade::default();
        let mut disconnected = false;
        if let Some(handle) = self.upstream.as_ref() {
            loop {
                match handle.rx.try_recv() {
                    Ok(CascadeEvent::Connected) => {
                        self.failures = 0;
                    }
                    Ok(CascadeEvent::Disconnected(reason)) => {
                        debug_log(&format!("cascade: B session ended: {reason}"));
                        disconnected = true;
                        break;
                    }
                    Ok(CascadeEvent::Reply {
                        inbound_id,
                        generation,
                        is_udp,
                        payload,
                    }) => {
                        let live = self.flows.get(&inbound_id).is_some_and(|flow| {
                            flow.generation == generation && flow.is_udp == is_udp
                        });
                        if !live {
                            continue;
                        }
                        if !is_udp && payload.is_empty() {
                            self.flows.remove(&inbound_id);
                            self.dns.forget_flow(inbound_id, generation);
                        }
                        out.replies.push(CascadeReply {
                            inbound_id,
                            generation,
                            is_udp,
                            payload,
                        });
                    }
                    Ok(CascadeEvent::Closed {
                        inbound_id,
                        generation,
                    }) => {
                        if let Some(flow) = self.flows.get(&inbound_id) {
                            if flow.generation == generation {
                                let flow =
                                    self.flows.remove(&inbound_id).expect("flow checked above");
                                self.dns.forget_flow(inbound_id, generation);
                                out.closed.push(FlowFailure {
                                    inbound_id,
                                    generation,
                                    is_udp: flow.is_udp,
                                });
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.upstream.take();
            let failures: Vec<FlowFailure> = self
                .flows
                .drain()
                .map(|(inbound_id, flow)| FlowFailure {
                    inbound_id,
                    generation: flow.generation,
                    is_udp: flow.is_udp,
                })
                .collect();
            for failure in &failures {
                self.dns.forget_flow(failure.inbound_id, failure.generation);
            }
            out.closed.extend(failures);
            self.note_failure(now);
        }
        out
    }
}

fn send_event(tx: &SyncSender<CascadeEvent>, mut event: CascadeEvent) -> bool {
    loop {
        match tx.try_send(event) {
            Ok(()) => return true,
            Err(TrySendError::Full(returned)) => {
                event = returned;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Disconnected(_)) => return false,
        }
    }
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn flush_client_tls(stream: &mut ClientTlsStream) -> io::Result<()> {
    let mut stalled: Option<Instant> = None;
    while stream.conn.wants_write() {
        match stream.conn.write_tls(&mut stream.sock) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "B tls write returned 0",
                ));
            }
            Ok(_) => stalled = None,
            Err(e) if transient(&e) => {
                let since = *stalled.get_or_insert_with(Instant::now);
                if since.elapsed() > UPSTREAM_WRITE_STALL {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_client_plain(stream: &mut ClientTlsStream, mut plain: &[u8]) -> io::Result<()> {
    let mut stalled: Option<Instant> = None;
    while !plain.is_empty() {
        flush_client_tls(stream)?;
        match stream.conn.writer().write(plain) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "B tls writer returned 0",
                ));
            }
            Ok(n) => {
                plain = &plain[n..];
                stalled = None;
            }
            Err(e) if transient(&e) => {
                let since = *stalled.get_or_insert_with(Instant::now);
                if since.elapsed() > UPSTREAM_WRITE_STALL {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    flush_client_tls(stream)
}

fn write_sealed_frame(
    stream: &mut ClientTlsStream,
    header: &FrameHeader,
    ciphertext: &[u8],
) -> io::Result<()> {
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_SIZE + ciphertext.len());
    header.encode(&mut buf);
    buf.extend_from_slice(ciphertext);
    write_client_plain(stream, &buf)
}

fn write_control_frame(
    stream: &mut ClientTlsStream,
    frame_type: FrameType,
    stream_id: u16,
    generation: u32,
    body: &[u8],
) -> io::Result<()> {
    let header = FrameHeader {
        length: body.len() as u32,
        frame_type,
        flags: 0,
        stream_id,
        sequence: 0,
        generation,
    };
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_SIZE + body.len());
    header.encode(&mut buf);
    buf.extend_from_slice(body);
    write_client_plain(stream, &buf)
}

fn preflight_egress(host: &str, port: u16, egress: &EgressPolicy) -> Result<(), String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return egress.check(ip).map_err(|r| r.as_str().to_string());
    }
    let target = format!("{host}:{port}");
    let deadline = Instant::now() + PREFLIGHT_RESOLVE_BUDGET;
    let addrs = upstream::resolve_until(&target, deadline).map_err(|e| e.to_string())?;
    let mut any = false;
    for addr in addrs {
        any = true;
        if let Err(reason) = egress.check(addr.ip()) {
            return Err(format!("{} for resolved {addr}", reason.as_str()));
        }
    }
    if any {
        Ok(())
    } else {
        Err("no resolved address".to_string())
    }
}

fn handle_command(
    bridge: &mut CascadeMux,
    stream: &mut ClientTlsStream,
    egress: &EgressPolicy,
    command: UpstreamCommand,
    evt_tx: &SyncSender<CascadeEvent>,
) -> Result<(), String> {
    match command {
        UpstreamCommand::Open {
            inbound_id,
            generation,
            target,
            port,
            is_udp,
            virtual_dns,
        } => {
            if !virtual_dns {
                if let Err(reason) = preflight_egress(&target, port, egress) {
                    debug_log(&format!(
                        "cascade: id={inbound_id} preflight refused: {reason}"
                    ));
                    if !send_event(
                        evt_tx,
                        CascadeEvent::Closed {
                            inbound_id,
                            generation,
                        },
                    ) {
                        return Err("inbound session closed".to_string());
                    }
                    return Ok(());
                }
            }
            if let Some(old) = bridge.remove_inbound(inbound_id) {
                write_control_frame(stream, FrameType::Rst, old.id, old.generation, &[])
                    .map_err(|e| format!("B reset old open: {e}"))?;
            }
            match bridge.open(inbound_id, generation, &target, port, is_udp) {
                Ok(sealed) => {
                    write_sealed_frame(stream, &sealed.header, &sealed.ciphertext)
                        .map_err(|e| format!("B open write: {e}"))?;
                }
                Err(e) => {
                    debug_log(&format!("cascade: id={inbound_id} B open failed: {e}"));
                    if !send_event(
                        evt_tx,
                        CascadeEvent::Closed {
                            inbound_id,
                            generation,
                        },
                    ) {
                        return Err("inbound session closed".to_string());
                    }
                }
            }
        }
        UpstreamCommand::Payload {
            inbound_id,
            generation,
            payload,
            is_udp,
        } => match bridge.payload(inbound_id, generation, &payload, is_udp) {
            Ok(sealed) => {
                write_sealed_frame(stream, &sealed.header, &sealed.ciphertext)
                    .map_err(|e| format!("B payload write: {e}"))?;
            }
            Err(e) => {
                debug_log(&format!(
                    "cascade: id={inbound_id} late payload ignored: {e}"
                ));
            }
        },
        UpstreamCommand::Reset {
            inbound_id,
            generation,
        } => {
            if let Some(old) = bridge.reset_route(inbound_id, generation) {
                write_control_frame(stream, FrameType::Rst, old.id, old.generation, &[])
                    .map_err(|e| format!("B rst write: {e}"))?;
            }
        }
        UpstreamCommand::WindowUpdate { inbound_id, total } => {
            if let Some(route) = bridge.route_ref(inbound_id) {
                let mut body = [0u8; 16];
                body[..4].copy_from_slice(&total.to_be_bytes());
                write_control_frame(
                    stream,
                    FrameType::WindowUpdate,
                    route.id,
                    route.generation,
                    &body,
                )
                .map_err(|e| format!("B window update write: {e}"))?;
            }
        }
    }
    Ok(())
}

fn worker_main(
    config: &UpstreamConfig,
    egress: &EgressPolicy,
    cmd_rx: mpsc::Receiver<UpstreamCommand>,
    evt_tx: SyncSender<CascadeEvent>,
) {
    let (mut stream, session) = match upstream::connect(config) {
        Ok(connected) => (connected.stream, connected.session),
        Err(e) => {
            let reason = e.to_string();
            while let Ok(command) = cmd_rx.try_recv() {
                if let UpstreamCommand::Open {
                    inbound_id,
                    generation,
                    ..
                } = command
                {
                    if !send_event(
                        &evt_tx,
                        CascadeEvent::Closed {
                            inbound_id,
                            generation,
                        },
                    ) {
                        return;
                    }
                }
            }
            let _ = send_event(&evt_tx, CascadeEvent::Disconnected(reason));
            return;
        }
    };
    let mut bridge = CascadeMux::new(session);
    if !send_event(&evt_tx, CascadeEvent::Connected) {
        return;
    }
    let _ = stream.get_ref().set_read_timeout(Some(UPSTREAM_POLL));
    let _ = stream
        .get_ref()
        .set_write_timeout(Some(Duration::from_secs(2)));

    let mut incoming: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut pending_reply: Option<CascadeEvent> = None;
    let mut last_activity = Instant::now();
    let mut disconnect_reason: Option<String> = None;

    'outer: loop {
        if let Some(event) = pending_reply.take() {
            match evt_tx.try_send(event) {
                Ok(()) => {}
                Err(TrySendError::Full(event)) => pending_reply = Some(event),
                Err(TrySendError::Disconnected(_)) => return,
            }
        }

        for _ in 0..64 {
            match cmd_rx.try_recv() {
                Ok(command) => {
                    if let Err(reason) =
                        handle_command(&mut bridge, &mut stream, egress, command, &evt_tx)
                    {
                        disconnect_reason = Some(reason);
                        break 'outer;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }

        if pending_reply.is_some() {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }

        let mut read_error: Option<String> = None;
        loop {
            if incoming.len() >= MAX_INCOMING {
                break;
            }
            let mut tmp = [0u8; 16 * 1024];
            match stream.conn.reader().read(&mut tmp) {
                Ok(0) => {
                    read_error = Some("B TLS stream closed".to_string());
                    break;
                }
                Ok(n) => incoming.extend_from_slice(&tmp[..n]),
                Err(e) if transient(&e) => break,
                Err(e) => {
                    read_error = Some(format!("B TLS read: {e}"));
                    break;
                }
            }
        }
        if let Some(reason) = read_error {
            disconnect_reason = Some(reason);
            break;
        }

        loop {
            if pending_reply.is_some() || incoming.len() < FRAME_HEADER_SIZE {
                break;
            }
            let mut hbuf = BytesMut::from(&incoming[..FRAME_HEADER_SIZE]);
            let header = match FrameHeader::decode(&mut hbuf) {
                Ok(header) => header,
                Err(e) => {
                    disconnect_reason = Some(format!("B bad frame header: {e}"));
                    break;
                }
            };
            let body_len = header.length as usize;
            if body_len > MAX_WIRE_BODY {
                disconnect_reason = Some(format!(
                    "B frame length {body_len} exceeds wire bound {MAX_WIRE_BODY}"
                ));
                break;
            }
            let total = FRAME_HEADER_SIZE + body_len;
            if incoming.len() < total {
                break;
            }
            let ct = incoming[FRAME_HEADER_SIZE..total].to_vec();
            incoming.drain(..total);
            last_activity = Instant::now();
            match header.frame_type {
                FrameType::Data | FrameType::UdpDatagram => match bridge.reply(&header, &ct) {
                    Ok((inbound_id, generation, payload, is_udp)) => {
                        if !is_udp && payload.is_empty() {
                            let _ = bridge.reset(inbound_id, generation);
                        }
                        let event = CascadeEvent::Reply {
                            inbound_id,
                            generation,
                            is_udp,
                            payload,
                        };
                        match evt_tx.try_send(event) {
                            Ok(()) => {}
                            Err(TrySendError::Full(event)) => {
                                pending_reply = Some(event);
                                break;
                            }
                            Err(TrySendError::Disconnected(_)) => return,
                        }
                    }
                    Err(e) => {
                        debug_log(&format!("cascade: dropping unusable B reply: {e}"));
                    }
                },
                FrameType::Ping => {}
                FrameType::Rst => {
                    if let Some((inbound_id, generation, _)) =
                        bridge.origin_of_upstream(header.stream_id)
                    {
                        let _ = bridge.reset(inbound_id, generation);
                        let event = CascadeEvent::Closed {
                            inbound_id,
                            generation,
                        };
                        match evt_tx.try_send(event) {
                            Ok(()) => {}
                            Err(TrySendError::Full(event)) => {
                                pending_reply = Some(event);
                                break;
                            }
                            Err(TrySendError::Disconnected(_)) => return,
                        }
                    }
                }
                FrameType::GoAway => {
                    disconnect_reason = Some("B sent GOAWAY".to_string());
                    break;
                }
                other => {
                    debug_log(&format!("cascade: ignoring unexpected B frame {other:?}"));
                }
            }
        }
        if disconnect_reason.is_some() {
            break;
        }
        if pending_reply.is_some() {
            continue;
        }

        if last_activity.elapsed() >= UPSTREAM_KEEPALIVE {
            if let Err(e) = write_control_frame(&mut stream, FrameType::Ping, 0, 0, &[]) {
                disconnect_reason = Some(format!("B keepalive write: {e}"));
                break;
            }
            last_activity = Instant::now();
        }
        if let Err(e) = flush_client_tls(&mut stream) {
            disconnect_reason = Some(format!("B TLS flush: {e}"));
            break;
        }
        let _ = stream.get_ref().set_read_timeout(Some(UPSTREAM_POLL));
        match stream.conn.read_tls(&mut stream.sock) {
            Ok(0) => {
                disconnect_reason = Some("B closed TLS".to_string());
                break;
            }
            Ok(_) => {
                if let Err(e) = stream.conn.process_new_packets() {
                    disconnect_reason = Some(format!("B TLS protocol: {e}"));
                    break;
                }
            }
            Err(e) if transient(&e) => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => {
                disconnect_reason = Some(format!("B TLS socket: {e}"));
                break;
            }
        }
    }

    if let Some(event) = pending_reply.take() {
        let _ = send_event(&evt_tx, event);
    }
    for (inbound_id, generation, _) in bridge.drain_routes() {
        if !send_event(
            &evt_tx,
            CascadeEvent::Closed {
                inbound_id,
                generation,
            },
        ) {
            return;
        }
    }
    let reason = disconnect_reason.unwrap_or_else(|| "B session ended".to_string());
    let _ = send_event(&evt_tx, CascadeEvent::Disconnected(reason));
}
