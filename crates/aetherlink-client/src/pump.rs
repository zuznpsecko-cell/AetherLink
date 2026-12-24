//! TUN<->mux bridge (Phase W3).
//!
//! `DataPump` owns a `MuxManager` plus the 5-tuple<->stream map. TUN bytes
//! go in via `poll_once` (stateless packet<->frame mapping + DNS flow);
//! mux bytes come back via `receive_mux` (DATA/DATAGRAM -> IP packet into
//! TUN). Tamper, unknown ids and non-DATA inbound fail closed: `Err` and
//! nothing is written to TUN.
//!
//! TCP bytes for an app wait in [`Downlink`] until the app has confirmed them.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aetherlink_frame::codec::FrameHeader;
use aetherlink_mux::manager::{MuxManager, SealedFrame};
use aetherlink_netstack::smoltcp_wrapper::{
    build_tcp_packet_window, build_tcp_synack_mss, build_udp_packet, parse_ipv4_packet,
    ParsedPayload, TcpSegment,
};
use aetherlink_netstack::tun::TunPackets;
use aetherlink_protocol::{FrameType, DATA_FLOW_CONTROL, VIRTUAL_DNS_PORT};

use crate::dns_split::DirectRouter;
use crate::downlink::{Downlink, Segment, LONG_QUEUE};
use crate::{ClientError, Result};

/// One tracked flow (client side of the 5-tuple).
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowInfo {
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
    is_udp: bool,
    /// Last packet seen (UDP flows are reaped when it goes stale; TCP
    /// flows end explicitly, on FIN/RST).
    last_seen: Instant,
}

/// Link-local discovery has no business crossing a VPN (TTL 1 by design):
/// multicast/broadcast destinations, mDNS 5353, LLMNR 5355, NetBIOS 137/138,
/// SSDP 1900. Forwarding them only burns server relay timeouts serially and
/// starves real flows past client timeouts (seen live: nslookup drowning in
/// LLMNR/NetBIOS chatter). DNS (53) and everything else pass through.
fn is_discovery_noise(dst: Ipv4Addr, port: u16) -> bool {
    dst.is_multicast()
        || dst.is_broadcast()
        || dst.is_unspecified()
        || matches!(port, 137 | 138 | 5353 | 5355 | 1900)
}

/// 5-tuple key for the TUN->mux direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    is_udp: bool,
}

/// Client-side TCP termination state per 5-tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    /// SYN seen, SYN-ACK emitted, waiting for the completing ACK.
    SynReceived,
    /// Handshake complete; payload flows to/from mux.
    Established,
    /// The app sent FIN: its bytes are all upstream (relay got a
    /// half-close), but the peer may still be answering, so the flow stays
    /// alive for inbound data until the peer ends or the grace expires.
    HalfClosed,
}

/// Grace period for a half-closed flow: long enough for any target to
/// answer a finished request, short enough that abandoned flows do not
/// pin their mux id (ids are the one scarce resource here).
const HALF_CLOSED_GRACE: Duration = Duration::from_secs(120);

/// Idle time after which a UDP flow is forgotten. DNS and the like come
/// and go in milliseconds; a flow silent this long is over (and its mux
/// id is worth more than the guess that it might return).
const UDP_IDLE_GRACE: Duration = Duration::from_secs(300);

/// How often stale flows are looked for (a poll-time scan, not per packet).
const REAP_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum TCP payload size advertised in `SYN-ACK` and used when chunking
/// downstream server replies into Wintun IPv4 packets (`20 + 20 + 1360 = 1400B`,
/// fitting safely inside the default `1420B` TUN MTU and PPPoE/LTE links).
pub const TCP_MSS: usize = 1360;

/// Global safety cap on sealed frames held across all flows in `in_flight`
/// (`2048 * 1360 ≈ 2.78 MiB`, comfortably supporting >220 Mbps WAN BDP
/// without excessive upload bufferbloat).
const PENDING_FRAMES_MAX: usize = 2048;

/// Per-TCP-stream cap on queued upload frames (`256 * 1360 ≈ 348 KiB`),
/// shrinking that stream's advertised `RCV.WND` smoothly to `0` before loss
/// while leaving full window open for interactive control streams & DNS.
const PER_FLOW_FRAMES_MAX: usize = 256;

/// Maximum plaintext per upstream `DATA` frame so even jumbo segments stay
/// well below wire caps.
const MAX_DATA_CHUNK: usize = 16_384;

/// Duplicate ACKs emitted per out-of-order burst to trigger RFC 5681 Fast
/// Retransmit (`DupAckThreshold = 3`) without ACK storms.
const MAX_DUPACKS_PER_GAP: u8 = 4;

/// Step of the downlink timers, and the pause after the TUN refused a packet.
const DOWNLINK_TICK: Duration = Duration::from_millis(50);

/// Room for the downlink queues of all apps that read too slowly. One of them
/// may fill an eighth of what is left, so the more there are, the less each gets.
const QUEUES_ROOM: usize = 16 * 1024 * 1024;

/// Cap on all downlink queues together if the server does not obey
/// WINDOW_UPDATE. Beyond it the longest one is given up.
const QUEUES_MAX: usize = 48 * 1024 * 1024;

/// The same if it does. It should not get there: this has to be more than what
/// is on its way until the server hears of its limits. At 1 Gbit/s and 150 ms
/// a hundred slow downloads at once came to 95 MiB.
const LIMITED_QUEUES_MAX: usize = 128 * 1024 * 1024;

/// One terminated TCP flow: the app completes TCP against us, only payload
/// crosses the mux (OPEN once, then DATA per segment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpFlow {
    key: FlowKey,
    /// Mux stream id, allocated on first payload (None until then).
    id: Option<u16>,
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
    /// Client initial sequence (from SYN).
    client_isn: u32,
    /// Our initial sequence (SYN-ACK); [`Downlink`] counts on from it.
    server_iss: u32,
    /// Contiguous in-order payload bytes accepted from the client (`RCV.NXT`).
    client_bytes: u32,
    /// Number of sealed frames belonging to this flow currently in `in_flight`.
    queued_frames: usize,
    /// Duplicate ACKs emitted for the current sequence gap.
    dupacks: u8,
    state: TcpState,
    /// When the app half-closed (`None` while it can still send).
    closed_at: Option<Instant>,
}

impl TcpFlow {
    /// Expected next sequence number (`RCV.NXT`) from the client, including `+1`
    /// once the client's `FIN` has been accepted.
    #[must_use]
    fn expected_client_seq(&self) -> u32 {
        let fin = u32::from(self.state == TcpState::HalfClosed);
        self.client_isn
            .wrapping_add(1)
            .wrapping_add(self.client_bytes)
            .wrapping_add(fin)
    }

    /// Cumulative `ack_num` to advertise on pure ACKs / window updates.
    /// Always matches `RCV.NXT` so the OS TCP stack never enters a stale-ACK
    /// retransmission livelock on high-RTT WAN links.
    #[must_use]
    fn ack_seq(&self) -> u32 {
        self.expected_client_seq()
    }
}

/// Control frame without an AEAD body (PING, RST, WINDOW_UPDATE): the outer
/// TLS protects it, and its generation is no nonce input, so 0 is correct.
fn control_frame(frame_type: FrameType, stream_id: u16, value: u32) -> SealedFrame {
    let mut body = vec![0u8; 16];
    body[..4].copy_from_slice(&value.to_be_bytes());
    SealedFrame {
        header: FrameHeader {
            length: 16,
            frame_type,
            flags: 0,
            stream_id,
            sequence: 0,
            generation: 0,
        },
        ciphertext: body,
    }
}

/// Terminating bridge between TUN packets and sealed mux frames.
pub struct DataPump {
    mux: MuxManager,
    /// Seal key (client->server).
    tx: [u8; 32],
    /// Open key (server->client).
    rx: [u8; 32],
    pad: usize,
    by_tuple: HashMap<FlowKey, u16>,
    by_id: HashMap<u16, FlowInfo>,
    tcp: HashMap<FlowKey, TcpFlow>,
    tcp_by_id: HashMap<u16, FlowKey>,
    iss_next: u32,
    /// Next sweep for stale flows (half-closed TCP, idle UDP).
    next_reap: Instant,
    /// FIFO metadata for every sealed frame returned by `poll_once` that has
    /// not yet been passed to `frames_written`. `Some(fk)` decrements that
    /// flow's `queued_frames` and triggers a window-update `ACK` as frames
    /// drain into the outer TLS socket.
    in_flight: VecDeque<Option<FlowKey>>,
    /// Flows whose accepted bytes or reopened window deserve an ACK on `flush_acks`.
    ack_pending: Vec<FlowKey>,
    /// Flows held back at zero window; reopened as soon as buffer room returns.
    throttled: Vec<FlowKey>,
    /// What each app still has to receive. An entry outlives its flow until
    /// the app has confirmed the last byte and the FIN.
    downlink: HashMap<FlowKey, Downlink>,
    /// Next run of the downlink timers.
    next_tick: Instant,
    /// The TUN refused a packet: no downlink segments before this time.
    tun_retry_at: Option<Instant>,
    /// The server obeys WINDOW_UPDATE ([`DATA_FLOW_CONTROL`]); older ones end
    /// the session on it.
    flow_control: bool,
    /// Optional lazy DNS split (domain rules / RU preset): observes DNS
    /// answers before they reach TUN and installs direct host routes.
    router: Option<Arc<DirectRouter>>,
}

impl DataPump {
    /// Create with one symmetric key (tests, loopback).
    #[must_use]
    pub fn new(key: [u8; 32], pad_multiple: usize) -> Self {
        Self::new_split(key, key, pad_multiple)
    }

    /// Create with session traffic keys (`tx` seals, `rx` opens).
    #[must_use]
    pub fn new_split(tx: [u8; 32], rx: [u8; 32], pad_multiple: usize) -> Self {
        Self::with_mux(MuxManager::new(), tx, rx, pad_multiple)
    }

    /// Reuse an established session mux (post-handshake) with traffic keys.
    ///
    /// The handshake mux is fresh, so no sequence state is lost; the pump
    /// keeps learning 5-tuples from TUN packets as usual.
    #[must_use]
    pub fn with_mux(mux: MuxManager, tx: [u8; 32], rx: [u8; 32], pad_multiple: usize) -> Self {
        Self::with_mux_router(mux, tx, rx, pad_multiple, None)
    }

    /// [`Self::with_mux`] plus a lazy DNS split for domain rules / RU preset.
    #[must_use]
    pub fn with_mux_router(
        mux: MuxManager,
        tx: [u8; 32],
        rx: [u8; 32],
        pad_multiple: usize,
        router: Option<Arc<DirectRouter>>,
    ) -> Self {
        Self {
            mux,
            tx,
            rx,
            pad: pad_multiple,
            by_tuple: HashMap::new(),
            by_id: HashMap::new(),
            tcp: HashMap::new(),
            tcp_by_id: HashMap::new(),
            iss_next: 1_000_000,
            next_reap: Instant::now() + REAP_INTERVAL,
            in_flight: VecDeque::new(),
            ack_pending: Vec::new(),
            throttled: Vec::new(),
            downlink: HashMap::new(),
            next_tick: Instant::now() + DOWNLINK_TICK,
            tun_retry_at: None,
            flow_control: false,
            router,
        }
    }

    /// Rebind the pump to a freshly handshaked outer TLS session after a
    /// transport reset (`WSAECONNRESET` / middlebox drop / server restart).
    ///
    /// Emits a clean local TCP `RST` toward TUN for each open inner TCP flow
    /// tied to the dead mux session (so local applications immediately retry
    /// instead of hanging until timeout) and installs the new session keys/mux
    /// without tearing down the OS TUN interface, routes, or DNS. Streams the
    /// server had already finished keep delivering what is still queued.
    pub fn reset_transport(
        &mut self,
        mux: MuxManager,
        tx: [u8; 32],
        rx: [u8; 32],
        tun: &mut dyn TunPackets,
    ) {
        for flow in self.tcp.values() {
            let rst = build_tcp_packet_window(
                flow.server_ip,
                flow.client_ip,
                flow.server_port,
                flow.client_port,
                false,
                true,
                false,
                false,
                true,
                self.send_next(flow),
                flow.expected_client_seq(),
                0,
                &[],
            );
            let _ = tun.send_packet(&rst);
        }
        self.downlink.retain(|fk, _| !self.tcp.contains_key(fk));
        self.flow_control = false;
        self.mux = mux;
        self.tx = tx;
        self.rx = rx;
        self.by_tuple.clear();
        self.by_id.clear();
        self.tcp.clear();
        self.tcp_by_id.clear();
        self.in_flight.clear();
        self.ack_pending.clear();
        self.throttled.clear();
    }

    /// Record a frame emitted toward the wire so `in_flight` tracks output 1:1.
    fn push_frame(
        &mut self,
        frames: &mut Vec<SealedFrame>,
        frame: SealedFrame,
        meta: Option<FlowKey>,
    ) {
        frames.push(frame);
        self.in_flight.push_back(meta);
    }

    /// Allocate our next server sequence number (deterministic counter).
    fn next_iss(&mut self) -> u32 {
        let iss = self.iss_next;
        self.iss_next = self.iss_next.wrapping_add(1);
        iss
    }

    /// Next sequence number toward the app (`SND.NXT`).
    fn send_next(&self, flow: &TcpFlow) -> u32 {
        self.downlink
            .get(&flow.key)
            .map_or(flow.server_iss.wrapping_add(1), Downlink::next_seq)
    }

    /// Run `act` on the downlink of `fk` with a writer for its segments.
    fn with_downlink<T>(
        &mut self,
        fk: &FlowKey,
        now: Instant,
        tun: &mut dyn TunPackets,
        act: impl FnOnce(&mut Downlink, &mut dyn FnMut(Segment<'_>) -> bool) -> T,
    ) -> Option<T> {
        let current = self
            .tcp
            .get(fk)
            .map(|flow| (flow.ack_seq(), self.adv_window_for(flow)));
        let link = self.downlink.get_mut(fk)?;
        if let Some(last_ack) = current {
            link.last_ack = last_ack;
        }
        let (ack_num, window) = link.last_ack;
        let tun_retry_at = &mut self.tun_retry_at;
        let mut write = |seg: Segment<'_>| {
            // A refused write can take a second (Linux, Android), so one is
            // enough: the other flows wait for the next tick as well.
            if tun_retry_at.is_some_and(|at| now < at) {
                return false;
            }
            let pkt = build_tcp_packet_window(
                fk.dst,
                fk.src,
                fk.dst_port,
                fk.src_port,
                false,
                true,
                seg.psh,
                seg.fin,
                false,
                seg.seq,
                ack_num,
                window,
                seg.payload,
            );
            let sent = tun.send_packet(&pkt);
            if let Err(e) = &sent {
                aetherlink_netstack::debug_log(&format!(
                    "pump: tcp {}:{} segment refused by the TUN: {e}, kept",
                    fk.src, fk.src_port
                ));
                *tun_retry_at = Some(Instant::now() + DOWNLINK_TICK);
            }
            sent.is_ok()
        };
        Some(act(link, &mut write))
    }

    /// Does a download wait for an ACK that is due any moment? The pump thread
    /// must not sleep then, see [`Downlink::expects_room`].
    pub(crate) fn expects_ack(&self, now: Instant) -> bool {
        self.downlink.values().any(|link| link.expects_room(now))
    }

    /// The app confirmed bytes or moved its window: go on sending.
    fn on_app_ack(&mut self, fk: &FlowKey, seg: &TcpSegment, tun: &mut dyn TunPackets) {
        let now = Instant::now();
        let bare = seg.payload.is_empty() && !seg.fin;
        self.with_downlink(fk, now, tun, |link, write| {
            link.on_ack(seg.ack_num, seg.window, bare, now, write);
        });
        let Some(link) = self.downlink.get(fk) else {
            return;
        };
        if link.is_done() && !self.tcp.contains_key(fk) {
            self.downlink.remove(fk);
        }
    }

    /// Repeat what stayed unanswered, retry what the TUN refused, give up on
    /// apps that are gone.
    fn run_downlink_timers(
        &mut self,
        now: Instant,
        tun: &mut dyn TunPackets,
        out: &mut Vec<SealedFrame>,
    ) {
        let due: Vec<FlowKey> = self
            .downlink
            .iter()
            .filter(|(_, link)| link.is_due(now))
            .map(|(fk, _)| *fk)
            .collect();
        for fk in due {
            let answers =
                self.with_downlink(&fk, now, tun, |link, write| link.on_timer(now, write));
            if answers == Some(false) {
                self.reset_flow(&fk, "the app does not answer", tun, out);
            }
        }
    }

    /// Keep the downlink queues short: tell the server how much it may send on
    /// the streams whose apps read too slowly.
    fn limit_streams(&mut self, tun: &mut dyn TunPackets, out: &mut Vec<SealedFrame>) {
        let mut total: usize = self.downlink.values().map(Downlink::queued).sum();
        let max = if self.flow_control {
            LIMITED_QUEUES_MAX
        } else {
            QUEUES_MAX
        };
        while total > max {
            let queues = self.downlink.iter().map(|(fk, link)| (link.queued(), *fk));
            let Some((queued, fk)) = queues.max_by_key(|(queued, _)| *queued) else {
                break;
            };
            total -= queued;
            self.reset_flow(&fk, "too much unread data", tun, out);
        }
        if !self.flow_control {
            return;
        }
        let share = (QUEUES_ROOM.saturating_sub(total) / 8).max(LONG_QUEUE);
        let mut limits = Vec::new();
        // Without a stream id the server has nothing left to send.
        for flow in self.tcp.values() {
            if let (Some(id), Some(link)) = (flow.id, self.downlink.get_mut(&flow.key)) {
                limits.extend(link.next_limit(share).map(|limit| (id, limit)));
            }
        }
        for (id, limit) in limits {
            let frame = control_frame(FrameType::WindowUpdate, id, limit);
            self.push_frame(out, frame, None);
        }
    }

    /// Give up on a flow: RST to the app and, if the stream lives, the server.
    fn reset_flow(
        &mut self,
        fk: &FlowKey,
        why: &str,
        tun: &mut dyn TunPackets,
        out: &mut Vec<SealedFrame>,
    ) {
        aetherlink_netstack::debug_log(&format!(
            "pump: tcp {}:{} -> {}:{} reset: {why}",
            fk.src, fk.src_port, fk.dst, fk.dst_port
        ));
        if let Some(link) = self.downlink.get(fk) {
            let rst = build_tcp_packet_window(
                fk.dst,
                fk.src,
                fk.dst_port,
                fk.src_port,
                false,
                true,
                false,
                false,
                true,
                link.next_seq(),
                link.last_ack.0,
                0,
                &[],
            );
            let _ = tun.send_packet(&rst);
        }
        out.extend(self.forget_tcp(fk, true));
    }

    /// Give up the UDP flow silent the longest if every stream id is taken.
    /// The RST returned has to go out before the OPEN that needs the room.
    fn make_room(&mut self) -> Option<SealedFrame> {
        let id = self.mux.make_room()?;
        self.by_id.remove(&id);
        self.by_tuple.retain(|_, flow_id| *flow_id != id);
        aetherlink_netstack::debug_log(&format!("pump: ids used up, idle udp id={id} closed"));
        Some(control_frame(FrameType::Rst, id, 0))
    }

    /// Seal the upstream half-close signal for a flow (one empty DATA).
    ///
    /// An empty payload never occurs on the wire from a live sender (pure
    /// ACKs are filtered out), so the relay can read it unambiguously as
    /// "this stream is finished, shut the target socket down".
    fn close_signal(&mut self, frames: &mut Vec<SealedFrame>, flow: &TcpFlow) {
        let Some(id) = flow.id else {
            return;
        };
        if !self.mux.is_open(id) {
            return;
        }
        match self.mux.seal_data(&self.tx, id, &[], self.pad) {
            Ok(sealed) => self.push_frame(frames, sealed, None),
            Err(e) => {
                aetherlink_netstack::debug_log(&format!(
                    "pump: close signal id={id} seal failed: {e}"
                ));
            }
        }
    }

    /// Forward one in-order payload upstream: OPEN the mux stream on first
    /// sight, then one or more DATA frames (chunked to `MAX_DATA_CHUNK`),
    /// tracking per-flow queued frames so `RCV.WND` paces `tcpip.sys` smoothly.
    ///
    /// On any failure before mutating `flow.client_bytes`, the flow is restored
    /// before returning `Err`, so the caller inserts it only on success.
    fn seal_payload(
        &mut self,
        fk: &FlowKey,
        flow: &mut TcpFlow,
        payload: &[u8],
    ) -> Result<Vec<SealedFrame>> {
        let mut open_frame = None;
        let mut evicted = None;
        if flow.id.is_none() {
            evicted = self.make_room();
            let id = match self
                .mux
                .open_tcp(&flow.server_ip.to_string(), flow.server_port)
            {
                Ok(id) => id,
                Err(e) => {
                    self.tcp.insert(*fk, *flow);
                    return Err(e.into());
                }
            };
            aetherlink_netstack::debug_log(&format!(
                "pump: tcp open id={id} -> {dst}:{dport}",
                dst = flow.server_ip,
                dport = flow.server_port,
            ));
            let open = match self.mux.seal_open_tcp(&self.tx, id, self.pad) {
                Ok(f) => f,
                Err(e) => {
                    let _ = self.mux.close(id);
                    self.tcp.insert(*fk, *flow);
                    return Err(e.into());
                }
            };
            self.by_tuple.insert(*fk, id);
            self.by_id.insert(
                id,
                FlowInfo {
                    client_ip: flow.client_ip,
                    client_port: flow.client_port,
                    server_ip: flow.server_ip,
                    server_port: flow.server_port,
                    is_udp: false,
                    last_seen: Instant::now(),
                },
            );
            self.tcp_by_id.insert(id, *fk);
            flow.id = Some(id);
            open_frame = Some(open);
        }
        let id = flow.id.expect("just opened");
        let mut data_frames = Vec::with_capacity(payload.chunks(MAX_DATA_CHUNK).len().max(1));
        for chunk in payload.chunks(MAX_DATA_CHUNK) {
            match self.mux.seal_data(&self.tx, id, chunk, self.pad) {
                Ok(f) => data_frames.push(f),
                Err(e) => {
                    self.tcp.insert(*fk, *flow);
                    return Err(e.into());
                }
            }
        }
        flow.client_bytes = flow.client_bytes.wrapping_add(payload.len() as u32);
        let mut frames = Vec::with_capacity(2 + data_frames.len());
        for open in evicted.into_iter().chain(open_frame) {
            self.push_frame(&mut frames, open, None);
        }
        for data in data_frames {
            flow.queued_frames = flow.queued_frames.saturating_add(1);
            self.push_frame(&mut frames, data, Some(*fk));
        }
        self.push_ack(*fk);
        Ok(frames)
    }

    /// Receive window (bytes) offered to a specific TCP stream, bounded by both
    /// per-flow queued frames (`PER_FLOW_FRAMES_MAX`) and global `PENDING_FRAMES_MAX`.
    #[must_use]
    fn adv_window_for(&self, flow: &TcpFlow) -> u16 {
        let global_free = PENDING_FRAMES_MAX.saturating_sub(self.in_flight.len());
        let flow_free = PER_FLOW_FRAMES_MAX.saturating_sub(flow.queued_frames);
        let slots = global_free.min(flow_free);
        u16::try_from(slots.saturating_mul(TCP_MSS)).unwrap_or(u16::MAX)
    }

    fn push_ack(&mut self, fk: FlowKey) {
        if !self.ack_pending.contains(&fk) {
            self.ack_pending.push(fk);
        }
    }

    /// Admission control: is there room in both the per-flow and global upload
    /// queues for one more segment? If full, queues a zero-window ACK so
    /// `tcpip.sys` Zero-Window Probes receive an immediate RFC 9293 reply, and
    /// marks the flow for window-update ACKs as soon as queued frames drain.
    fn admit(&mut self, fk: &FlowKey, flow: &TcpFlow) -> bool {
        if self.in_flight.len() < PENDING_FRAMES_MAX && flow.queued_frames < PER_FLOW_FRAMES_MAX {
            return true;
        }
        if !self.throttled.contains(fk) {
            self.throttled.push(*fk);
        }
        self.push_ack(*fk);
        false
    }

    /// `n` sealed frames have actually entered the outer wire writer:
    /// release their per-flow queue slots and schedule fresh window-update ACKs.
    pub fn frames_written(&mut self, n: usize) {
        for _ in 0..n {
            let Some(meta) = self.in_flight.pop_front() else {
                break;
            };
            if let Some(fk) = meta {
                if let Some(flow) = self.tcp.get_mut(&fk) {
                    flow.queued_frames = flow.queued_frames.saturating_sub(1);
                    flow.dupacks = 0;
                }
                self.push_ack(fk);
            }
        }
    }

    /// Confirm accepted bytes + current receive window to active flows, and
    /// reopen any throttled flows once their receive window becomes non-zero.
    pub fn flush_acks(&mut self, tun: &mut dyn TunPackets) {
        let mut flows = std::mem::take(&mut self.ack_pending);
        if !self.throttled.is_empty() {
            let prev = std::mem::take(&mut self.throttled);
            let mut still_closed = Vec::new();
            for fk in prev {
                let open = self
                    .tcp
                    .get(&fk)
                    .is_some_and(|f| self.adv_window_for(f) > 0);
                if open {
                    if !flows.contains(&fk) {
                        flows.push(fk);
                    }
                } else if self.tcp.contains_key(&fk) {
                    still_closed.push(fk);
                }
            }
            self.throttled = still_closed;
        }
        for fk in &flows {
            if let Err(e) = self.emit_ack(fk, tun) {
                aetherlink_netstack::debug_log(&format!("pump: tcp ack send failed: {e}"));
            }
        }
    }

    /// One cumulative ACK toward the app carrying `RCV.NXT` and `adv_window_for`.
    fn emit_ack(&mut self, fk: &FlowKey, tun: &mut dyn TunPackets) -> Result<()> {
        let Some(flow) = self.tcp.get(fk).copied() else {
            return Ok(());
        };
        let win = self.adv_window_for(&flow);
        if win < TCP_MSS as u16 && !self.throttled.contains(fk) {
            self.throttled.push(*fk);
        }
        let pkt = build_tcp_packet_window(
            flow.server_ip,
            flow.client_ip,
            flow.server_port,
            flow.client_port,
            false,
            true,
            false,
            false,
            false,
            self.send_next(&flow),
            flow.ack_seq(),
            win,
            &[],
        );
        tun.send_packet(&pkt).map_err(|e| e.into())
    }

    /// Emit a SYN-ACK (with explicit MSS and receive window) toward TUN.
    fn send_synack(&self, flow: &TcpFlow, tun: &mut dyn TunPackets) -> Result<()> {
        let synack = build_tcp_synack_mss(
            flow.server_ip,
            flow.client_ip,
            flow.server_port,
            flow.client_port,
            flow.server_iss,
            flow.client_isn.wrapping_add(1),
            self.adv_window_for(flow),
            TCP_MSS as u16,
        );
        tun.send_packet(&synack)?;
        Ok(())
    }

    /// Forget a TCP flow everywhere.
    fn forget_tcp(&mut self, fk: &FlowKey, announce: bool) -> Vec<SealedFrame> {
        let mut out = Vec::new();
        self.downlink.remove(fk);
        let Some(flow) = self.tcp.remove(fk) else {
            return out;
        };
        aetherlink_netstack::debug_log(&format!(
            "pump: tcp flow {}:{} -> {}:{} forgotten (state {:?})",
            flow.client_ip, flow.client_port, flow.server_ip, flow.server_port, flow.state
        ));
        if let Some(id) = flow.id {
            self.tcp_by_id.remove(&id);
            self.by_id.remove(&id);
            self.by_tuple.remove(fk);
            if announce && self.mux.is_open(id) {
                // Emit a true per-stream `FrameType::Rst` so the server immediately
                // tears down its upstream relay worker & socket instead of merely
                // half-closing `Shutdown::Write` (which left aborted 25 MB Speedtest
                // downloads flooding the outer TLS link throughout the Upload phase).
                self.push_frame(&mut out, control_frame(FrameType::Rst, id, 0), None);
            }
            let _ = self.mux.close(id);
        }
        out
    }

    /// Forget half-closed flows whose peer never answered (bounds id use).
    /// While the app still has bytes to read, the downlink timers decide.
    fn reap_half_closed(&mut self, now: Instant) -> Vec<SealedFrame> {
        let mut out = Vec::new();
        let stale: Vec<FlowKey> = self
            .tcp
            .values()
            .filter(|f| {
                f.closed_at
                    .is_some_and(|t| now.duration_since(t) > HALF_CLOSED_GRACE)
                    && self
                        .downlink
                        .get(&f.key)
                        .is_none_or(|link| link.queued() == 0)
            })
            .map(|f| f.key)
            .collect();
        for fk in stale {
            out.extend(self.forget_tcp(&fk, false));
        }
        out
    }

    /// Forget UDP flows that went silent (bounds id use: every DNS query
    /// used to keep its id for the whole session). The server hears it too:
    /// it cannot know that a UDP flow is over, and its table is just as small.
    fn reap_idle_udp(&mut self, now: Instant) -> Vec<SealedFrame> {
        let mut out = Vec::new();
        let stale: Vec<(FlowKey, u16)> = self
            .by_tuple
            .iter()
            .filter(|(fk, id)| {
                fk.is_udp
                    && self
                        .by_id
                        .get(id)
                        .is_some_and(|f| now.duration_since(f.last_seen) > UDP_IDLE_GRACE)
            })
            .map(|(fk, id)| (*fk, *id))
            .collect();
        for (fk, id) in stale {
            self.by_tuple.remove(&fk);
            self.by_id.remove(&id);
            let _ = self.mux.close(id);
            self.push_frame(&mut out, control_frame(FrameType::Rst, id, 0), None);
        }
        out
    }

    /// Drain all queued TUN packets, returning sealed frames upstream.
    ///
    /// New 5-tuples yield OPEN (seq 0) + first DATA/DATAGRAM; known TCP
    /// flows with empty payload (pure ACKs) yield nothing; truncated or
    /// unsupported packets are dropped fail-closed. An error ends the drain;
    /// it is returned only if there are no frames that would be lost with it.
    pub fn poll_once(&mut self, tun: &mut dyn TunPackets) -> Result<Vec<SealedFrame>> {
        // Sweep for finished flows once a second: ids are a scarce
        // resource (the mux caps them) and a session outlives thousands
        // of connections.
        let now = Instant::now();
        let mut out = Vec::new();
        if now >= self.next_reap {
            self.next_reap = now + REAP_INTERVAL;
            out.extend(self.reap_half_closed(now));
            out.extend(self.reap_idle_udp(now));
        }
        let drained = loop {
            match tun.try_recv() {
                Ok(Some(raw)) => match self.pump_one(&raw, tun) {
                    Ok(frames) => out.extend(frames.into_iter().flatten()),
                    Err(e) => break Err(e),
                },
                Ok(None) => break Ok(()),
                Err(e) => break Err(e.into()),
            }
        };
        if now >= self.next_tick {
            self.next_tick = now + DOWNLINK_TICK;
            self.run_downlink_timers(now, tun, &mut out);
            self.limit_streams(tun, &mut out);
        }
        match drained {
            Err(e) if out.is_empty() => Err(e),
            Err(e) => {
                aetherlink_netstack::debug_log(&format!("pump: tun drain error: {e}"));
                Ok(out)
            }
            Ok(()) => Ok(out),
        }
    }

    fn pump_one(
        &mut self,
        raw: &[u8],
        tun: &mut dyn TunPackets,
    ) -> Result<Option<Vec<SealedFrame>>> {
        let parsed = match parse_ipv4_packet(raw) {
            Ok(p) => p,
            Err(e) => {
                aetherlink_netstack::debug_log(&format!("pump: drop truncated packet: {e}"));
                return Ok(None);
            }
        };
        match parsed.payload {
            ParsedPayload::Tcp(seg) => {
                if parsed.dst.is_multicast()
                    || parsed.dst.is_broadcast()
                    || parsed.dst.is_unspecified()
                {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: drop tcp to non-unicast {}",
                        parsed.dst
                    ));
                    return Ok(None);
                }
                let fk = FlowKey {
                    src: parsed.src,
                    src_port: seg.src_port,
                    dst: parsed.dst,
                    dst_port: seg.dst_port,
                    is_udp: false,
                };
                // RST forgets the flow and tells the relay to close: an
                // abandoned stream would otherwise hold a socket, a thread
                // and a mux id until the target's own timeout.
                if seg.rst {
                    let frames = self.forget_tcp(&fk, true);
                    return Ok(Some(frames));
                }
                // Before the lookup below: the app keeps confirming bytes
                // after the server has ended the flow.
                if seg.ack && !seg.syn {
                    self.on_app_ack(&fk, &seg, tun);
                }
                // Bare SYN on an unknown flow opens termination.
                if !self.tcp.contains_key(&fk) {
                    if seg.syn && !seg.ack {
                        let iss = self.next_iss();
                        let peer_mss = seg
                            .mss
                            .map(|m| usize::from(m).clamp(536, TCP_MSS))
                            .unwrap_or(TCP_MSS);
                        let mut flow = TcpFlow {
                            key: fk,
                            id: None,
                            client_ip: parsed.src,
                            client_port: seg.src_port,
                            server_ip: parsed.dst,
                            server_port: seg.dst_port,
                            client_isn: seg.seq,
                            server_iss: iss,
                            client_bytes: 0,
                            queued_frames: 0,
                            dupacks: 0,
                            state: TcpState::SynReceived,
                            closed_at: None,
                        };
                        self.send_synack(&flow, tun)?;
                        // Replaces what an earlier connection of this port
                        // may have left undelivered.
                        self.downlink
                            .insert(fk, Downlink::new(iss, peer_mss, seg.window));
                        aetherlink_netstack::debug_log(&format!(
                            "pump: tcp synack {src}:{sport} -> {dst}:{dport} mss={TCP_MSS}",
                            src = parsed.src,
                            sport = seg.src_port,
                            dst = parsed.dst,
                            dport = seg.dst_port,
                        ));
                        // SYN carrying payload (fast-open style): forward it
                        // now instead of waiting for the completing ACK.
                        if !seg.payload.is_empty() {
                            let frames = self.seal_payload(&fk, &mut flow, &seg.payload)?;
                            self.tcp.insert(fk, flow);
                            return Ok(Some(frames));
                        }
                        self.tcp.insert(fk, flow);
                    }
                    return Ok(None);
                }
                // Duplicate SYN (lost SYN-ACK): resend it borrowing only,
                // so a failed send cannot desync the tables.
                if seg.syn && !seg.ack {
                    if let Some(flow) = self.tcp.get(&fk) {
                        if seg.seq == flow.client_isn {
                            let flow = *flow;
                            self.send_synack(&flow, tun)?;
                            return Ok(None);
                        }
                    }
                    return Ok(None);
                }
                let mut flow = self.tcp.remove(&fk).expect("checked above");
                // Completing ACK moves SynReceived -> Established.
                if flow.state == TcpState::SynReceived {
                    if seg.ack && !seg.syn && seg.ack_num == flow.server_iss.wrapping_add(1) {
                        flow.state = TcpState::Established;
                    } else {
                        self.tcp.insert(fk, flow);
                        return Ok(None);
                    }
                }
                // Half-closed: the app already sent FIN; re-ACK retransmitted
                // FINs, ignore late payload, and keep inbound open until the
                // upstream peer finishes answering.
                if flow.state == TcpState::HalfClosed {
                    let fin_seq = flow
                        .client_isn
                        .wrapping_add(1)
                        .wrapping_add(flow.client_bytes);
                    self.tcp.insert(fk, flow);
                    if seg.fin && seg.seq.wrapping_add(seg.payload.len() as u32) == fin_seq {
                        self.emit_ack(&fk, tun)?;
                    }
                    return Ok(None);
                }
                // Pure ACKs/keepalives without FIN: silence.
                if seg.payload.is_empty() && !seg.fin {
                    self.tcp.insert(fk, flow);
                    return Ok(None);
                }
                // Strictly validate sequence order BEFORE forwarding payload
                // or accepting FIN:
                // - Overlapping retransmit (`seg.seq < expected < seg_end`):
                //   trim the already-accepted prefix and process the new suffix.
                // - Pure duplicate / keep-alive (`seg_end <= expected`):
                //   drop duplicate payload and queue a fresh `RCV.NXT` ACK.
                // - Future seq (`seg.seq > expected`): emit up to 4 Duplicate
                //   ACKs for RFC 5681 Fast Retransmit and hold premature FINs.
                let expected = flow
                    .client_isn
                    .wrapping_add(1)
                    .wrapping_add(flow.client_bytes);
                let delta = expected.wrapping_sub(seg.seq) as i32;
                let payload_slice: &[u8] = if delta == 0 {
                    &seg.payload
                } else if delta > 0 {
                    let seen = delta as usize;
                    if seen < seg.payload.len() {
                        &seg.payload[seen..]
                    } else {
                        self.tcp.insert(fk, flow);
                        self.push_ack(fk);
                        return Ok(None);
                    }
                } else {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: tcp id={} out-of-order (seq {} vs expected {expected}), dupack",
                        flow.id.unwrap_or(u16::MAX),
                        seg.seq
                    ));
                    if flow.dupacks < MAX_DUPACKS_PER_GAP {
                        flow.dupacks += 1;
                        self.tcp.insert(fk, flow);
                        let _ = self.emit_ack(&fk, tun);
                    } else {
                        self.tcp.insert(fk, flow);
                    }
                    return Ok(None);
                };
                flow.dupacks = 0;
                // FIN (now verified in-order): forward trailing payload if
                // any, then acknowledge half-close (`ACK` only when an
                // upstream mux stream is open so the OS socket enters
                // `FIN_WAIT_2` and can still receive `HTTP 200 OK` without
                // resetting; `FIN+ACK` when closing an unused bare flow).
                if seg.fin {
                    let mut frames = Vec::new();
                    if !payload_slice.is_empty() {
                        frames.extend(self.seal_payload(&fk, &mut flow, payload_slice)?);
                    }
                    flow.state = TcpState::HalfClosed;
                    flow.closed_at = Some(Instant::now());
                    if flow.id.is_none() {
                        self.tcp.insert(fk, flow);
                        let now = Instant::now();
                        self.with_downlink(&fk, now, tun, |link, write| {
                            link.finish();
                            link.send(now, write);
                        });
                        return Ok(None);
                    }
                    self.close_signal(&mut frames, &flow);
                    self.tcp.insert(fk, flow);
                    // Not worth an error, which would lose `frames`: without
                    // the ACK the app repeats its FIN and gets another one.
                    if let Err(e) = self.emit_ack(&fk, tun) {
                        aetherlink_netstack::debug_log(&format!("pump: fin ack send failed: {e}"));
                    }
                    return Ok(Some(frames));
                }
                // Upload buffer full: hold back without advancing sequence and
                // schedule a zero-window ACK so `tcpip.sys` cleanly waits for
                // our window-update ACK instead of stalling on unanswered RTOs.
                if !self.admit(&fk, &flow) {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: tcp id={} upload buffer full ({} flow / {} total), holding",
                        flow.id.unwrap_or(u16::MAX),
                        flow.queued_frames,
                        self.in_flight.len()
                    ));
                    self.tcp.insert(fk, flow);
                    return Ok(None);
                }
                let frames = self.seal_payload(&fk, &mut flow, payload_slice)?;
                self.tcp.insert(fk, flow);
                Ok(Some(frames))
            }
            ParsedPayload::Udp(dgram) => {
                if is_discovery_noise(parsed.dst, dgram.dst_port) {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: drop discovery udp to {}:{}",
                        parsed.dst, dgram.dst_port
                    ));
                    return Ok(None);
                }
                let fk = FlowKey {
                    src: parsed.src,
                    src_port: dgram.src_port,
                    dst: parsed.dst,
                    dst_port: dgram.dst_port,
                    is_udp: true,
                };
                let mut frames = Vec::with_capacity(2);
                if let Some(&id) = self.by_tuple.get(&fk) {
                    if let Some(info) = self.by_id.get_mut(&id) {
                        info.last_seen = Instant::now();
                    }
                    let sealed = self
                        .mux
                        .seal_datagram(&self.tx, id, &dgram.payload, self.pad)?;
                    self.push_frame(&mut frames, sealed, None);
                    Ok(Some(frames))
                } else {
                    let evicted = self.make_room();
                    let id = self.mux.open_udp(&parsed.dst.to_string(), dgram.dst_port)?;
                    aetherlink_netstack::debug_log(&format!(
                        "pump: new udp {src}:{sport} -> {dst}:{dport} id={id}",
                        src = parsed.src,
                        sport = dgram.src_port,
                        dst = parsed.dst,
                        dport = dgram.dst_port,
                    ));
                    self.by_tuple.insert(fk, id);
                    self.by_id.insert(
                        id,
                        FlowInfo {
                            client_ip: parsed.src,
                            client_port: dgram.src_port,
                            server_ip: parsed.dst,
                            server_port: dgram.dst_port,
                            is_udp: true,
                            last_seen: Instant::now(),
                        },
                    );
                    let open = self.mux.seal_open_udp(&self.tx, id, self.pad)?;
                    let data = self
                        .mux
                        .seal_datagram(&self.tx, id, &dgram.payload, self.pad)?;
                    for frame in evicted.into_iter().chain([open, data]) {
                        self.push_frame(&mut frames, frame, None);
                    }
                    Ok(Some(frames))
                }
            }
        }
    }

    /// Inject one mux frame downstream, emitting IP packet(s) into TUN.
    ///
    /// Only DATA (TCP) and DATAGRAM (UDP) carry packets; an echoed PING is
    /// accepted without one. Anything else, unknown ids, direction mismatches
    /// and AEAD failures return `Err` with nothing written to TUN. TCP bytes
    /// the app has no room for yet, or the TUN refuses, are sent later.
    pub fn receive_mux(
        &mut self,
        header: &FrameHeader,
        ciphertext: &[u8],
        tun: &mut dyn TunPackets,
    ) -> Result<()> {
        match header.frame_type {
            FrameType::Data => {
                let id = header.stream_id;
                let key = *self
                    .tcp_by_id
                    .get(&id)
                    .ok_or_else(|| ClientError::RoutingError(format!("unknown stream {id}")))?;
                let payload = match self.mux.open_data(&self.rx, header, ciphertext) {
                    Ok(payload) => payload,
                    Err(e) => {
                        aetherlink_netstack::debug_log(&format!(
                            "pump: data id={id} open failed: {e}, flow kept"
                        ));
                        return Err(e.into());
                    }
                };
                self.flow_control |= header.flags & DATA_FLOW_CONTROL != 0;
                let Some(flow) = self.tcp.get_mut(&key) else {
                    aetherlink_netstack::debug_log(&format!(
                        "pump: data id={id} without terminated flow, dropped"
                    ));
                    return Err(ClientError::RoutingError(format!(
                        "stream {id} has no terminated flow"
                    )));
                };
                let now = Instant::now();
                if flow.closed_at.is_some() {
                    // Still answering: the half-close grace starts over.
                    flow.closed_at = Some(now);
                }
                // Empty DATA = the relay is done with this stream (clean
                // EOF or a failed relay). Close the app's socket cleanly.
                let ended = payload.is_empty();
                self.with_downlink(&key, now, tun, |link, write| {
                    if ended {
                        link.finish();
                    } else {
                        link.push(&payload);
                    }
                    link.send(now, write);
                });
                if ended {
                    aetherlink_netstack::debug_log(&format!("pump: data id={id} closed by peer"));
                    // The id is free at once; what the app still has to read
                    // stays in `downlink`.
                    self.tcp.remove(&key);
                    self.tcp_by_id.remove(&id);
                    self.by_id.remove(&id);
                    self.by_tuple.remove(&key);
                    let _ = self.mux.close(id);
                }
                Ok(())
            }
            FrameType::UdpDatagram => {
                let flow = self.by_id.get(&header.stream_id).ok_or_else(|| {
                    ClientError::RoutingError(format!("unknown flow {}", header.stream_id))
                })?;
                if !flow.is_udp {
                    return Err(ClientError::RoutingError(format!(
                        "flow {} is tcp, got DATAGRAM",
                        header.stream_id
                    )));
                }
                let payload = match self.mux.open_datagram(&self.rx, header, ciphertext) {
                    Ok(payload) => payload,
                    // Losing a UDP datagram is normal: the peer may resend,
                    // and UDP itself is lossy. Log and keep the flow instead
                    // of propagating, which the caller can only report.
                    Err(e) => {
                        aetherlink_netstack::debug_log(&format!(
                            "pump: datagram id={} open failed: {e}, flow kept",
                            header.stream_id
                        ));
                        return Ok(());
                    }
                };
                let pkt = build_udp_packet(
                    flow.server_ip,
                    flow.client_ip,
                    flow.server_port,
                    flow.client_port,
                    &payload,
                );
                // The answer reaches TUN only after the split had a chance to
                // install the direct route for the addresses it carries.
                if flow.server_port == VIRTUAL_DNS_PORT {
                    if let Some(router) = &self.router {
                        router.observe_dns(&payload);
                    }
                }
                tun.send_packet(&pkt)?;
                Ok(())
            }
            // The server's echo of our keepalive: liveness only, nothing for
            // the TUN (the pump thread tracks it for dead-peer detection).
            FrameType::Ping => Ok(()),
            other => Err(ClientError::RoutingError(format!(
                "inbound frame type {other:?} not allowed"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [17; 32];
    const APP: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);
    const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    #[derive(Default)]
    struct FakeTun {
        inbound: VecDeque<Vec<u8>>,
        outbound: Vec<Vec<u8>>,
    }

    impl TunPackets for FakeTun {
        fn try_recv(&mut self) -> aetherlink_netstack::Result<Option<Vec<u8>>> {
            Ok(self.inbound.pop_front())
        }

        fn send_packet(&mut self, pkt: &[u8]) -> aetherlink_netstack::Result<()> {
            self.outbound.push(pkt.to_vec());
            Ok(())
        }
    }

    impl FakeTun {
        /// Destination ports of the RSTs written since the last call.
        fn take_resets(&mut self) -> Vec<u16> {
            self.outbound
                .drain(..)
                .filter_map(|raw| {
                    let packet = parse_ipv4_packet(&raw).expect("valid ip");
                    packet.tcp().filter(|seg| seg.rst).map(|seg| seg.dst_port)
                })
                .collect()
        }
    }

    fn key(port: u16, is_udp: bool) -> FlowKey {
        FlowKey {
            src: APP,
            src_port: port,
            dst: SITE,
            dst_port: 443,
            is_udp,
        }
    }

    /// Open a stream from `port` and return its id.
    fn connect(pump: &mut DataPump, tun: &mut FakeTun, port: u16) -> u16 {
        for (syn, seq, payload) in [(true, 100, b"".as_slice()), (false, 101, b"hi")] {
            let ack_num = pump
                .tcp
                .get(&key(port, false))
                .map_or(0, |f| pump.send_next(f));
            tun.inbound.push_back(build_tcp_packet_window(
                APP, SITE, port, 443, syn, !syn, false, false, false, seq, ack_num, 65_535, payload,
            ));
            pump.poll_once(tun).expect("poll");
        }
        pump.tcp[&key(port, false)].id.expect("stream opened")
    }

    /// The server's end of the stream `id`.
    fn server_of(id: u16) -> MuxManager {
        let mut server = MuxManager::new();
        server
            .register_inbound(id, &SITE.to_string(), 443, false)
            .expect("register");
        server
    }

    /// The server sends one DATA frame on the stream `id`.
    fn serve(
        pump: &mut DataPump,
        tun: &mut FakeTun,
        server: &mut MuxManager,
        id: u16,
        payload: &[u8],
    ) {
        let sealed = server.seal_data(&KEY, id, payload, 128).expect("seal");
        pump.receive_mux(&sealed.header, &sealed.ciphertext, tun)
            .expect("inject");
    }

    fn resets(frames: &[SealedFrame]) -> Vec<u16> {
        frames
            .iter()
            .filter(|f| f.header.frame_type == FrameType::Rst)
            .map(|f| f.header.stream_id)
            .collect()
    }

    #[test]
    fn an_idle_udp_flow_is_closed_on_the_server_too() {
        let (mut pump, mut tun) = (DataPump::new(KEY, 128), FakeTun::default());
        for port in [5001, 5002] {
            tun.inbound
                .push_back(build_udp_packet(APP, SITE, port, 443, b"query"));
        }
        pump.poll_once(&mut tun).expect("poll");
        let idle = pump.by_tuple[&key(5001, true)];
        let active = pump.by_tuple[&key(5002, true)];
        let later = Instant::now() + UDP_IDLE_GRACE + Duration::from_secs(1);
        pump.by_id.get_mut(&active).expect("flow").last_seen = later;
        let written_before = pump.in_flight.len();

        let frames = pump.reap_idle_udp(later);

        assert_eq!(resets(&frames), [idle]);
        assert_eq!(pump.in_flight.len(), written_before + 1);
        assert!(!pump.mux.is_open(idle) && pump.mux.is_open(active));
    }

    #[test]
    fn a_half_closed_flow_lives_as_long_as_its_download_moves() {
        let (mut pump, mut tun) = (DataPump::new(KEY, 128), FakeTun::default());
        let id = connect(&mut pump, &mut tun, 5001);
        let mut server = server_of(id);
        let fk = key(5001, false);
        // The app has sent everything (FIN), then it confirms the answer.
        let from_app = |pump: &mut DataPump, tun: &mut FakeTun, fin: bool| {
            let seq = 103 + u32::from(!fin);
            let ack_num = pump.send_next(&pump.tcp[&fk]);
            tun.inbound.push_back(build_tcp_packet_window(
                APP, SITE, 5001, 443, false, true, false, fin, false, seq, ack_num, 65_535, b"",
            ));
            pump.poll_once(tun).expect("poll");
        };
        from_app(&mut pump, &mut tun, true);
        let late = Instant::now() + HALF_CLOSED_GRACE + Duration::from_secs(60);
        pump.tcp.get_mut(&fk).expect("flow").closed_at = Some(late);

        serve(&mut pump, &mut tun, &mut server, id, b"answer");
        assert!(pump.tcp[&fk].closed_at < Some(late), "counts from now on");
        pump.reap_half_closed(late);
        assert!(pump.tcp.contains_key(&fk), "the app is still reading");

        from_app(&mut pump, &mut tun, false);
        pump.reap_half_closed(late);
        assert!(!pump.tcp.contains_key(&fk) && !pump.mux.is_open(id));
    }

    #[test]
    fn a_download_out_of_room_keeps_the_pump_awake() {
        let (mut pump, mut tun) = (DataPump::new(KEY, 128), FakeTun::default());
        let id = connect(&mut pump, &mut tun, 5001);
        let mut server = server_of(id);
        let before = Instant::now();
        for awake in [false, true] {
            serve(&mut pump, &mut tun, &mut server, id, &[0; 40_000]);
            assert_eq!(pump.expects_ack(before), awake);
        }
        assert!(!pump.expects_ack(before + Duration::from_secs(60)));
    }

    #[test]
    fn unread_data_past_the_cap_costs_the_longest_queues_their_flows() {
        let (mut pump, mut tun) = (DataPump::new(KEY, 128), FakeTun::default());
        let greedy = [5001, 5002].map(|port| connect(&mut pump, &mut tun, port));
        let modest = connect(&mut pump, &mut tun, 5003);
        for (port, len) in [(5001, QUEUES_MAX), (5002, QUEUES_MAX + 1), (5003, 1024)] {
            let link = pump.downlink.get_mut(&key(port, false)).expect("flow");
            link.push(&vec![0; len]);
        }
        tun.outbound.clear();

        // A server that obeys WINDOW_UPDATE is about to hear of its limits.
        pump.flow_control = true;
        pump.next_tick = Instant::now();
        let frames = pump.poll_once(&mut tun).expect("poll");
        assert!(resets(&frames).is_empty() && tun.take_resets().is_empty());

        // An older one goes on sending.
        pump.flow_control = false;
        pump.next_tick = Instant::now();
        let frames = pump.poll_once(&mut tun).expect("poll");
        assert_eq!(resets(&frames), [greedy[1], greedy[0]]);
        assert_eq!(tun.take_resets(), [5002, 5001]);
        assert!(!pump.mux.is_open(greedy[0]) && pump.mux.is_open(modest));
    }

    #[test]
    fn a_new_transport_keeps_what_the_old_server_had_finished() {
        let (mut pump, mut tun) = (DataPump::new(KEY, 128), FakeTun::default());
        let mut server = MuxManager::new();
        for port in [5001, 5002] {
            let id = connect(&mut pump, &mut tun, port);
            server
                .register_inbound(id, &SITE.to_string(), 443, false)
                .expect("register");
            let payloads: &[&[u8]] = if port == 5001 {
                &[b"all", b""]
            } else {
                &[b"part"]
            };
            for payload in payloads {
                serve(&mut pump, &mut tun, &mut server, id, payload);
            }
        }
        tun.outbound.clear();
        pump.flow_control = true;

        pump.reset_transport(MuxManager::new(), KEY, KEY, &mut tun);

        assert_eq!(tun.take_resets(), [5002], "only the cut stream");
        let kept: Vec<FlowKey> = pump.downlink.keys().copied().collect();
        assert_eq!(kept, [key(5001, false)]);
        assert!(!pump.flow_control, "a new server");
    }
}
