//! TDD RED (Phase I3-tail): client-side TCP termination in DataPump.
//!
//! The pump ends TCP itself (SYN→SYN-ACK, sequence tracking, FIN/RST) and
//! only payload crosses the mux. FakeTun in memory, no privileges. Server
//! replies return as TCP segments with a correct sequence chain.

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use aetherlink_client::pump::DataPump;
use aetherlink_frame::codec::FrameHeader;
use aetherlink_mux::manager::MuxManager;
use aetherlink_netstack::smoltcp_wrapper::{
    build_tcp_packet, build_tcp_packet_full, parse_ipv4_packet, ParsedPacket,
};
use aetherlink_netstack::tun::TunPackets;
use aetherlink_protocol::FrameType;

const KEY: [u8; 32] = [11u8; 32];
const PAD: usize = 128;
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);
const DST: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

#[derive(Debug, Default)]
struct FakeTun {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
}

impl FakeTun {
    fn with_packets(pkts: Vec<Vec<u8>>) -> Self {
        Self {
            inbound: pkts.into(),
            outbound: Vec::new(),
        }
    }

    fn take_outbound(&mut self) -> Vec<ParsedPacket> {
        self.outbound
            .drain(..)
            .map(|raw| parse_ipv4_packet(&raw).expect("pump emits valid ip"))
            .collect()
    }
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

fn syn(seq: u32) -> Vec<u8> {
    build_tcp_packet(CLIENT_IP, DST, 41000, 80, true, false, false, seq, 0, &[])
}

/// Full handshake, returns (client_isn, server_iss).
fn handshake(pump: &mut DataPump, tun: &mut FakeTun, isn: u32) -> (u32, u32) {
    // Given: SYN in TUN
    tun.inbound.push_back(syn(isn));
    // When: polling -> Then: SYN-ACK out to TUN, nothing upstream yet.
    let frames = pump.poll_once(tun).expect("poll");
    assert!(frames.is_empty(), "handshake emits no mux frames");
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1, "exactly one SYN-ACK");
    let seg = out[0].tcp().expect("tcp");
    assert!(seg.syn && seg.ack && !seg.psh);
    assert_eq!(seg.ack_num, isn.wrapping_add(1));
    assert_eq!(seg.dst_port, 41000);
    let iss = seg.seq;
    // When: ACK completes -> Then: silence (pure ACK, no new flow yet).
    let ack = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        &[],
    );
    tun.inbound.push_back(ack);
    let frames = pump.poll_once(tun).expect("poll");
    assert!(frames.is_empty());
    assert!(tun.take_outbound().is_empty());
    (isn, iss)
}

#[test]
fn syn_gets_synack_without_mux_frames() {
    // Given: fresh pump + SYN
    let mut tun = FakeTun::with_packets(vec![syn(1000)]);
    let mut pump = DataPump::new(KEY, PAD);
    // When: polling -> Then: SYN-ACK to TUN, zero frames upstream.
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert!(frames.is_empty());
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let seg = out[0].tcp().expect("tcp");
    assert!(seg.syn && seg.ack);
    assert_eq!(seg.ack_num, 1001);
}

#[test]
fn retransmitted_syn_resends_synack() {
    // Given: handshake done (SYN-ACK emitted, outbound drained)
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    handshake(&mut pump, &mut tun, 2000);
    // When: same SYN again (lost SYN-ACK) -> Then: SYN-ACK re-emitted.
    tun.inbound.push_back(syn(2000));
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert!(frames.is_empty());
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    assert!(out[0].tcp().expect("tcp").syn);
}

#[test]
fn established_data_opens_mux_once() {
    // Given: established flow
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 3000);
    // When: PSH with payload -> Then: OPEN_TCP + DATA, parseable server-side.
    let data = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"GET / HTTP/1.0\r\n\r\n",
    );
    tun.inbound.push_back(data);
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 2, "OPEN + first DATA");
    let mut server = MuxManager::new();
    let tcp = MuxManager::parse_open_tcp(&KEY, &frames[0].header, &frames[0].ciphertext)
        .expect("open parses");
    assert_eq!(tcp.addr, DST.to_string());
    server
        .register_inbound(tcp.id, &tcp.addr, tcp.port, false)
        .expect("register");
    let data_hdr = FrameHeader {
        length: frames[1].header.length,
        frame_type: frames[1].header.frame_type,
        flags: 0,
        stream_id: tcp.id,
        sequence: frames[1].header.sequence,
        generation: frames[1].header.generation,
    };
    let pt = server
        .open_data(&KEY, &data_hdr, &frames[1].ciphertext)
        .expect("data opens");
    assert_eq!(pt, b"GET / HTTP/1.0\r\n\r\n");
}

#[test]
fn server_reply_returns_with_sequence_chain() {
    // Given: established flow with one client payload already upstream
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 4000);
    let data = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"ping",
    );
    tun.inbound.push_back(data);
    let frames = pump.poll_once(&mut tun).expect("poll");
    let id = frames[0].header.stream_id;
    let _ = tun.take_outbound(); // prompt self-ack (not part of reply chain)
                                 // When: two mux DATA replies arrive -> Then: two TCP segments, seq chain.
    let mut peer = MuxManager::new();
    peer.register_inbound(id, &DST.to_string(), 80, false)
        .expect("register");
    for reply in [b"one".as_slice(), b"two".as_slice()] {
        let sealed = peer.seal_data(&KEY, id, reply, PAD).expect("seal");
        pump.receive_mux(&sealed.header, &sealed.ciphertext, &mut tun)
            .expect("inject");
    }
    let out = tun.take_outbound();
    assert_eq!(out.len(), 2);
    let first = out[0].tcp().expect("tcp");
    let second = out[1].tcp().expect("tcp");
    assert!(first.psh && first.ack);
    assert_eq!(first.payload, b"one");
    assert_eq!(first.dst_port, 41000);
    assert_eq!(
        second.seq,
        first.seq.wrapping_add(first.payload.len() as u32)
    );
    assert_eq!(second.payload, b"two");
    assert_eq!(second.ack_num, isn.wrapping_add(1).wrapping_add(4));
}

#[test]
fn app_fin_closes_flow_with_fin_ack() {
    // Given: established flow
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 5000);
    // When: FIN (no payload) -> Then: FIN+ACK out to TUN and the flow is
    // half-closed: this flow never opened a mux stream, so nothing goes
    // upstream and later packets for it are dropped silently.
    let fin = build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        true,
        false,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        &[],
    );
    tun.inbound.push_back(fin);
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert!(frames.is_empty());
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let seg = out[0].tcp().expect("tcp");
    assert!(seg.fin && seg.ack);
    assert_eq!(seg.ack_num, isn.wrapping_add(2));
    // And: stragglers for the closed flow are dropped silently.
    let stray = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"late",
    );
    tun.inbound.push_back(stray);
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert!(frames.is_empty());
    assert!(tun.take_outbound().is_empty());
}

#[test]
fn app_rst_forgets_flow_silently() {
    // Given: established flow
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    handshake(&mut pump, &mut tun, 6000);
    // When: RST arrives -> Then: nothing emitted, flow gone. No mux RST
    // frame is ever sent (the server treats Rst as loop-fatal); a flow
    // that already has a stream tells the relay with an empty DATA
    // instead (see app_fin_announces_half_close_and_still_delivers_the_answer).
    let rst = build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        false,
        false,
        false,
        true,
        6001,
        0,
        &[],
    );
    tun.inbound.push_back(rst);
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert!(frames.is_empty());
    assert!(tun.take_outbound().is_empty());
}

#[test]
fn app_rst_on_active_stream_emits_mux_rst_frame() {
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 6500);
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"GET /download\r\n\r\n",
    ));
    let opened = pump.poll_once(&mut tun).expect("open stream");
    let stream_id = opened[0].header.stream_id;
    let _ = tun.take_outbound();

    let rst = build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        false,
        false,
        false,
        true,
        isn.wrapping_add(18),
        0,
        &[],
    );
    tun.inbound.push_back(rst);
    let frames = pump.poll_once(&mut tun).expect("rst frame");
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].header.frame_type, FrameType::Rst);
    assert_eq!(frames[0].header.stream_id, stream_id);
}

/// TunPackets wrapper failing the next send_packet on demand (wintun ring
/// full under flood). A failed send must never desync the flow tables.
struct FlakyTun {
    inner: FakeTun,
    fail_send: bool,
}

impl TunPackets for FlakyTun {
    fn try_recv(&mut self) -> aetherlink_netstack::Result<Option<Vec<u8>>> {
        self.inner.try_recv()
    }

    fn send_packet(&mut self, pkt: &[u8]) -> aetherlink_netstack::Result<()> {
        if self.fail_send {
            self.fail_send = false;
            return Err(aetherlink_netstack::NetstackError::InvalidPacket(
                "injected send failure".to_string(),
            ));
        }
        self.inner.send_packet(pkt)
    }
}

#[test]
fn failed_sends_keep_tables_consistent() {
    // Given: established flow with mux id allocated (one payload upstream)
    let mut tun = FlakyTun {
        inner: FakeTun::with_packets(vec![syn(7000)]),
        fail_send: false,
    };
    let mut pump = DataPump::new(KEY, PAD);
    assert!(pump.poll_once(&mut tun).expect("poll").is_empty());
    let out = tun.inner.take_outbound();
    assert_eq!(out.len(), 1);
    let iss = out[0].tcp().expect("tcp").seq;
    let ack = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        7001,
        iss.wrapping_add(1),
        &[],
    );
    tun.inner.inbound.push_back(ack);
    assert!(pump.poll_once(&mut tun).expect("poll").is_empty());
    let data = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        7001,
        iss.wrapping_add(1),
        b"hi",
    );
    tun.inner.inbound.push_back(data);
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 2);
    let id = frames[0].header.stream_id;
    let _ = tun.inner.take_outbound(); // prompt self-ack
                                       // When: duplicate SYN while the TUN send fails (ring full)
    tun.fail_send = true;
    tun.inner.inbound.push_back(syn(7000));
    // Then: clean Err, no panic — and the flow still works after.
    assert!(pump.poll_once(&mut tun).is_err());
    let mut peer = MuxManager::new();
    peer.register_inbound(id, &DST.to_string(), 80, false)
        .expect("register");
    let one = peer.seal_data(&KEY, id, b"one", PAD).expect("seal");
    pump.receive_mux(&one.header, &one.ciphertext, &mut tun)
        .expect("flow survived failed resend");
    assert_eq!(tun.inner.take_outbound().len(), 1);
    // When: a mux reply fails its TUN send -> Then: it is sent later, and
    // what follows does not take its place in the stream.
    tun.fail_send = true;
    for part in [b"two".as_slice(), b"three"] {
        let sealed = peer.seal_data(&KEY, id, part, PAD).expect("seal");
        pump.receive_mux(&sealed.header, &sealed.ciphertext, &mut tun)
            .expect("kept for the next try");
    }
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(pump.poll_once(&mut tun).expect("poll").is_empty());
    let mut received = Vec::new();
    for packet in tun.inner.take_outbound() {
        let seg = packet.tcp().expect("tcp");
        let expected = iss.wrapping_add(1 + 3 + received.len() as u32);
        assert_eq!(seg.seq, expected, "no hole in the stream");
        received.extend_from_slice(&seg.payload);
    }
    assert_eq!(received, b"twothree");
}

#[test]
fn retransmitted_data_is_dropped_without_recount() {
    // Given: established flow, one payload ("hi") already upstream
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 8000);
    let data = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"hi",
    );
    tun.inbound.push_back(data);
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 2);
    let id = frames[0].header.stream_id;
    let _ = tun.take_outbound(); // prompt self-ack (dup must add nothing)
                                 // When: the same segment retransmitted (app RTO, no answer yet)
    let dup = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"hi",
    );
    tun.inbound.push_back(dup);
    // Then: dropped silently — no second upstream copy, no recount.
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert!(frames.is_empty());
    assert!(tun.take_outbound().is_empty());
    // And: the next server reply still acks exactly isn+1+2.
    let mut peer = MuxManager::new();
    peer.register_inbound(id, &DST.to_string(), 80, false)
        .expect("register");
    let sealed = peer.seal_data(&KEY, id, b"ok", PAD).expect("seal");
    pump.receive_mux(&sealed.header, &sealed.ciphertext, &mut tun)
        .expect("inject");
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].tcp().expect("tcp").ack_num,
        isn.wrapping_add(1).wrapping_add(2)
    );
}

#[test]
fn forwarded_data_emits_prompt_ack() {
    // Given: established flow (split-TCP must ack hop-by-hop: the app
    // stalls past cwnd if ACKs only piggyback on target replies, seen
    // live as 3KB/s bulk upload then stall)
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, _iss) = handshake(&mut pump, &mut tun, 9000);
    let data = build_tcp_packet(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        true,
        isn.wrapping_add(1),
        70000,
        b"hi",
    );
    tun.inbound.push_back(data);
    // When: payload forwarded upstream
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 2);
    // Then: the ACK waits for the frame to be written. Confirming at
    // admission is what let the app overrun the tunnel and lose the
    // surplus with no way to recover it (upload 0.00, seen live).
    assert!(
        tun.take_outbound().is_empty(),
        "no ack before the bytes have left"
    );
    pump.frames_written(frames.len());
    pump.flush_acks(&mut tun);
    // And: once written, a pure ACK is injected (no SYN/FIN, no payload).
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let seg = out[0].tcp().expect("tcp");
    assert!(seg.ack && !seg.syn && !seg.fin && !seg.rst);
    assert_eq!(seg.ack_num, isn.wrapping_add(1).wrapping_add(2));
    assert!(seg.payload.is_empty());
}

#[test]
fn upload_buffer_full_holds_the_segment_instead_of_losing_it() {
    // Given: established flow, upload buffer filled by earlier payloads
    // that were never written out (the tunnel is slower than the app).
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 13000);
    let mut seq = isn.wrapping_add(1);
    let mut admitted = 0usize;
    for _ in 0..600 {
        tun.inbound
            .push_back(data_at(41000, seq, iss.wrapping_add(1), b"x"));
        let frames = pump.poll_once(&mut tun).expect("poll");
        if frames.is_empty() {
            break;
        }
        admitted += 1;
        seq = seq.wrapping_add(1);
        let _ = tun.take_outbound();
    }
    assert!(admitted > 0, "the buffer accepts a burst");
    assert!(admitted < 600, "and then it stops accepting");

    // When: the app retransmits the segment that was held back (its RTO
    // fires, because we never confirmed it)
    tun.inbound
        .push_back(data_at(41000, seq, iss.wrapping_add(1), b"x"));
    let held = pump.poll_once(&mut tun).expect("poll");
    assert!(held.is_empty(), "still no room while nothing is written");

    // And: the frames that were queued finally go out
    pump.frames_written(admitted * 2);
    pump.flush_acks(&mut tun);
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1, "one ack for the flow");
    let seg = out[0].tcp().expect("tcp");
    assert_eq!(
        seg.ack_num, seq,
        "nothing beyond the last accepted byte is confirmed"
    );
    assert!(seg.window > 0, "the window reopens once there is room");

    // Then: the retransmitted segment is accepted now (its seq is exactly
    // what we expect) — the upload resumes instead of stalling forever.
    tun.inbound
        .push_back(data_at(41000, seq, iss.wrapping_add(1), b"x"));
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 1, "DATA for the resumed segment");
}

#[test]
fn ack_window_closes_as_the_upload_buffer_fills() {
    // Given: established flow with a payload upstream
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 14000);
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"hi",
    ));
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 2);
    // When: the frames are written and the app is confirmed
    pump.frames_written(frames.len());
    pump.flush_acks(&mut tun);
    let out = tun.take_outbound();
    let wide = out[0].tcp().expect("tcp").window;

    // And: the buffer fills up with data that has not gone out yet
    let mut seq = isn.wrapping_add(3);
    for _ in 0..600 {
        tun.inbound
            .push_back(data_at(41000, seq, iss.wrapping_add(1), b"y"));
        let burst = pump.poll_once(&mut tun).expect("poll");
        if burst.is_empty() {
            break;
        }
        seq = seq.wrapping_add(1);
    }
    pump.frames_written(1);
    pump.flush_acks(&mut tun);
    let out = tun.take_outbound();
    let narrow = out
        .last()
        .expect("an ack went out")
        .tcp()
        .expect("tcp")
        .window;
    // Then: the window the app is offered shrinks with the backlog, so it
    // paces itself instead of overrunning the tunnel.
    assert!(
        narrow < wide,
        "window {narrow} must be smaller than {wide} when the buffer is full"
    );
}

/// Build a data segment from the app (`CLIENT_IP:port` -> `DST:80`).
fn data_at(port: u16, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    build_tcp_packet(
        CLIENT_IP, DST, port, 80, false, true, true, seq, ack, payload,
    )
}

#[test]
fn app_fin_announces_half_close_and_still_delivers_the_answer() {
    // Given: established flow with one payload upstream
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 11000);
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"hi",
    ));
    let frames = pump.poll_once(&mut tun).expect("poll");
    assert_eq!(frames.len(), 2);
    let id = frames[0].header.stream_id;
    let _ = tun.take_outbound(); // prompt self-ack
    let mut peer = MuxManager::new();
    peer.register_inbound(id, &DST.to_string(), 80, false)
        .expect("register");

    // When: the app FINs (request complete, send side closed)
    let fin = build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        true,
        false,
        isn.wrapping_add(3),
        iss.wrapping_add(1),
        &[],
    );
    tun.inbound.push_back(fin);
    let frames = pump.poll_once(&mut tun).expect("poll");
    // Then: the app gets a pure ACK (NOT premature FIN) so its receive half
    // remains open in FIN_WAIT_2 to accept the HTTP response without RST ...
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let fin_ack = out[0].tcp().expect("tcp");
    assert!(fin_ack.ack && !fin_ack.fin);
    assert_eq!(fin_ack.ack_num, isn.wrapping_add(4));
    // ... and the relay hears the half-close (one empty DATA), so the
    // target socket is released instead of hanging to its own timeout.
    assert_eq!(frames.len(), 1, "exactly the close signal");
    assert_eq!(frames[0].header.stream_id, id);
    let closed = peer
        .open_data(&KEY, &frames[0].header, &frames[0].ciphertext)
        .expect("close signal opens");
    assert!(closed.is_empty(), "empty DATA = half-close");

    // And: the answer still reaches the app with RFC 9293 SND.NXT ack_num.
    let reply = peer.seal_data(&KEY, id, b"ok", PAD).expect("seal reply");
    pump.receive_mux(&reply.header, &reply.ciphertext, &mut tun)
        .expect("answer injected");
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let reply_seg = out[0].tcp().expect("tcp");
    assert_eq!(reply_seg.payload, b"ok");
    assert_eq!(reply_seg.ack_num, isn.wrapping_add(4));

    // And: the peer's own close ends the flow (single FIN to the app, id freed).
    let over = peer.seal_data(&KEY, id, b"", PAD).expect("seal close");
    pump.receive_mux(&over.header, &over.ciphertext, &mut tun)
        .expect("close injected");
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let close_seg = out[0].tcp().expect("tcp");
    assert!(close_seg.fin && close_seg.ack);
    assert_eq!(close_seg.ack_num, isn.wrapping_add(4));
    let after = peer.seal_data(&KEY, id, b"late", PAD).expect("seal late");
    assert!(
        pump.receive_mux(&after.header, &after.ciphertext, &mut tun)
            .is_err(),
        "flow is gone once both sides closed"
    );
}

#[test]
fn peer_close_fins_the_app_socket() {
    // Given: established flow with payload upstream
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 12000);
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"hi",
    ));
    let frames = pump.poll_once(&mut tun).expect("poll");
    let id = frames[0].header.stream_id;
    let _ = tun.take_outbound();
    let mut peer = MuxManager::new();
    peer.register_inbound(id, &DST.to_string(), 80, false)
        .expect("register");
    // When: the relay reports the stream is over (empty DATA)
    let over = peer.seal_data(&KEY, id, b"", PAD).expect("seal close");
    pump.receive_mux(&over.header, &over.ciphertext, &mut tun)
        .expect("close injected");
    // Then: the app's socket is closed, not left to hang.
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let seg = out[0].tcp().expect("tcp");
    assert!(seg.fin && seg.ack);
    assert_eq!(seg.ack_num, isn.wrapping_add(1).wrapping_add(2));
}

#[test]
fn finished_flows_free_their_stream_ids() {
    // Given: a long-lived session (the mux has 4096 ids; a browser burns
    // far more than that over one session, and the pump used to die there)
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let mut peer = MuxManager::new();
    let flows = 4200u16;
    for i in 0..flows {
        let port = 41000u16.wrapping_add(i);
        let isn = 20_000 + u32::from(i);
        // SYN -> SYN-ACK
        tun.inbound.push_back(build_tcp_packet_full(
            CLIENT_IP,
            DST,
            port,
            80,
            true,
            false,
            false,
            false,
            false,
            isn,
            0,
            &[],
        ));
        let frames = pump.poll_once(&mut tun).expect("syn accepted");
        assert!(frames.is_empty());
        let out = tun.take_outbound();
        let iss = out[0].tcp().expect("tcp").seq;
        // ACK -> established, then one payload byte upstream.
        tun.inbound.push_back(build_tcp_packet_full(
            CLIENT_IP,
            DST,
            port,
            80,
            false,
            true,
            false,
            false,
            false,
            isn.wrapping_add(1),
            iss.wrapping_add(1),
            &[],
        ));
        let _ = pump.poll_once(&mut tun).expect("ack accepted");
        tun.inbound.push_back(data_at(
            port,
            isn.wrapping_add(1),
            iss.wrapping_add(1),
            b"x",
        ));
        let frames = pump.poll_once(&mut tun).expect("payload forwarded");
        assert_eq!(frames.len(), 2, "OPEN + DATA on flow {i}");
        let id = frames[0].header.stream_id;
        // The loop writes them out: that is what frees the upload buffer.
        pump.frames_written(frames.len());
        let _ = tun.take_outbound();
        // FIN -> half-close announced upstream.
        tun.inbound.push_back(build_tcp_packet_full(
            CLIENT_IP,
            DST,
            port,
            80,
            false,
            true,
            false,
            true,
            false,
            isn.wrapping_add(2),
            iss.wrapping_add(1),
            &[],
        ));
        let frames = pump.poll_once(&mut tun).expect("fin accepted");
        assert_eq!(frames.len(), 1, "close signal on flow {i}");
        pump.frames_written(frames.len());
        let _ = tun.take_outbound();
        // Relay closes too: the flow and its id are both released.
        peer.register_inbound(id, &DST.to_string(), 80, false)
            .expect("register");
        let over = peer.seal_data(&KEY, id, b"", PAD).expect("seal close");
        pump.receive_mux(&over.header, &over.ciphertext, &mut tun)
            .expect("close injected");
        let _ = tun.take_outbound();
        let _ = peer.close(id);
    }
    // Then: the session still opens new streams past the old cap.
    tun.inbound.push_back(syn(900_000));
    let frames = pump.poll_once(&mut tun).expect("pump alive");
    assert!(frames.is_empty());
    let out = tun.take_outbound();
    let iss = out[0].tcp().expect("tcp").seq;
    tun.inbound.push_back(build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        false,
        false,
        900_001,
        iss.wrapping_add(1),
        &[],
    ));
    let _ = pump.poll_once(&mut tun).expect("handshake completes");
    tun.inbound
        .push_back(data_at(41000, 900_001, iss.wrapping_add(1), b"still here"));
    let frames = pump.poll_once(&mut tun).expect("new flow forwards");
    assert_eq!(frames.len(), 2, "OPEN + DATA after {flows} finished flows");
}

#[test]
fn synack_advertises_tunnel_mss() {
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    tun.inbound.push_back(syn(42_000));
    let _ = pump.poll_once(&mut tun).expect("syn poll");
    let out = tun.take_outbound();
    assert_eq!(out.len(), 1);
    let seg = out[0].tcp().expect("tcp");
    assert!(seg.syn && seg.ack);
    assert_eq!(seg.mss, Some(aetherlink_client::pump::TCP_MSS as u16));
}

#[test]
fn oversized_server_reply_is_chunked_to_mss_without_exceeding_mtu() {
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 55_000);
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"GET /big\r\n\r\n",
    ));
    let frames = pump.poll_once(&mut tun).expect("poll");
    let id = frames[0].header.stream_id;
    pump.frames_written(frames.len());
    let _ = tun.take_outbound();

    let mut peer = MuxManager::new();
    peer.register_inbound(id, &DST.to_string(), 80, false)
        .expect("register");
    let large: Vec<u8> = (0..16_384).map(|i| (i & 0xFF) as u8).collect();
    let sealed = peer.seal_data(&KEY, id, &large, PAD).expect("seal 16KB");
    pump.receive_mux(&sealed.header, &sealed.ciphertext, &mut tun)
        .expect("chunked inject");

    assert!(
        tun.outbound.len() >= 12,
        "16KB must split into <=1360B segments"
    );
    let mut reassembled = Vec::new();
    let mut next_seq = iss.wrapping_add(1);
    for (idx, raw) in tun.outbound.iter().enumerate() {
        assert!(
            raw.len() <= 1400,
            "packet {idx} len {} must fit comfortably inside 1420B Wintun MTU",
            raw.len()
        );
        let parsed = parse_ipv4_packet(raw).expect("valid ip+tcp");
        let seg = parsed.tcp().expect("tcp");
        assert_eq!(seg.seq, next_seq, "contiguous downstream sequence chain");
        next_seq = next_seq.wrapping_add(seg.payload.len() as u32);
        reassembled.extend_from_slice(&seg.payload);
    }
    assert_eq!(reassembled, large);
}

#[test]
fn out_of_order_gap_emits_dupacks_and_holds_premature_fin() {
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 77_000);

    // Segment 1 (4 bytes) arrives in order -> expected becomes isn + 5.
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"abcd",
    ));
    let frames = pump.poll_once(&mut tun).expect("seg1");
    let id = frames[0].header.stream_id;
    pump.frames_written(frames.len());
    pump.flush_acks(&mut tun);
    let _ = tun.take_outbound();

    // Segment 2 (isn+5..isn+9) is lost; Segments 3, 4, 5 and an out-of-order FIN arrive!
    for off in [9u32, 13, 17] {
        tun.inbound.push_back(data_at(
            41000,
            isn.wrapping_add(off),
            iss.wrapping_add(1),
            b"xxxx",
        ));
    }
    tun.inbound.push_back(build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        true,
        false,
        isn.wrapping_add(21),
        iss.wrapping_add(1),
        &[],
    ));
    let dropped = pump.poll_once(&mut tun).expect("ooo burst");
    assert!(
        dropped.is_empty(),
        "out-of-order segments AND premature FIN must NOT forward or half-close stream"
    );
    let dupacks = tun.take_outbound();
    assert_eq!(
        dupacks.len(),
        4,
        "duplicate ACKs trigger RFC 5681 Fast Retransmit"
    );
    for pkt in &dupacks {
        let seg = pkt.tcp().expect("tcp");
        assert!(seg.ack && !seg.fin);
        assert_eq!(seg.ack_num, isn.wrapping_add(5));
    }

    // Now the fast-retransmitted missing segments + final in-order FIN arrive cleanly!
    for (off, chunk) in [
        (5u32, b"efgh".as_slice()),
        (9, b"xxxx"),
        (13, b"xxxx"),
        (17, b"xxxx"),
    ] {
        tun.inbound.push_back(data_at(
            41000,
            isn.wrapping_add(off),
            iss.wrapping_add(1),
            chunk,
        ));
    }
    tun.inbound.push_back(build_tcp_packet_full(
        CLIENT_IP,
        DST,
        41000,
        80,
        false,
        true,
        false,
        true,
        false,
        isn.wrapping_add(21),
        iss.wrapping_add(1),
        &[],
    ));
    let recovered = pump.poll_once(&mut tun).expect("in-order recovery");
    assert_eq!(
        recovered.len(),
        5,
        "4 recovered DATA segments + 1 clean half-close signal"
    );
    assert_eq!(recovered.last().expect("close").header.stream_id, id);
}

#[test]
fn overlapping_retransmit_trims_prefix_and_advances_cleanly() {
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (isn, iss) = handshake(&mut pump, &mut tun, 88_000);

    // First segment ("abcd", seq = isn+1..isn+5) accepted -> expected = isn+5.
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(1),
        iss.wrapping_add(1),
        b"abcd",
    ));
    let first = pump.poll_once(&mut tun).expect("seg1");
    assert_eq!(first.len(), 2, "OPEN + first DATA");
    let id = first[0].header.stream_id;
    let mut server = MuxManager::new();
    let open =
        MuxManager::parse_open_tcp(&KEY, &first[0].header, &first[0].ciphertext).expect("open");
    server
        .register_inbound(open.id, &open.addr, open.port, false)
        .expect("register");
    assert_eq!(
        server
            .open_data(&KEY, &first[1].header, &first[1].ciphertext)
            .expect("pt1"),
        b"abcd"
    );

    // Overlapping coalesced retransmit ("cdEFGH", seq = isn+3..isn+9) spans
    // `expected = isn+5`: prefix "cd" must be trimmed and suffix "EFGH" emitted.
    tun.inbound.push_back(data_at(
        41000,
        isn.wrapping_add(3),
        iss.wrapping_add(1),
        b"cdEFGH",
    ));
    let second = pump.poll_once(&mut tun).expect("overlap");
    assert_eq!(second.len(), 1, "trimmed suffix emits exactly one DATA");
    assert_eq!(second[0].header.stream_id, id);
    assert_eq!(
        server
            .open_data(&KEY, &second[0].header, &second[0].ciphertext)
            .expect("pt2"),
        b"EFGH"
    );
    pump.frames_written(3);
    pump.flush_acks(&mut tun);
    let out = tun.take_outbound();
    assert_eq!(
        out.last().expect("ack").tcp().expect("tcp").ack_num,
        isn.wrapping_add(9)
    );
}

#[test]
fn high_rtt_multi_stream_upload_never_deadlocks_on_retransmits() {
    // Reproduces the exact `Ping = 114ms / Upload = 0.00 Mbps` Speedtest bug:
    // 8 parallel streams each push a full 65KB window into DataPump before
    // `frames_written` drains across the WAN, then fire 10ms local RTO
    // retransmits at `seq = isn + 1` (and partial mid-window offsets).
    // Every ACK must advertise true `RCV.NXT` (never stale `acked_bytes < client_bytes`)
    // so senders immediately advance to the next window instead of livelocking.
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let mut server = MuxManager::new();

    let streams: usize = 8;
    let mut ports = Vec::with_capacity(streams);
    let mut isns = Vec::with_capacity(streams);
    let mut isss = Vec::with_capacity(streams);

    for i in 0..streams {
        let port = 45_000u16 + (i as u16);
        let isn = 100_000u32 + (i as u32) * 100_000;
        tun.inbound.push_back(build_tcp_packet(
            CLIENT_IP,
            DST,
            port,
            443,
            true,
            false,
            false,
            isn,
            0,
            &[],
        ));
        assert!(pump.poll_once(&mut tun).expect("syn").is_empty());
        let synack_out = tun.take_outbound();
        let iss = synack_out[0].tcp().expect("tcp").seq;
        tun.inbound.push_back(build_tcp_packet(
            CLIENT_IP,
            DST,
            port,
            443,
            false,
            true,
            false,
            isn.wrapping_add(1),
            iss.wrapping_add(1),
            &[],
        ));
        assert!(pump.poll_once(&mut tun).expect("ack").is_empty());
        ports.push(port);
        isns.push(isn);
        isss.push(iss);
    }

    let mut wire_queue: VecDeque<aetherlink_mux::manager::SealedFrame> = VecDeque::new();
    let seg_len: usize = 1360;
    let window_segs: usize = 48; // 48 * 1360 = 65,280B full unscaled window

    // 1. All 8 streams dump a full 48-segment window before WAN writes drain.
    for i in 0..streams {
        let mut seq = isns[i].wrapping_add(1);
        for s in 0..window_segs {
            let body = vec![(i as u8) ^ (s as u8); seg_len];
            tun.inbound.push_back(build_tcp_packet(
                CLIENT_IP,
                DST,
                ports[i],
                443,
                false,
                true,
                true,
                seq,
                isss[i].wrapping_add(1),
                &body,
            ));
            seq = seq.wrapping_add(seg_len as u32);
        }
    }
    let burst1 = pump.poll_once(&mut tun).expect("burst1");
    wire_queue.extend(burst1);
    pump.flush_acks(&mut tun);
    let initial_acks = tun.take_outbound();
    assert_eq!(
        initial_acks.len(),
        streams,
        "every active stream gets prompt RCV.NXT ACK"
    );
    for i in 0..streams {
        let ack_seg = initial_acks[i].tcp().expect("tcp");
        assert_eq!(
            ack_seg.ack_num,
            isns[i].wrapping_add(1 + (window_segs * seg_len) as u32),
            "stream {i} ACK must match full accepted RCV.NXT even while WAN write is pending"
        );
    }

    // 2. Simulate partial WAN drain + premature RTO retransmit on all 8 streams:
    //    must NEVER regress `ack_num` behind `RCV.NXT`!
    let drained_half = wire_queue.len() / 2;
    pump.frames_written(drained_half);
    for i in 0..streams {
        let rto_body = vec![0xEEu8; seg_len];
        tun.inbound.push_back(build_tcp_packet(
            CLIENT_IP,
            DST,
            ports[i],
            443,
            false,
            true,
            true,
            isns[i].wrapping_add(1),
            isss[i].wrapping_add(1),
            &rto_body,
        ));
    }
    assert!(pump.poll_once(&mut tun).expect("rto dup").is_empty());
    pump.flush_acks(&mut tun);
    for pkt in tun.take_outbound() {
        let seg = pkt.tcp().expect("tcp");
        let idx = (seg.dst_port - 45_000) as usize;
        assert_eq!(
            seg.ack_num,
            isns[idx].wrapping_add(1 + (window_segs * seg_len) as u32),
            "retransmit ACK must never regress behind RCV.NXT"
        );
    }

    // 3. Drain remaining frames and send a second 48-segment window on all 8 streams
    //    (total > 1.04 MiB across 8 streams), verifying exact byte-for-byte delivery.
    pump.frames_written(wire_queue.len() - drained_half);
    pump.flush_acks(&mut tun);
    let _ = tun.take_outbound();

    for i in 0..streams {
        let mut seq = isns[i].wrapping_add(1 + (window_segs * seg_len) as u32);
        for s in 0..window_segs {
            let body = vec![0x80u8 | ((i as u8) ^ (s as u8)); seg_len];
            tun.inbound.push_back(build_tcp_packet(
                CLIENT_IP,
                DST,
                ports[i],
                443,
                false,
                true,
                true,
                seq,
                isss[i].wrapping_add(1),
                &body,
            ));
            seq = seq.wrapping_add(seg_len as u32);
        }
    }
    let burst2 = pump.poll_once(&mut tun).expect("burst2");
    wire_queue.extend(burst2);

    let mut per_stream_bytes: std::collections::HashMap<u16, usize> =
        std::collections::HashMap::new();
    while let Some(f) = wire_queue.pop_front() {
        if f.header.sequence == 0 {
            let tcp =
                MuxManager::parse_open_tcp(&KEY, &f.header, &f.ciphertext).expect("parse open");
            server
                .register_inbound(tcp.id, &tcp.addr, tcp.port, false)
                .expect("register");
        } else {
            let pt = server
                .open_data(&KEY, &f.header, &f.ciphertext)
                .expect("open data");
            *per_stream_bytes.entry(f.header.stream_id).or_default() += pt.len();
        }
    }
    assert_eq!(per_stream_bytes.len(), streams);
    for (&id, &total) in &per_stream_bytes {
        assert_eq!(
            total,
            2 * window_segs * seg_len,
            "stream id={id} delivered full two-window upload without losing or duplicating a byte"
        );
    }
}
