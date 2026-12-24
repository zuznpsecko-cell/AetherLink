//! Downlink of a terminated TCP flow: the pump keeps what the app has not
//! confirmed, stays inside the app's window, repeats what got lost and tells
//! the server how much an app that reads too slowly can take.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Duration;

use aetherlink_client::pump::DataPump;
use aetherlink_mux::manager::{MuxManager, SealedFrame};
use aetherlink_netstack::smoltcp_wrapper::{
    build_tcp_packet_window, build_udp_packet, parse_ipv4_packet, TcpSegment,
};
use aetherlink_netstack::tun::TunPackets;
use aetherlink_netstack::NetstackError;
use aetherlink_protocol::{FrameType, DATA_FLOW_CONTROL};

const KEY: [u8; 32] = [13u8; 32];
const PAD: usize = 128;
const APP: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);
const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const PORT: u16 = 41000;
const ISN: u32 = 5_000;
const REQUEST: &[u8] = b"GET /big";

/// In-memory TUN; refuses the next `refuse` packets.
#[derive(Default)]
struct FakeTun {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
    refuse: usize,
}

impl TunPackets for FakeTun {
    fn try_recv(&mut self) -> aetherlink_netstack::Result<Option<Vec<u8>>> {
        Ok(self.inbound.pop_front())
    }

    fn send_packet(&mut self, pkt: &[u8]) -> aetherlink_netstack::Result<()> {
        if self.refuse > 0 {
            self.refuse -= 1;
            return Err(NetstackError::InvalidPacket("refused".to_string()));
        }
        self.outbound.push(pkt.to_vec());
        Ok(())
    }
}

impl FakeTun {
    fn take_segments(&mut self) -> Vec<TcpSegment> {
        self.outbound
            .drain(..)
            .map(|raw| {
                let packet = parse_ipv4_packet(&raw).expect("pump emits valid ip");
                packet.tcp().expect("tcp").clone()
            })
            .collect()
    }
}

fn app_segment(port: u16, syn: bool, seq: u32, ack: u32, window: u16, payload: &[u8]) -> Vec<u8> {
    let psh = !payload.is_empty();
    build_tcp_packet_window(
        APP, SITE, port, 80, syn, !syn, psh, false, false, seq, ack, window, payload,
    )
}

/// Handshake and request of one app connection. Returns our initial sequence
/// number and the frames the request produced.
fn connect(pump: &mut DataPump, tun: &mut FakeTun, port: u16) -> (u32, Vec<SealedFrame>) {
    tun.inbound
        .push_back(app_segment(port, true, ISN, 0, 65_535, &[]));
    assert!(pump.poll_once(tun).expect("syn").is_empty());
    let iss = tun.take_segments()[0].seq;
    tun.inbound.push_back(app_segment(
        port,
        false,
        ISN + 1,
        iss.wrapping_add(1),
        65_535,
        REQUEST,
    ));
    let frames = pump.poll_once(tun).expect("request");
    pump.frames_written(frames.len());
    (iss, frames)
}

/// One app downloading through the pump, and the server end of its stream.
struct Download {
    pump: DataPump,
    tun: FakeTun,
    server: MuxManager,
    id: u16,
    iss: u32,
    /// What the app has received, in order.
    got: Vec<u8>,
}

impl Download {
    fn start() -> Self {
        let mut tun = FakeTun::default();
        let mut pump = DataPump::new(KEY, PAD);
        let (iss, frames) = connect(&mut pump, &mut tun, PORT);
        let id = frames[0].header.stream_id;
        let mut server = MuxManager::new();
        server
            .register_inbound(id, &SITE.to_string(), 80, false)
            .expect("register");
        Self {
            pump,
            tun,
            server,
            id,
            iss,
            got: Vec::new(),
        }
    }

    /// The server sends one DATA frame (empty: it is done).
    fn serve(&mut self, payload: &[u8]) -> aetherlink_client::Result<()> {
        let frame = self
            .server
            .seal_data(&KEY, self.id, payload, PAD)
            .expect("seal");
        self.pump
            .receive_mux(&frame.header, &frame.ciphertext, &mut self.tun)
    }

    /// The app takes in what the TUN delivered; returns the segments.
    fn receive(&mut self) -> Vec<TcpSegment> {
        let segments = self.tun.take_segments();
        for seg in &segments {
            if !seg.payload.is_empty() && seg.seq == self.confirmed() {
                self.got.extend_from_slice(&seg.payload);
            }
        }
        segments
    }

    /// ACK number for everything received.
    fn confirmed(&self) -> u32 {
        self.iss.wrapping_add(1 + self.got.len() as u32)
    }

    /// The app sends a bare ACK; returns what the pump sends upstream.
    fn ack(&mut self, number: u32, window: u16) -> Vec<SealedFrame> {
        let seq = ISN + 1 + REQUEST.len() as u32;
        self.tun
            .inbound
            .push_back(app_segment(PORT, false, seq, number, window, &[]));
        self.pump.poll_once(&mut self.tun).expect("poll")
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn a_slow_reader_gets_every_byte() {
    // Given: more data than the app's window has room for
    let mut d = Download::start();
    let data = pattern(160_000);
    for chunk in data.chunks(16_000) {
        d.serve(chunk).expect("queued");
    }
    // Then: one window full is sent, not more
    d.receive();
    assert!(d.got.len() <= 65_535, "sent {} bytes", d.got.len());
    assert!(d.got.len() > 60_000, "sent {} bytes", d.got.len());
    // When: the app has read nothing yet -> Then: silence
    d.ack(d.confirmed(), 0);
    assert!(d.receive().is_empty(), "the window is closed");
    // When: it reads on -> Then: the rest arrives, in order and complete
    while d.got.len() < data.len() {
        let before = d.got.len();
        d.ack(d.confirmed(), 20_000);
        d.receive();
        assert!(d.got.len() > before, "stuck after {before} bytes");
        assert!(d.got.len() <= before + 20_000);
    }
    assert_eq!(d.got, data);
}

#[test]
fn a_lost_segment_is_sent_again() {
    let mut d = Download::start();
    d.serve(b"hello").expect("sent");
    let lost = d.tun.take_segments();
    assert_eq!(lost.len(), 1);
    // When: the app does not confirm it -> Then: the same bytes come again
    std::thread::sleep(Duration::from_millis(1_200));
    assert!(d.pump.poll_once(&mut d.tun).expect("poll").is_empty());
    let again = d.receive();
    assert_eq!(again.len(), 1);
    assert_eq!(
        (again[0].seq, d.got.as_slice()),
        (lost[0].seq, &b"hello"[..])
    );
    // And: later bytes follow behind them
    d.ack(d.confirmed(), 65_535);
    d.serve(b" world").expect("sent");
    d.receive();
    assert_eq!(d.got, b"hello world");
}

#[test]
fn bytes_sent_before_the_close_arrive_before_the_fin() {
    // Given: a server that sent more than one window and ended the stream
    let mut d = Download::start();
    let data = pattern(100_000);
    for chunk in data.chunks(16_000) {
        d.serve(chunk).expect("queued");
    }
    d.serve(b"").expect("closed");
    // Then: its stream id is free at once, but the app sees no early FIN
    assert!(d.serve(b"late").is_err(), "the stream is over");
    assert!(d.receive().iter().all(|seg| !seg.fin));
    // When: the app reads on -> Then: every byte, then the FIN
    d.ack(d.confirmed(), 65_535);
    let rest = d.receive();
    assert_eq!(d.got, data);
    assert!(rest.last().expect("rest").fin);
    assert_eq!(rest.last().expect("rest").seq, d.confirmed());
    // When: the FIN is confirmed -> Then: there is nothing left to repeat
    d.ack(d.confirmed().wrapping_add(1), 65_535);
    std::thread::sleep(Duration::from_millis(1_200));
    assert!(d.pump.poll_once(&mut d.tun).expect("poll").is_empty());
    assert!(d.receive().is_empty());
    // And: the port is free for the next connection
    let (_, frames) = connect(&mut d.pump, &mut d.tun, PORT);
    assert_eq!(frames.len(), 2, "OPEN + DATA");
}

#[test]
fn only_a_server_that_obeys_it_is_told_a_limit() {
    /// Longer than the step of the pump's timers.
    const STEP: Duration = Duration::from_millis(60);
    fn told(frame: &SealedFrame, id: u16) -> usize {
        assert_eq!(frame.header.frame_type, FrameType::WindowUpdate);
        assert_eq!((frame.header.stream_id, frame.header.length), (id, 16));
        let total = frame.ciphertext.first_chunk().expect("a number");
        u32::from_be_bytes(*total) as usize
    }
    let mut d = Download::start();
    // Given: an app far behind (it confirms nothing), and an old server
    let data = pattern(3 * 1024 * 1024);
    for chunk in data.chunks(16_000) {
        d.serve(chunk).expect("queued");
    }
    // Then: no WINDOW_UPDATE, which would end the session there
    for _ in 0..3 {
        std::thread::sleep(STEP);
        assert!(d.pump.poll_once(&mut d.tun).expect("poll").is_empty());
    }
    // When: the server's DATA says that it obeys -> Then: it is told a limit
    // below what it has sent, so it stops
    d.server.set_data_flags(DATA_FLOW_CONTROL);
    d.serve(b"end").expect("queued");
    let mut frames = Vec::new();
    for _ in 0..3 {
        std::thread::sleep(STEP);
        frames.extend(d.pump.poll_once(&mut d.tun).expect("poll"));
    }
    assert_eq!(frames.len(), 1, "told once");
    let limit = told(&frames[0], d.id);
    assert!(limit > 0 && limit < data.len(), "limit {limit}");
    // When: the app reads everything -> Then: the server may go on
    let mut upstream = Vec::new();
    d.receive();
    while d.got.len() < data.len() + 3 {
        let before = d.got.len();
        upstream.extend(d.ack(d.confirmed(), 65_535));
        d.receive();
        assert!(d.got.len() > before, "stuck after {before} bytes");
    }
    d.ack(d.confirmed(), 65_535);
    std::thread::sleep(STEP);
    upstream.extend(d.pump.poll_once(&mut d.tun).expect("poll"));
    let limit = told(upstream.last().expect("a new limit"), d.id);
    assert!(limit > d.got.len(), "limit {limit}");
    assert_eq!(d.got[..data.len()], data);
}

#[test]
fn a_failed_packet_does_not_lose_the_frames_before_it() {
    // Given: a payload, and behind it a SYN whose answer the TUN refuses
    let mut tun = FakeTun::default();
    let mut pump = DataPump::new(KEY, PAD);
    let (iss, _) = connect(&mut pump, &mut tun, PORT);
    let seq = ISN + 1 + REQUEST.len() as u32;
    tun.inbound.push_back(app_segment(
        PORT,
        false,
        seq,
        iss.wrapping_add(1),
        65_535,
        b"more",
    ));
    tun.inbound
        .push_back(app_segment(PORT + 1, true, ISN, 0, 65_535, &[]));
    tun.refuse = 1;
    // Then: the payload still goes upstream; the app was told it arrived
    let frames = pump.poll_once(&mut tun).expect("payload kept");
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].header.frame_type, FrameType::Data);
}

#[test]
fn a_full_stream_table_gives_up_the_idlest_udp_flow() {
    fn query(pump: &mut DataPump, tun: &mut FakeTun, port: u16) -> Vec<(FrameType, u16)> {
        tun.inbound
            .push_back(build_udp_packet(APP, SITE, port, 4500, b"query"));
        summary(&pump.poll_once(tun).expect("udp"))
    }
    fn summary(frames: &[SealedFrame]) -> Vec<(FrameType, u16)> {
        frames
            .iter()
            .map(|f| (f.header.frame_type, f.header.stream_id))
            .collect()
    }
    // Given: every stream id taken by UDP flows, the first one used last
    let mut tun = FakeTun::default();
    let mut pump = DataPump::with_mux(MuxManager::with_max(2), KEY, KEY, PAD);
    let first = query(&mut pump, &mut tun, 5001)[0].1;
    let second = query(&mut pump, &mut tun, 5002)[0].1;
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        query(&mut pump, &mut tun, 5001),
        [(FrameType::UdpDatagram, first)]
    );
    // When: another flow starts -> Then: the idle one makes room, and the
    // server hears it before the OPEN that needs its place
    let frames = query(&mut pump, &mut tun, 5003);
    let third = frames[1].1;
    assert_eq!(
        frames,
        [
            (FrameType::Rst, second),
            (FrameType::OpenUdp, third),
            (FrameType::UdpDatagram, third),
        ]
    );
    // And: a TCP connection gets its place the same way
    let (_, frames) = connect(&mut pump, &mut tun, PORT);
    let fourth = frames[1].header.stream_id;
    assert_eq!(
        summary(&frames),
        [
            (FrameType::Rst, first),
            (FrameType::OpenTcp, fourth),
            (FrameType::Data, fourth),
        ]
    );
}
