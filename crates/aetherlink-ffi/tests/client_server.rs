//! The real client pump against the real server, over TLS on this machine.
//!
//! Every other tunnel test replaces one of the two sides with a stand-in, and
//! a stand-in does what its author expects. This crate is the only one that
//! depends on both sides, hence the place.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aetherlink_client::config::ClientConfig;
use aetherlink_client::threads::PumpHandle;
use aetherlink_netstack::smoltcp_wrapper::{
    build_tcp_packet_window, build_udp_packet, parse_ipv4_packet,
};
use aetherlink_netstack::tun::TunPackets;
use aetherlink_server::{Server, ServerGuard};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};

const PSK: &str = "client-server-test-psk-32-bytes-long";
const APP: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);
const RESOLVER: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);
/// Receive buffer of the app: one window, as large as it gets without scaling.
const WINDOW: usize = 65_535;

/// TUN with an app behind it. Its one TCP connection behaves like a socket of
/// an operating system: a receive buffer, an ACK for every segment, and what
/// does not fit or is out of order is dropped.
#[derive(Default)]
struct AppTun {
    inbound: VecDeque<Vec<u8>>,
    /// Port the connection goes to (on this machine).
    target: u16,
    /// Next sequence number of the app, and the one it expects from the pump.
    seq: u32,
    expected: Option<u32>,
    unread: Vec<u8>,
    finished: bool,
    reset: bool,
    /// UDP answers by the port that asked.
    answers: HashMap<u16, Vec<u8>>,
}

impl AppTun {
    fn send(&mut self, syn: bool, payload: &[u8]) {
        let window = (WINDOW - self.unread.len()) as u16;
        self.inbound.push_back(build_tcp_packet_window(
            APP,
            Ipv4Addr::LOCALHOST,
            40_000,
            self.target,
            syn,
            !syn,
            !payload.is_empty(),
            false,
            false,
            self.seq,
            self.expected.unwrap_or(0),
            window,
            payload,
        ));
        self.seq += payload.len() as u32 + u32::from(syn);
    }

    /// Read what has arrived; that opens the window again.
    fn read(&mut self) -> Vec<u8> {
        let bytes = std::mem::take(&mut self.unread);
        if !bytes.is_empty() {
            self.send(false, &[]);
        }
        bytes
    }
}

impl TunPackets for AppTun {
    fn try_recv(&mut self) -> aetherlink_netstack::Result<Option<Vec<u8>>> {
        Ok(self.inbound.pop_front())
    }

    fn send_packet(&mut self, pkt: &[u8]) -> aetherlink_netstack::Result<()> {
        let packet = parse_ipv4_packet(pkt)?;
        if let Some(answer) = packet.udp() {
            self.answers.insert(answer.dst_port, answer.payload.clone());
        }
        let Some(seg) = packet.tcp() else {
            return Ok(());
        };
        if seg.rst {
            self.reset = true;
            return Ok(());
        }
        let length = seg.payload.len();
        let in_place = self.expected == Some(seg.seq);
        let carries = length > 0 || seg.fin;
        if seg.syn {
            self.expected = Some(seg.seq.wrapping_add(1));
        } else if in_place && carries && self.unread.len() + length <= WINDOW {
            self.unread.extend_from_slice(&seg.payload);
            self.finished |= seg.fin;
            let next = seg.seq.wrapping_add(length as u32 + u32::from(seg.fin));
            self.expected = Some(next);
        }
        // Only a bare ACK in its place needs no answer.
        if carries || !in_place {
            self.send(false, &[]);
        }
        Ok(())
    }
}

/// A server and a client pump connected to it.
struct Link {
    tun: Arc<Mutex<AppTun>>,
    pump: PumpHandle,
    server: ServerGuard,
}

impl Link {
    fn start() -> Self {
        // A leaf signed by a private CA, as the client verifies for real.
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "client-server test CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca = ca_params.self_signed(&ca_key).expect("ca");
        let key = KeyPair::generate().expect("server key");
        let cert = CertificateParams::new(vec!["localhost".to_string()])
            .expect("server params")
            .signed_by(&key, &ca, &ca_key)
            .expect("server cert");

        static LINKS: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "aetherlink-client-server-{}-{}",
            std::process::id(),
            LINKS.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        for (name, text) in [
            ("index.html", "<html><body>site</body></html>".to_string()),
            ("cert.pem", cert.pem()),
            ("key.pem", key.serialize_pem()),
        ] {
            std::fs::write(dir.join(name), text).expect(name);
        }

        let listener = Server::new(serde_json::json!({
            "listen": "127.0.0.1:0",
            "psk": PSK,
            "local_static_root": dir,
            "tls_cert": dir.join("cert.pem"),
            "tls_key": dir.join("key.pem"),
            // Nobody answers there: only a blocked name gets a reply.
            "dns_upstream": ["127.0.0.1:9"],
            "blocked_domains": ["blocked.test"],
            "egress": { "deny_private": false },
        }))
        .expect("server config")
        .bind()
        .expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let server = listener.serve_background();

        let config = ClientConfig::parse(&serde_json::json!({
            "server_addr": addr,
            "psk": PSK,
            "outer_sni": "localhost",
            "tls": { "ca_pem": ca.pem() },
        }))
        .expect("client config");
        let tun = Arc::new(Mutex::new(AppTun::default()));
        let pump = aetherlink_client::lifecycle::attach_pump(Arc::clone(&tun), &config, None)
            .expect("connect");
        let _ = std::fs::remove_dir_all(&dir); // both sides have read theirs
        Self { tun, pump, server }
    }

    fn app(&self) -> MutexGuard<'_, AppTun> {
        self.tun.lock().expect("tun")
    }

    /// Connect the app to `target` and send a request.
    fn request(&self, target: u16) {
        self.app().target = target;
        self.app().send(true, &[]);
        wait_until("handshake", || self.app().expected.is_some());
        self.app().send(false, b"GET");
    }

    fn stop(mut self) {
        assert!(self.pump.is_alive(), "{:?}", self.pump.exit_reason());
        self.pump.stop();
        self.server.request_stop();
        self.server.join();
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a_paused_reader_holds_the_target_back_and_loses_nothing() {
    const PERIOD: usize = 251;
    // Given: a target that sends without end and counts what it got rid of
    let target = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = target.local_addr().expect("addr").port();
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&sent);
    std::thread::spawn(move || {
        let (mut sock, _) = target.accept().expect("accept");
        let block: Vec<u8> = (0..64 * PERIOD).map(|i| (i % PERIOD) as u8).collect();
        while sock.write_all(&block).is_ok() {
            counter.fetch_add(block.len(), Ordering::Relaxed);
        }
    });
    let link = Link::start();
    link.request(port);
    // When: the app does not read -> Then: the target has to wait, instead of
    // filling the memory of the client until it gives the connection up
    let mut before = 0;
    wait_until("the target is held back", || {
        std::thread::sleep(Duration::from_millis(700));
        assert!(!link.app().reset, "the connection was given up");
        let now = sent.load(Ordering::Relaxed);
        now > 0 && std::mem::replace(&mut before, now) == now
    });
    // When: it reads on -> Then: nothing is missing, and the target goes on
    let goal = before + 4 * 1024 * 1024;
    let mut received = 0;
    wait_until("the download goes on", || {
        for byte in link.app().read() {
            assert_eq!(usize::from(byte), received % PERIOD, "byte {received}");
            received += 1;
        }
        assert!(!link.app().reset, "the connection was given up");
        received >= goal
    });
    link.stop();
}

#[test]
fn thousands_of_dns_queries_leave_room_for_a_connection() {
    let link = Link::start();
    // Given: more queries than there are stream ids (4096), each from a port
    // of its own and therefore a UDP flow of its own
    let mut asked = 0;
    for first in (20_000..25_000u16).step_by(500) {
        for port in first..first + 500 {
            let mut query = port.to_be_bytes().to_vec(); // transaction id
            query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            query.extend_from_slice(b"\x07blocked\x04test\x00\x00\x01\x00\x01");
            let packet = build_udp_packet(APP, RESOLVER, port, 53, &query);
            link.app().inbound.push_back(packet);
            asked += 1;
        }
        // Then: every one is answered
        wait_until("DNS answers", || link.app().answers.len() == asked);
    }
    for (port, answer) in &link.app().answers {
        assert_eq!(answer[..2], port.to_be_bytes(), "answer to another query");
    }
    // And: a new connection still gets through
    let target = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = target.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut sock, _) = target.accept().expect("accept");
        sock.read_exact(&mut [0u8; 3]).expect("request");
        sock.write_all(b"hello").expect("reply");
    });
    link.request(port);
    wait_until("the reply", || link.app().finished);
    assert_eq!(link.app().unread, b"hello");
    link.stop();
}
