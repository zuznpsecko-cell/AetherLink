//! Local two-server E2E for the optional RU split-egress cascade.
//!
//! No external network, TUN or administrator rights: client -> A (split) ->
//! direct RU target or A -> B (independent TLS+AUTH) -> target.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aetherlink_core::session::ClientSession;
use aetherlink_crypto::auth::NonceCache;
use aetherlink_frame::codec::FrameHeader;
use aetherlink_frame::FRAME_HEADER_SIZE;
use aetherlink_protocol::{FrameType, DATA_FLOW_CONTROL, VIRTUAL_DNS_IP, VIRTUAL_DNS_PORT};
use aetherlink_server::accept::{serve_connection, ServerCtx};
use aetherlink_server::config::{CascadeConfig, UpstreamConfig};
use aetherlink_server::egress::{Cidr, EgressPolicy};
use aetherlink_server::route_policy::RouteOverrides;
use bytes::BytesMut;

const A_PSK: &[u8] = b"cascade-e2e-inbound-secret-123456";
const B_PSK: &str = "cascade-e2e-outbound-secret-654321";

fn test_site() -> aetherlink_server::static_site::Site {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/linux/fallback");
    aetherlink_server::static_site::Site::load(
        dir,
        aetherlink_server::static_site::SiteSettings::default(),
    )
    .expect("fixture site")
}

struct Identity {
    pem: String,
    tls: Arc<rustls::ServerConfig>,
}

fn identity() -> Identity {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let pem = key.cert.pem();
    let chain = vec![rustls::pki_types::CertificateDer::from(
        key.cert.der().to_vec(),
    )];
    let key_der = key.key_pair.serialize_der();
    let tls = Arc::new(aetherlink_core::tls::server_config(chain, &key_der).expect("tls cfg"));
    Identity { pem, tls }
}

fn base_ctx(identity: &Identity, psk: &[u8]) -> ServerCtx {
    ServerCtx {
        tls: Arc::clone(&identity.tls),
        psk: psk.to_vec(),
        cache: NonceCache::new(),
        site: Arc::new(test_site()),
        dns_upstream: vec!["127.0.0.1:9".to_string()],
        blocklist: aetherlink_server::blocklist::Blocklist::default(),
        egress: EgressPolicy::permissive(),
        live_connections: Arc::new(AtomicUsize::new(0)),
        max_connections: aetherlink_server::accept::DEFAULT_MAX_CONNECTIONS,
        max_connections_per_ip: 0,
        live_per_ip: Arc::new(Mutex::new(HashMap::new())),
        max_streams: aetherlink_server::accept::DEFAULT_MAX_STREAMS,
        cascade: None,
    }
}

fn cascade_config(
    b_addr: SocketAddr,
    b_identity: &Identity,
    b_psk: &str,
    overrides: RouteOverrides,
) -> CascadeConfig {
    CascadeConfig {
        upstream: UpstreamConfig {
            server_addr: b_addr.to_string(),
            outer_sni: "localhost".to_string(),
            psk: b_psk.to_string(),
            ca_pem: Some(b_identity.pem.clone()),
        },
        overrides,
    }
}

struct TestServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(ctx: ServerCtx) -> Self {
        Self::start_at(ctx, "127.0.0.1:0".parse().expect("addr"))
    }

    fn start_at(ctx: ServerCtx, addr: SocketAddr) -> Self {
        let listener = TcpListener::bind(addr).expect("bind test server");
        let addr = listener.local_addr().expect("local addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(Mutex::new(Vec::new()));
        let flag = Arc::clone(&stop);
        let count = Arc::clone(&accepted);
        let conns = Arc::clone(&connections);
        let thread = std::thread::spawn(move || {
            let ctx = Arc::new(ctx);
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        count.fetch_add(1, Ordering::SeqCst);
                        let _ = sock.set_nonblocking(false);
                        if let Ok(clone) = sock.try_clone() {
                            if let Ok(mut list) = conns.lock() {
                                list.push(clone);
                            }
                        }
                        let ctx = Arc::clone(&ctx);
                        let _ = std::thread::Builder::new()
                            .name("cascade-e2e-conn".to_string())
                            .stack_size(2 * 1024 * 1024)
                            .spawn(move || {
                                let mut routes = HashMap::new();
                                let _ = serve_connection(sock, &ctx, &mut routes);
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            accepted,
            connections,
            thread: Some(thread),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    /// Drop every currently established TCP connection while keeping the
    /// listener alive, to simulate B's transport disappearing mid-session.
    fn cut_connections(&self) {
        if let Ok(list) = self.connections.lock() {
            for sock in list.iter() {
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Ok(list) = self.connections.lock() {
            for sock in list.iter() {
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

fn client_tls(port: u16) -> aetherlink_core::tls::ClientTlsStream {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAll;
    impl ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end: &CertificateDer<'_>,
            _mid: &[CertificateDer<'_>],
            _name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    let cfg =
        Arc::new(aetherlink_core::tls::client_config(Arc::new(AcceptAll)).expect("client cfg"));
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("connect A");
    let name = aetherlink_core::tls::server_name("localhost").expect("sni");
    let stream = aetherlink_core::tls::connect_tls(sock, name, &cfg).expect("client tls");
    let _ = stream
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(10)));
    stream
}

fn read_raw(stream: &mut aetherlink_core::tls::ClientTlsStream) -> (FrameHeader, Vec<u8>) {
    let mut hb = [0u8; FRAME_HEADER_SIZE];
    stream.read_exact(&mut hb).expect("read header");
    let mut buf = BytesMut::from(&hb[..]);
    let header = FrameHeader::decode(&mut buf).expect("decode header");
    let mut ct = vec![0u8; header.length as usize];
    stream.read_exact(&mut ct).expect("read body");
    (header, ct)
}

fn write_raw(stream: &mut aetherlink_core::tls::ClientTlsStream, header: &FrameHeader, ct: &[u8]) {
    let mut buf = BytesMut::new();
    header.encode(&mut buf);
    stream.write_all(&buf).expect("write header");
    stream.write_all(ct).expect("write body");
    stream.flush().expect("flush");
}

struct TestClient {
    stream: aetherlink_core::tls::ClientTlsStream,
    sess: ClientSession,
    pending: HashMap<u16, Vec<u8>>,
}

impl TestClient {
    fn connect(port: u16, nonce_byte: u8) -> Self {
        let mut stream = client_tls(port);
        let nonce = [nonce_byte; 32];
        let sess =
            aetherlink_core::session::handshake_client(&mut stream, A_PSK, &nonce).expect("auth A");
        Self {
            stream,
            sess,
            pending: HashMap::new(),
        }
    }

    fn open_tcp(&mut self, host: &str, port: u16) -> u16 {
        let id = self.sess.mux.open_tcp(host, port).expect("open tcp");
        let sealed = self
            .sess
            .mux
            .seal_open_tcp(self.sess.keys.tx_key(), id, 128)
            .expect("seal open");
        write_raw(&mut self.stream, &sealed.header, &sealed.ciphertext);
        id
    }

    fn open_udp(&mut self, host: &str, port: u16) -> u16 {
        let id = self.sess.mux.open_udp(host, port).expect("open udp");
        let sealed = self
            .sess
            .mux
            .seal_open_udp(self.sess.keys.tx_key(), id, 128)
            .expect("seal open");
        write_raw(&mut self.stream, &sealed.header, &sealed.ciphertext);
        id
    }

    fn send_data(&mut self, id: u16, payload: &[u8]) {
        let sealed = self
            .sess
            .mux
            .seal_data(self.sess.keys.tx_key(), id, payload, 128)
            .expect("seal data");
        write_raw(&mut self.stream, &sealed.header, &sealed.ciphertext);
    }

    fn send_datagram(&mut self, id: u16, payload: &[u8]) {
        let sealed = self
            .sess
            .mux
            .seal_datagram(self.sess.keys.tx_key(), id, payload, 128)
            .expect("seal datagram");
        write_raw(&mut self.stream, &sealed.header, &sealed.ciphertext);
    }

    fn recv_data(&mut self, id: u16, want: usize) -> Vec<u8> {
        let mut out = self.pending.remove(&id).unwrap_or_default();
        while out.len() < want {
            let (header, ct) = read_raw(&mut self.stream);
            assert_eq!(header.stream_id, id, "unexpected stream id");
            assert_eq!(header.frame_type, FrameType::Data, "expected DATA");
            let payload = self
                .sess
                .mux
                .open_data(self.sess.keys.rx_key(), &header, &ct)
                .expect("open data");
            assert!(
                !payload.is_empty(),
                "unexpected FIN before payload completed"
            );
            out.extend_from_slice(&payload);
        }
        let rest = out.split_off(want);
        if !rest.is_empty() {
            self.pending.insert(id, rest);
        }
        out
    }

    fn recv_datagram(&mut self, id: u16) -> Vec<u8> {
        let (header, ct) = read_raw(&mut self.stream);
        assert_eq!(header.stream_id, id, "unexpected UDP flow id");
        assert_eq!(header.frame_type, FrameType::UdpDatagram);
        self.sess
            .mux
            .open_datagram(self.sess.keys.rx_key(), &header, &ct)
            .expect("open datagram")
    }

    fn try_read_raw(&mut self) -> std::io::Result<(FrameHeader, Vec<u8>)> {
        let mut hb = [0u8; FRAME_HEADER_SIZE];
        self.stream.read_exact(&mut hb)?;
        let mut buf = BytesMut::from(&hb[..]);
        let header = FrameHeader::decode(&mut buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let mut ct = vec![0u8; header.length as usize];
        self.stream.read_exact(&mut ct)?;
        Ok((header, ct))
    }

    fn drain_data_until_silence(&mut self, id: u16, timeout: Duration) -> usize {
        let _ = self.stream.get_ref().set_read_timeout(Some(timeout));
        let mut total = 0usize;
        while let Ok((header, ct)) = self.try_read_raw() {
            if header.frame_type == FrameType::Data && header.stream_id == id {
                let payload = self
                    .sess
                    .mux
                    .open_data(self.sess.keys.rx_key(), &header, &ct)
                    .expect("open data while draining");
                total += payload.len();
            }
        }
        let _ = self
            .stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(10)));
        total
    }

    fn expect_fin(&mut self, id: u16) {
        loop {
            let (header, ct) = read_raw(&mut self.stream);
            if header.stream_id == id && header.frame_type == FrameType::Data {
                let payload = self
                    .sess
                    .mux
                    .open_data(self.sess.keys.rx_key(), &header, &ct)
                    .expect("open close frame");
                if payload.is_empty() {
                    return;
                }
            }
        }
    }

    fn send_rst(&mut self, id: u16) {
        let body = [0u8; 16];
        let header = FrameHeader {
            length: body.len() as u32,
            frame_type: FrameType::Rst,
            flags: 0,
            stream_id: id,
            sequence: 0,
            generation: 0,
        };
        write_raw(&mut self.stream, &header, &body);
    }

    fn send_window_update(&mut self, id: u16, total: u32) {
        let mut body = [0u8; 16];
        body[..4].copy_from_slice(&total.to_be_bytes());
        let header = FrameHeader {
            length: body.len() as u32,
            frame_type: FrameType::WindowUpdate,
            flags: 0,
            stream_id: id,
            sequence: 0,
            generation: 0,
        };
        write_raw(&mut self.stream, &header, &body);
    }
}

struct TcpEcho {
    port: u16,
    dials: Arc<AtomicUsize>,
    _thread: JoinHandle<()>,
}

fn tcp_echo_on(ip: &str) -> TcpEcho {
    let listener = TcpListener::bind((ip, 0)).expect("bind tcp echo");
    let port = listener.local_addr().expect("echo addr").port();
    let dials = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&dials);
    let thread = std::thread::spawn(move || {
        while let Ok((mut sock, _)) = listener.accept() {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = sock.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    TcpEcho {
        port,
        dials,
        _thread: thread,
    }
}

struct UdpEcho {
    port: u16,
    packets: Arc<AtomicUsize>,
}

fn udp_echo_on(ip: &str) -> UdpEcho {
    let sock = UdpSocket::bind((ip, 0)).expect("bind udp echo");
    let port = sock.local_addr().expect("udp addr").port();
    let packets = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&packets);
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = sock.send_to(&buf[..n], from);
        }
    });
    UdpEcho { port, packets }
}

fn name(labels: &[&str], out: &mut Vec<u8>) {
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn dns_query(txid: u16, labels: &[&str]) -> Vec<u8> {
    let mut out = txid.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    name(labels, &mut out);
    out.extend_from_slice(&[0, 1, 0, 1]);
    out
}

fn dns_answer(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut pos = 12;
    while query.get(pos).copied().is_some_and(|n| n != 0) {
        pos += 1 + usize::from(query[pos]);
    }
    let qend = pos + 1 + 4;
    let qname = &query[12..qend - 4];
    let mut out = Vec::new();
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    out.extend_from_slice(&query[12..qend]);
    let target = ["cdn", "foreign", "com"];
    let mut target_wire = Vec::new();
    name(&target, &mut target_wire);
    // CNAME owner -> target.
    out.extend_from_slice(qname);
    out.extend_from_slice(&[0, 5, 0, 1]);
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
    out.extend_from_slice(&target_wire);
    // A target -> ip.
    out.extend_from_slice(&target_wire);
    out.extend_from_slice(&[0, 1, 0, 1]);
    out.extend_from_slice(&(ttl.saturating_mul(2)).to_be_bytes());
    out.extend_from_slice(&[0, 4]);
    out.extend_from_slice(&ip.octets());
    out
}

struct FakeDns {
    addr: String,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FakeDns {
    fn start(answer: Ipv4Addr) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind fake dns");
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .expect("dns timeout");
        let addr = sock.local_addr().expect("dns addr").to_string();
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let count = Arc::clone(&queries);
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !flag.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        count.fetch_add(1, Ordering::SeqCst);
                        let reply = dns_answer(&buf[..n], answer, 60);
                        let _ = sock.send_to(&reply, from);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            queries,
            stop,
            thread: Some(thread),
        }
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn closed_udp_addr() -> String {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind closed udp");
    sock.local_addr().expect("addr").to_string()
}

fn overrides_direct(ip: &str) -> RouteOverrides {
    RouteOverrides {
        direct_cidrs: vec![Cidr::parse(ip).expect("direct cidr")],
        ..RouteOverrides::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn start_pair(
    b_ctx: ServerCtx,
    a_identity: &Identity,
    b_identity: &Identity,
    b_psk: &str,
    overrides: RouteOverrides,
    a_egress: EgressPolicy,
    a_blocklist: aetherlink_server::blocklist::Blocklist,
    a_dns_upstream: Vec<String>,
) -> (TestServer, TestServer) {
    let b = TestServer::start(b_ctx);
    let mut a_ctx = base_ctx(a_identity, A_PSK);
    a_ctx.egress = a_egress;
    a_ctx.blocklist = a_blocklist;
    a_ctx.dns_upstream = a_dns_upstream;
    a_ctx.cascade = Some(cascade_config(b.addr, b_identity, b_psk, overrides));
    let a = TestServer::start(a_ctx);
    (a, b)
}

/// Accepts TCP connections and never answers TLS; models a slow/hung B.
struct Blackhole {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl Blackhole {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind blackhole");
        let addr = listener.local_addr().expect("blackhole addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(Mutex::new(Vec::new()));
        let flag = Arc::clone(&stop);
        let count = Arc::clone(&accepted);
        let conns = Arc::clone(&connections);
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        count.fetch_add(1, Ordering::SeqCst);
                        let _ = sock.set_nonblocking(false);
                        // Hold the socket without reading or writing TLS.
                        if let Ok(mut list) = conns.lock() {
                            list.push(sock);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            accepted,
            connections,
            thread: Some(thread),
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Blackhole {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Ok(list) = self.connections.lock() {
            for sock in list.iter() {
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

#[test]
fn ru_direct_and_non_ru_via_b_in_one_session() {
    let b_identity = identity();
    let a_identity = identity();
    let fake_dns = FakeDns::start(Ipv4Addr::new(127, 0, 0, 2));
    let mut b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    b_ctx.dns_upstream = vec![fake_dns.addr.clone()];
    // B deliberately refuses the RU target: if the RU flow were sent to B it
    // would fail, while the non-RU loopback target stays reachable via B.
    b_ctx.egress = EgressPolicy::new(
        false,
        Vec::new(),
        vec![Cidr::parse("127.0.0.2/32").expect("cidr")],
    );
    let ru_echo = tcp_echo_on("127.0.0.2");
    let b_echo = tcp_echo_on("127.0.0.1");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        RouteOverrides::default(),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );

    let mut client = TestClient::connect(a.port(), 0x11);
    // Virtual DNS must go through B (A's upstream is a closed port).
    let dns_id = client.open_udp(VIRTUAL_DNS_IP, VIRTUAL_DNS_PORT);
    let query = dns_query(0x4242, &["site", "ru"]);
    client.send_datagram(dns_id, &query);
    let answer = client.recv_datagram(dns_id);
    assert_eq!(answer, dns_answer(&query, Ipv4Addr::new(127, 0, 0, 2), 60));
    assert_eq!(fake_dns.queries(), 1, "DNS went through B's upstream");

    // The verified RU name on 127.0.0.2 must select direct A. B denies that
    // address, so this can only succeed through A's own egress.
    let ru_id = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(ru_id, b"ru-direct");
    assert_eq!(client.recv_data(ru_id, 9), b"ru-direct");

    // A name with no RU match goes to B. `localhost` resolves to 127.0.0.1,
    // which B allows; B's accept counter proves the A->B session exists.
    let b_id = client.open_tcp("localhost", b_echo.port);
    client.send_data(b_id, b"via-b");
    assert_eq!(client.recv_data(b_id, 5), b"via-b");
    assert_eq!(b.accepted(), 1, "one lazy A->B session per client session");
    assert_eq!(ru_echo.dials.load(Ordering::SeqCst), 1);
    assert_eq!(b_echo.dials.load(Ordering::SeqCst), 1);
}

#[test]
fn ru_only_session_never_opens_b_and_survives_b_denying_it() {
    let b_identity = identity();
    let a_identity = identity();
    let mut b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    b_ctx.egress = EgressPolicy::new(
        false,
        Vec::new(),
        vec![Cidr::parse("127.0.0.2/32").expect("cidr")],
    );
    let ru_echo = tcp_echo_on("127.0.0.2");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x12);
    let id = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(id, b"only-ru");
    assert_eq!(client.recv_data(id, 7), b"only-ru");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(b.accepted(), 0, "no B connection for a direct-only session");
    assert_eq!(ru_echo.dials.load(Ordering::SeqCst), 1);
}

#[test]
fn b_denial_closes_only_bound_flow_and_ru_flow_keeps_working() {
    let b_identity = identity();
    let a_identity = identity();
    let mut b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    b_ctx.egress = EgressPolicy::new(
        false,
        Vec::new(),
        vec![Cidr::parse("127.0.0.1/32").expect("cidr")],
    );
    let denied_target = tcp_echo_on("127.0.0.1");
    let ru_echo = tcp_echo_on("127.0.0.2");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x13);
    let bad = client.open_tcp("127.0.0.1", denied_target.port);
    client.send_data(bad, b"must-not-arrive");
    client.expect_fin(bad);
    assert_eq!(denied_target.dials.load(Ordering::SeqCst), 0);
    assert_eq!(b.accepted(), 1, "the flow was attempted via B");

    let good = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(good, b"ru-alive");
    assert_eq!(client.recv_data(good, 8), b"ru-alive");
}

#[test]
fn udp_echo_through_direct_a_and_upstream_b() {
    let b_identity = identity();
    let a_identity = identity();
    let mut b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    b_ctx.egress = EgressPolicy::new(
        false,
        Vec::new(),
        vec![Cidr::parse("127.0.0.2/32").expect("cidr")],
    );
    let ru_udp = udp_echo_on("127.0.0.2");
    let b_udp = udp_echo_on("127.0.0.1");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x14);
    let ru_id = client.open_udp("127.0.0.2", ru_udp.port);
    client.send_datagram(ru_id, b"udp-a");
    assert_eq!(client.recv_datagram(ru_id), b"udp-a");
    let b_id = client.open_udp("127.0.0.1", b_udp.port);
    client.send_datagram(b_id, b"udp-b");
    assert_eq!(client.recv_datagram(b_id), b"udp-b");
    assert_eq!(ru_udp.packets.load(Ordering::SeqCst), 1);
    assert_eq!(b_udp.packets.load(Ordering::SeqCst), 1);
    assert_eq!(b.accepted(), 1);
}

#[test]
fn large_transfer_and_fin_work_on_both_paths() {
    let b_identity = identity();
    let a_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let ru_echo = tcp_echo_on("127.0.0.2");
    let b_echo = tcp_echo_on("127.0.0.1");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x15);
    for (host, port) in [("127.0.0.2", ru_echo.port), ("localhost", b_echo.port)] {
        let id = client.open_tcp(host, port);
        for chunk_index in 0..64usize {
            let fill = (chunk_index % 251) as u8;
            let payload = vec![fill; 16 * 1024];
            client.send_data(id, &payload);
            let echoed = client.recv_data(id, payload.len());
            assert_eq!(echoed, payload, "chunk {chunk_index} via {host}");
        }
        // Empty DATA is the half-close; the echo target sees EOF, closes, and
        // the bridge must translate the resulting FIN back to the client.
        client.send_data(id, &[]);
        client.expect_fin(id);
    }
    assert_eq!(ru_echo.dials.load(Ordering::SeqCst), 1);
    assert_eq!(b_echo.dials.load(Ordering::SeqCst), 1);
    assert_eq!(b.accepted(), 1);
}

#[test]
fn rst_and_recycled_id_never_mix_old_b_flow_with_new_direct_flow() {
    let b_identity = identity();
    let a_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let b_echo = tcp_echo_on("127.0.0.1");
    let ru_echo = tcp_echo_on("127.0.0.2");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x16);
    let id = client.open_tcp("localhost", b_echo.port);
    assert_eq!(id, 1);
    client.send_data(id, b"old-b");
    assert_eq!(client.recv_data(id, 5), b"old-b");
    client.send_rst(id);
    client
        .sess
        .mux
        .close(id)
        .expect("close old client incarnation");
    // Reuse the same id with a newer generation, now pointing at RU/direct A.
    client
        .sess
        .mux
        .register_inbound(id, "127.0.0.2", ru_echo.port, false)
        .expect("recycle id");
    let open = client
        .sess
        .mux
        .seal_open_tcp(client.sess.keys.tx_key(), id, 128)
        .expect("seal recycled open");
    write_raw(&mut client.stream, &open.header, &open.ciphertext);
    client.send_data(id, b"new-a");
    assert_eq!(client.recv_data(id, 5), b"new-a");
    assert_eq!(ru_echo.dials.load(Ordering::SeqCst), 1);
    assert_eq!(b.accepted(), 1);
}

#[test]
fn multiple_clients_with_same_ids_are_isolated() {
    let b_identity = identity();
    let a_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let target_one = tcp_echo_on("127.0.0.1");
    let target_two = tcp_echo_on("127.0.0.2");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        RouteOverrides::default(),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut first = TestClient::connect(a.port(), 0x21);
    let mut second = TestClient::connect(a.port(), 0x22);
    let first_id = first.open_tcp("127.0.0.1", target_one.port);
    let second_id = second.open_tcp("127.0.0.2", target_two.port);
    assert_eq!((first_id, second_id), (1, 1));
    first.send_data(first_id, b"client-one");
    second.send_data(second_id, b"client-two");
    assert_eq!(first.recv_data(first_id, 10), b"client-one");
    assert_eq!(second.recv_data(second_id, 10), b"client-two");
    assert_eq!(b.accepted(), 2, "one independent B session per client");
    assert_eq!(target_one.dials.load(Ordering::SeqCst), 1);
    assert_eq!(target_two.dials.load(Ordering::SeqCst), 1);
}

#[test]
fn b_offline_fails_closed_ru_survives_and_new_flow_recovers() {
    let b_identity = identity();
    let a_identity = identity();
    let probe = TcpListener::bind("127.0.0.1:0").expect("reserve B port");
    let b_addr = probe.local_addr().expect("B addr");
    drop(probe);
    let ru_echo = tcp_echo_on("127.0.0.2");
    let b_echo = tcp_echo_on("127.0.0.1");
    let mut a_ctx = base_ctx(&a_identity, A_PSK);
    a_ctx.cascade = Some(cascade_config(
        b_addr,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
    ));
    let a = TestServer::start(a_ctx);
    let mut client = TestClient::connect(a.port(), 0x31);
    let ru_id = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(ru_id, b"ru-before");
    assert_eq!(client.recv_data(ru_id, 9), b"ru-before");

    let failed = client.open_tcp("127.0.0.1", b_echo.port);
    client.send_data(failed, b"must-not-leak-direct");
    client.expect_fin(failed);
    assert_eq!(
        b_echo.dials.load(Ordering::SeqCst),
        0,
        "B-offline flow must never dial direct via A"
    );

    std::thread::sleep(Duration::from_millis(350));
    let b = TestServer::start_at(base_ctx(&b_identity, B_PSK.as_bytes()), b_addr);
    let recovered = client.open_tcp("127.0.0.1", b_echo.port);
    client.send_data(recovered, b"recovered");
    assert_eq!(client.recv_data(recovered, 9), b"recovered");
    assert_eq!(b.accepted(), 1);
    // The original RU flow never changed its path and still works.
    client.send_data(ru_id, b"ru-after");
    assert_eq!(client.recv_data(ru_id, 8), b"ru-after");
}

#[test]
fn b_disconnect_closes_bound_flows_and_new_flow_reconnects() {
    let b_identity = identity();
    let a_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let ru_echo = tcp_echo_on("127.0.0.2");
    let b_echo = tcp_echo_on("127.0.0.1");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x41);
    let ru_id = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(ru_id, b"ru-1");
    assert_eq!(client.recv_data(ru_id, 4), b"ru-1");
    let b_id = client.open_tcp("127.0.0.1", b_echo.port);
    client.send_data(b_id, b"b-1");
    assert_eq!(client.recv_data(b_id, 3), b"b-1");
    assert_eq!(b.accepted(), 1);

    b.cut_connections();
    client.expect_fin(b_id);
    client.send_data(ru_id, b"ru-2");
    assert_eq!(client.recv_data(ru_id, 4), b"ru-2");

    std::thread::sleep(Duration::from_millis(350));
    let new_b = client.open_tcp("127.0.0.1", b_echo.port);
    client.send_data(new_b, b"b-2");
    assert_eq!(client.recv_data(new_b, 3), b"b-2");
    assert!(b.accepted() >= 2, "new B session was established");
}

fn assert_bad_credentials(use_wrong_ca: bool) {
    let b_identity = identity();
    let a_identity = identity();
    let wrong_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let ru_echo = tcp_echo_on("127.0.0.2");
    let target = tcp_echo_on("127.0.0.1");
    let b = TestServer::start(b_ctx);
    let mut a_ctx = base_ctx(&a_identity, A_PSK);
    let upstream = UpstreamConfig {
        server_addr: b.addr.to_string(),
        outer_sni: "localhost".to_string(),
        psk: if use_wrong_ca {
            B_PSK.to_string()
        } else {
            "wrong-outbound-psk-long-enough-000".to_string()
        },
        ca_pem: Some(if use_wrong_ca {
            wrong_identity.pem.clone()
        } else {
            b_identity.pem.clone()
        }),
    };
    a_ctx.cascade = Some(CascadeConfig {
        upstream,
        overrides: overrides_direct("127.0.0.2/32"),
    });
    let a = TestServer::start(a_ctx);
    let mut client = TestClient::connect(a.port(), if use_wrong_ca { 0x52 } else { 0x51 });
    let bad = client.open_tcp("127.0.0.1", target.port);
    client.send_data(bad, b"must-not-go-direct");
    client.expect_fin(bad);
    assert_eq!(
        target.dials.load(Ordering::SeqCst),
        0,
        "failed A->B auth/TLS must not fall back direct"
    );
    // RU direct traffic is independent of the broken B credentials.
    let good = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(good, b"ru-ok");
    assert_eq!(client.recv_data(good, 5), b"ru-ok");
    assert!(b.accepted() >= 1, "A attempted the configured B endpoint");
}

#[test]
fn wrong_b_psk_fails_closed_without_direct_fallback() {
    assert_bad_credentials(false);
}

#[test]
fn wrong_b_ca_fails_closed_without_direct_fallback() {
    assert_bad_credentials(true);
}

#[test]
fn a_egress_private_cannot_be_bypassed_through_b() {
    let b_identity = identity();
    let a_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let target = tcp_echo_on("127.0.0.1");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        RouteOverrides::default(),
        EgressPolicy::new(true, Vec::new(), Vec::new()),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x61);
    let literal = client.open_tcp("127.0.0.1", target.port);
    client.send_data(literal, b"private-literal");
    client.expect_fin(literal);
    assert_eq!(target.dials.load(Ordering::SeqCst), 0);
    assert_eq!(b.accepted(), 0, "literal denied before contacting B");

    let domain = client.open_tcp("localhost", target.port);
    client.send_data(domain, b"private-domain");
    client.expect_fin(domain);
    assert_eq!(
        target.dials.load(Ordering::SeqCst),
        0,
        "domain preflight must reject private resolution on A"
    );
}

#[test]
fn b_egress_private_is_enforced_for_forwarded_flow() {
    let b_identity = identity();
    let a_identity = identity();
    let mut b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    b_ctx.egress = EgressPolicy::new(true, Vec::new(), Vec::new());
    let target = tcp_echo_on("127.0.0.1");
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        RouteOverrides::default(),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x62);
    let id = client.open_tcp("127.0.0.1", target.port);
    client.send_data(id, b"private");
    client.expect_fin(id);
    assert_eq!(target.dials.load(Ordering::SeqCst), 0);
    assert_eq!(
        b.accepted(),
        1,
        "A forwarded the open to B, which refused it"
    );
}

#[test]
fn blocked_dns_query_is_answered_on_a_and_never_reaches_b() {
    let b_identity = identity();
    let a_identity = identity();
    let fake_dns = FakeDns::start(Ipv4Addr::new(127, 0, 0, 2));
    let mut b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    b_ctx.dns_upstream = vec![fake_dns.addr.clone()];
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        RouteOverrides::default(),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::from_entries(["blocked.test"]),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x63);
    let id = client.open_udp(VIRTUAL_DNS_IP, VIRTUAL_DNS_PORT);
    let blocked = dns_query(0x7777, &["blocked", "test"]);
    client.send_datagram(id, &blocked);
    let answer = client.recv_datagram(id);
    assert_eq!(&answer[..2], &[0x77, 0x77]);
    assert_eq!(answer[2] & 0x80, 0x80);
    assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 0);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(fake_dns.queries(), 0, "blocked query must not reach B");

    let allowed = dns_query(0x7778, &["site", "ru"]);
    client.send_datagram(id, &allowed);
    let answer = client.recv_datagram(id);
    assert_eq!(
        answer,
        dns_answer(&allowed, Ipv4Addr::new(127, 0, 0, 2), 60)
    );
    assert_eq!(fake_dns.queries(), 1);
    assert_eq!(b.accepted(), 1);
}

#[test]
fn slow_b_does_not_block_ru_and_queue_overflow_closes_only_b_flow() {
    let b_identity = identity();
    let a_identity = identity();
    let blackhole = Blackhole::start();
    let ru_echo = tcp_echo_on("127.0.0.2");
    let mut a_ctx = base_ctx(&a_identity, A_PSK);
    a_ctx.cascade = Some(cascade_config(
        blackhole.addr,
        &b_identity,
        B_PSK,
        overrides_direct("127.0.0.2/32"),
    ));
    let a = TestServer::start(a_ctx);
    let mut client = TestClient::connect(a.port(), 0x71);
    let slow_id = client.open_tcp("127.0.0.1", 9);
    let ru_id = client.open_tcp("127.0.0.2", ru_echo.port);
    let started = Instant::now();
    client.send_data(ru_id, b"ru-fast");
    assert_eq!(client.recv_data(ru_id, 7), b"ru-fast");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "hung B handshake must not block RU flow"
    );
    for index in 0..400u32 {
        let mut chunk = vec![0u8; 512];
        chunk[..4].copy_from_slice(&index.to_be_bytes());
        client.send_data(slow_id, &chunk);
    }
    client.expect_fin(slow_id);
    assert_eq!(
        blackhole.accepted(),
        1,
        "the B-bound flow reached the hung endpoint"
    );
    client.send_data(ru_id, b"ru-still");
    assert_eq!(client.recv_data(ru_id, 8), b"ru-still");
    assert_eq!(ru_echo.dials.load(Ordering::SeqCst), 1);
}

#[test]
fn window_update_is_translated_to_b_and_bounds_download() {
    let b_identity = identity();
    let a_identity = identity();
    let b_ctx = base_ctx(&b_identity, B_PSK.as_bytes());
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind infinite target");
    let target_port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept infinite target");
        while sock.write_all(&[0x5Au8; 16 * 1024]).is_ok() {}
    });
    let (a, b) = start_pair(
        b_ctx,
        &a_identity,
        &b_identity,
        B_PSK,
        RouteOverrides::default(),
        EgressPolicy::permissive(),
        aetherlink_server::blocklist::Blocklist::default(),
        vec![closed_udp_addr()],
    );
    let mut client = TestClient::connect(a.port(), 0x72);
    let id = client.open_tcp("localhost", target_port);
    client.send_data(id, b"GET");
    let mut got = 0usize;
    while got < 256 * 1024 {
        let (header, ct) = read_raw(&mut client.stream);
        assert_eq!(header.stream_id, id);
        assert_eq!(header.frame_type, FrameType::Data);
        assert_ne!(
            header.flags & DATA_FLOW_CONTROL,
            0,
            "A must announce flow control on re-sealed DATA"
        );
        let payload = client
            .sess
            .mux
            .open_data(client.sess.keys.rx_key(), &header, &ct)
            .expect("open download");
        got += payload.len();
    }
    client.send_window_update(id, 1);
    let in_flight = client.drain_data_until_silence(id, Duration::from_millis(350));
    assert!(
        in_flight < 16 * 1024 * 1024,
        "B must stop after its limit, drained {in_flight} bytes"
    );
    let received = got + in_flight;
    client.send_window_update(id, (received + 262_144) as u32);
    let more = client.drain_data_until_silence(id, Duration::from_millis(350));
    assert!(more > 0, "raising the limit resumes the download");
    assert!(
        more <= 2 * 1024 * 1024,
        "resumed bytes stay bounded: {more}"
    );
    assert_eq!(b.accepted(), 1);
}

#[test]
fn server_bind_config_end_to_end_routes_ru_direct_and_non_ru_via_b() {
    use serde_json::json;

    let dir = std::env::temp_dir().join(format!(
        "aetherlink-cascade-bind-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let make_files = |name: &str| {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
        let cert = dir.join(format!("{name}-cert.pem"));
        let key_path = dir.join(format!("{name}-key.pem"));
        let cert_pem = key.cert.pem();
        std::fs::write(&cert, &cert_pem).expect("write cert");
        std::fs::write(&key_path, key.key_pair.serialize_pem()).expect("write key");
        (
            cert.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
            cert_pem,
        )
    };
    let (b_cert, b_key, b_cert_pem) = make_files("b");
    let (a_cert, a_key, _) = make_files("a");
    let site = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/linux/fallback")
        .canonicalize()
        .expect("fallback site")
        .to_string_lossy()
        .to_string();

    let b_listener = aetherlink_server::Server::new(json!({"server": {
        "listen": "127.0.0.1:0",
        "tls_cert": b_cert,
        "tls_key": b_key,
        "psk": B_PSK,
        "local_static_root": site,
        "dns_upstream": ["127.0.0.1:9"],
        "blocklist_enabled": false,
        "egress": {"deny_private": false, "deny": ["127.0.0.2/32"]},
    }}))
    .expect("B config")
    .bind()
    .expect("B bind");
    let b_addr = b_listener.local_addr().expect("B local addr");
    let b_guard = b_listener.serve_background();

    let a_listener = aetherlink_server::Server::new(json!({"server": {
        "listen": "127.0.0.1:0",
        "tls_cert": a_cert,
        "tls_key": a_key,
        "psk": std::str::from_utf8(A_PSK).expect("A psk utf8"),
        "local_static_root": site,
        "dns_upstream": ["127.0.0.1:9"],
        "blocklist_enabled": false,
        "egress": {"deny_private": false},
        "cascade": {
            "mode": "ru_direct_other_upstream",
            "upstream": {
                "server_addr": b_addr.to_string(),
                "outer_sni": "localhost",
                "psk": B_PSK,
                "ca_pem": b_cert_pem,
            },
            "direct_cidrs": ["127.0.0.2/32"],
        },
    }}))
    .expect("A config")
    .bind()
    .expect("A bind with working cascade");
    let a_addr = a_listener.local_addr().expect("A local addr");
    let a_guard = a_listener.serve_background();

    let ru_echo = tcp_echo_on("127.0.0.2");
    let b_echo = tcp_echo_on("127.0.0.1");
    let mut client = TestClient::connect(a_addr.port(), 0x73);
    let ru_id = client.open_tcp("127.0.0.2", ru_echo.port);
    client.send_data(ru_id, b"bind-ru");
    assert_eq!(client.recv_data(ru_id, 7), b"bind-ru");
    let b_id = client.open_tcp("localhost", b_echo.port);
    client.send_data(b_id, b"bind-b");
    assert_eq!(client.recv_data(b_id, 6), b"bind-b");
    drop(client);
    a_guard.request_stop();
    a_guard.join();
    b_guard.request_stop();
    b_guard.join();
    let _ = std::fs::remove_dir_all(&dir);
}
