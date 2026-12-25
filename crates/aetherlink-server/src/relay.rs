//! TCP/UDP relay: dial the target, pipe bytes both ways.
//!
//! The mux layer owns framing/crypto; relay owns the plain sockets.

use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::egress::{EgressDenied, EgressPolicy};
use crate::{Result, ServerError};

/// Bound for outbound TCP dials: a silent target must fail fast instead of
/// inheriting the ~21s OS connect stall and serially blocking the mux.
const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// How a dial failed: refused is definitive (nothing listens, stable),
// anything else is transient (congestion, slow path — retry-worthy).
/// Only [`DialFail::Refused`] may cool a target down; cooling on transient
/// failures blacks out whole tests after one slow dial (seen live: 0.00 on
/// speedtest upload after a single stall).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFail {
    Refused,
    Transient,
}

/// Classify a dial error for cooldown decisions (pure, unit-tested).
pub fn classify_dial_err(e: &std::io::Error) -> DialFail {
    if e.kind() == std::io::ErrorKind::ConnectionRefused {
        DialFail::Refused
    } else {
        DialFail::Transient
    }
}

/// Split resolved candidates into (any_denied, allowed in resolver order).
///
/// A name can resolve to a mix of allowed and denied addresses (DEC-021):
/// a denied sibling must not veto the allowed ones — the caller tries each
/// allowed candidate in turn and only refuses the target outright when no
/// candidate survives the policy.
fn partition_candidates(
    addrs: impl IntoIterator<Item = SocketAddr>,
    egress: &EgressPolicy,
) -> (bool, Vec<SocketAddr>) {
    let mut denied = false;
    let mut allowed = Vec::new();
    for addr in addrs {
        if egress.check(addr.ip()).is_ok() {
            allowed.push(addr);
        } else {
            denied = true;
        }
    }
    (denied, allowed)
}

/// Dial `(addr, port)` for a relayed stream.
///
/// Failure kind travels with the error so the loop cools down only
/// definitive refusals (see [`DialFail`]).
///
/// Runs in the per-stream worker, never on the tunnel loop (DEC-022). The
/// egress check (DEC-021) is applied per **resolved** address: a name says
/// nothing about where it points. Denied siblings are skipped, not fatal:
/// `Refused` is reported only when no candidate survives the policy.
pub fn dial_tcp(
    addr: &str,
    port: u16,
    egress: &EgressPolicy,
) -> std::result::Result<TcpStream, DialFail> {
    let target = format!("{addr}:{port}");
    let addrs = match target.to_socket_addrs() {
        Ok(a) => a,
        Err(_) => return Err(DialFail::Transient),
    };
    let (denied, allowed) = partition_candidates(addrs, egress);
    let mut last = DialFail::Transient;
    let mut attempted = false;
    for sock_addr in allowed {
        attempted = true;
        match TcpStream::connect_timeout(&sock_addr, TCP_DIAL_TIMEOUT) {
            Ok(stream) => {
                // Leave SO_SNDBUF/SO_RCVBUF unlocked so Linux tcp_rmem/tcp_wmem
                // auto-tunes dynamically up to 16 MiB without SOCK_*BUF_LOCK.
                // Nagle would stall our small per-frame writes behind
                // delayed ACKs (seen live as a hard ~40pps cap).
                if stream.set_nodelay(true).is_err() {
                    return Err(DialFail::Transient);
                }
                return Ok(stream);
            }
            Err(e) => last = classify_dial_err(&e),
        }
    }
    // No candidate survived the policy: definitive (the policy refuses
    // this target on every retry), so classify as refused and let the
    // caller cool it down — the same verdict the old first-denied early
    // return produced.
    if denied && !attempted {
        return Err(DialFail::Refused);
    }
    Err(last)
}

/// Unspecified bind address in `dest`'s family: an IPv4 socket cannot
/// `connect` to an IPv6 destination (and vice versa), so the ephemeral
/// socket must start in the destination's family.
fn udp_bind_addr(dest: &SocketAddr) -> &'static str {
    if dest.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    }
}

/// Relay one UDP datagram: send `payload`, wait for the reply.
///
/// Bounded by `timeout` so a silent target can never stall the mux.
pub fn relay_udp(
    addr: &str,
    port: u16,
    payload: &[u8],
    timeout: Duration,
    egress: &EgressPolicy,
) -> Result<Vec<u8>> {
    let target = format!("{addr}:{port}");
    // Resolve first so the policy sees addresses, not the name (DEC-021).
    // `UdpSocket::connect` would resolve internally, bypassing the check.
    // A name can resolve to several addresses (and a resolved name can mix
    // allowed and denied ones), so keep the first accepted candidate and
    // report the real reason when none survives.
    let candidates = target
        .to_socket_addrs()
        .map_err(|e| ServerError::RelayError(format!("udp resolve {target}: {e}")))?;
    let mut denied: Option<EgressDenied> = None;
    let mut allowed: Option<SocketAddr> = None;
    for cand in candidates {
        match egress.check(cand.ip()) {
            Ok(()) => {
                allowed = Some(cand);
                break;
            }
            Err(reason) => {
                denied.get_or_insert(reason);
            }
        }
    }
    let dest = match allowed {
        Some(dest) => dest,
        None => match denied {
            Some(reason) => {
                return Err(ServerError::RelayError(format!(
                    "udp target {target}: {}",
                    reason.as_str()
                )));
            }
            None => {
                return Err(ServerError::RelayError(format!(
                    "udp target {target}: no address"
                )));
            }
        },
    };
    let sock = UdpSocket::bind(udp_bind_addr(&dest))
        .map_err(|e| ServerError::RelayError(format!("udp bind: {e}")))?;
    sock.connect(dest)
        .map_err(|e| ServerError::RelayError(format!("udp connect {target}: {e}")))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| ServerError::RelayError(format!("udp timeout: {e}")))?;
    sock.send(payload)
        .map_err(|e| ServerError::RelayError(format!("udp send {target}: {e}")))?;
    let mut buf = vec![0u8; 65535];
    let n = sock
        .recv(&mut buf)
        .map_err(|e| ServerError::RelayError(format!("udp recv {target}: {e}")))?;
    buf.truncate(n);
    Ok(buf)
}

/// One payload in, full reply flight out: write, one blocking first read
/// (socket's own timeout), then drain until `idle` with no new bytes.
///
/// A single read strands multi-chunk flights (TLS handshakes) in the
/// socket buffer and the peer stalls forever (seen live:
/// ERR_SSL_PROTOCOL_ERROR in the browser). Idle-bounded, not
/// close-bounded: keep-alive targets that answer but hold the connection
/// open still release. Capped at 1MB per exchange (bulk streaming beyond
/// that needs full-duplex relay, a follow-up).
pub fn exchange_stream(
    sock: &mut TcpStream,
    payload: &[u8],
    first: Duration,
    idle: Duration,
) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    const CAP: usize = 1 << 20;
    sock.write_all(payload)
        .map_err(|e| ServerError::RelayError(format!("stream write: {e}")))?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65535];
    sock.set_read_timeout(Some(first))
        .map_err(|e| ServerError::RelayError(format!("stream timeout: {e}")))?;
    let n = sock
        .read(&mut buf)
        .map_err(|e| ServerError::RelayError(format!("stream read: {e}")))?;
    out.extend_from_slice(&buf[..n]);
    sock.set_read_timeout(Some(idle))
        .map_err(|e| ServerError::RelayError(format!("stream timeout: {e}")))?;
    while out.len() < CAP {
        match sock.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                break
            }
            Err(e) => return Err(ServerError::RelayError(format!("stream drain: {e}"))),
        }
    }
    Ok(out)
}

/// Cooldown for targets whose dial just failed: retry storms (an app
/// re-SYNing a blackholed host every few seconds) must fail fast instead of
/// serially stalling the whole mux loop behind another full dial timeout.
pub const DEAD_COOLDOWN: Duration = Duration::from_secs(30);

/// Whether `addr:port` failed recently enough to skip re-dialing outright.
#[must_use]
pub fn is_fresh_dead(
    dead: &HashMap<(String, u16), Instant>,
    addr: &str,
    port: u16,
    now: Instant,
) -> bool {
    dead.get(&(addr.to_string(), port))
        .is_some_and(|t| now.duration_since(*t) < DEAD_COOLDOWN)
}

/// Record a dial failure for cooldown.
pub fn mark_dead(dead: &mut HashMap<(String, u16), Instant>, addr: &str, port: u16, now: Instant) {
    dead.insert((addr.to_string(), port), now);
}

/// Legacy id-based relay hook (kept for the FFI surface; dials via mux target).
pub fn relay(_id: u16) -> Result<()> {
    Err(ServerError::RelayError("use dial_tcp".to_string()))
}

#[cfg(test)]
mod dead_cache_tests {
    use super::*;

    #[test]
    fn fresh_dead_target_is_skipped_until_cooldown() {
        // Given: a target marked dead just now
        let mut dead = HashMap::new();
        let now = Instant::now();
        mark_dead(&mut dead, "10.9.9.9", 443, now);
        // Then: skipped within cooldown, allowed after it.
        assert!(is_fresh_dead(&dead, "10.9.9.9", 443, now));
        assert!(is_fresh_dead(
            &dead,
            "10.9.9.9",
            443,
            now + DEAD_COOLDOWN - Duration::from_secs(1)
        ));
        assert!(!is_fresh_dead(&dead, "10.9.9.9", 443, now + DEAD_COOLDOWN));
        // And: other ports/hosts unaffected.
        assert!(!is_fresh_dead(&dead, "10.9.9.9", 80, now));
        assert!(!is_fresh_dead(&dead, "10.9.9.8", 443, now));
    }

    #[test]
    fn unknown_target_never_skipped() {
        let dead: HashMap<(String, u16), Instant> = HashMap::new();
        assert!(!is_fresh_dead(&dead, "10.9.9.9", 443, Instant::now()));
    }
}

#[cfg(test)]
mod dial_candidate_tests {
    use super::*;

    fn addr(ip: &str) -> SocketAddr {
        format!("{ip}:443").parse().expect("addr")
    }

    #[test]
    fn denied_sibling_does_not_veto_allowed_candidates() {
        // Given: RFC1918 (denied under deny_private) mixed with public
        let policy = EgressPolicy::new(true, Vec::new(), Vec::new());
        let candidates = [
            addr("10.0.0.1"),
            addr("1.2.3.4"),
            addr("192.168.1.1"),
            addr("8.8.4.4"),
        ];
        // When: partitioning
        let (denied, allowed) = partition_candidates(candidates, &policy);
        // Then: denial is noted, but allowed candidates survive in order
        assert!(denied);
        assert_eq!(allowed, vec![addr("1.2.3.4"), addr("8.8.4.4")]);
    }

    #[test]
    fn all_denied_candidates_leave_nothing_to_dial() {
        let policy = EgressPolicy::new(true, Vec::new(), Vec::new());
        let (denied, allowed) = partition_candidates([addr("127.0.0.1")], &policy);
        assert!(denied);
        assert!(allowed.is_empty());
    }

    #[test]
    fn permissive_policy_allows_everything() {
        let policy = EgressPolicy::permissive();
        let (denied, allowed) =
            partition_candidates([addr("127.0.0.1"), addr("10.0.0.1")], &policy);
        assert!(!denied);
        assert_eq!(allowed.len(), 2);
    }

    #[test]
    fn udp_bind_matches_destination_family() {
        assert_eq!(udp_bind_addr(&addr("127.0.0.1")), "0.0.0.0:0");
        let v6: SocketAddr = "[::1]:53".parse().expect("v6 addr");
        assert_eq!(udp_bind_addr(&v6), "[::]:0");
    }
}
