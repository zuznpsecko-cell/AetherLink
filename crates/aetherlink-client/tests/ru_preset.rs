//! Domain/DNS direct split: the built-in RU preset and explicit domain rules
//! install `/32` direct routes lazily, from DNS answers, exactly once.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use aetherlink_client::dns_split::{DirectRouter, HostRouteSink};
use aetherlink_client::routing::{Action, Matcher, Ruleset};
use aetherlink_client::Result;

/// Records every route the router asks for; fails nothing.
#[derive(Default)]
struct FakeSink {
    routed: Mutex<Vec<Ipv4Addr>>,
}

impl HostRouteSink for FakeSink {
    fn add_direct(&self, ip: Ipv4Addr) -> Result<()> {
        self.routed.lock().unwrap().push(ip);
        Ok(())
    }
}

impl FakeSink {
    fn routed(&self) -> Vec<Ipv4Addr> {
        self.routed.lock().unwrap().clone()
    }
}

/// One minimally valid DNS response with `A` records and a compression pointer.
fn response(name: &[&str], ips: &[Ipv4Addr]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // id, flags QR=1
    buf.extend_from_slice(&[0, 1, 0, ips.len() as u8, 0, 0, 0, 0]);
    for label in name {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&[0, 1, 0, 1]); // QTYPE A, QCLASS IN
    for ip in ips {
        buf.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question
        buf.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        buf.extend_from_slice(&[0, 0, 0, 60]); // TTL
        buf.extend_from_slice(&[0, 4]);
        buf.extend_from_slice(&ip.octets());
    }
    buf
}

fn router(rules: Ruleset, ru: bool, sink: Arc<FakeSink>) -> DirectRouter {
    DirectRouter::new(rules, ru, sink)
}

/// A Yandex address: inside the embedded RU allocation list.
const RU_IP: Ipv4Addr = Ipv4Addr::new(77, 88, 8, 8);
/// A Google address: outside the RU list.
const FOREIGN_IP: Ipv4Addr = Ipv4Addr::new(142, 250, 80, 46);

#[test]
fn ru_suffix_installs_direct_route() {
    let sink = Arc::new(FakeSink::default());
    let split = router(Ruleset::new(), true, Arc::clone(&sink));

    let installed = split.observe_dns(&response(&["yandex", "ru"], &[RU_IP]));

    assert_eq!(installed, 1);
    assert_eq!(sink.routed(), vec![RU_IP]);
}

#[test]
fn ru_ip_fallback_classifies_foreign_domain() {
    // `.com` is not an RU suffix, but this answer is a Russian allocation:
    // the IP list is the classifier, not a wholesale route table.
    let sink = Arc::new(FakeSink::default());
    let split = router(Ruleset::new(), true, Arc::clone(&sink));

    let installed = split.observe_dns(&response(&["shop", "example", "com"], &[RU_IP, FOREIGN_IP]));

    assert_eq!(installed, 1);
    assert_eq!(sink.routed(), vec![RU_IP]);
}

#[test]
fn explicit_tunnel_rule_wins_over_ru() {
    let mut rules = Ruleset::new();
    rules.add_rule(
        "pin",
        Action::Tunnel,
        Matcher::Domain("yandex.ru".to_string()),
        100,
    );
    let sink = Arc::new(FakeSink::default());
    let split = router(rules, true, Arc::clone(&sink));

    let installed = split.observe_dns(&response(&["yandex", "ru"], &[RU_IP]));

    assert_eq!(installed, 0);
    assert!(sink.routed().is_empty());
}

#[test]
fn same_ip_is_routed_once() {
    let sink = Arc::new(FakeSink::default());
    let split = router(Ruleset::new(), true, Arc::clone(&sink));
    let answer = response(&["ya", "ru"], &[RU_IP]);

    assert_eq!(split.observe_dns(&answer), 1);
    // A repeated answer (different TTL / resolver) must not re-run `route add`.
    assert_eq!(split.observe_dns(&answer), 0);
    assert_eq!(sink.routed(), vec![RU_IP]);
}

#[test]
fn explicit_direct_domain_works_without_preset() {
    let mut rules = Ruleset::new();
    rules.add_domain("video", "youtube.com", 50);
    let sink = Arc::new(FakeSink::default());
    let split = router(rules, false, Arc::clone(&sink));

    assert_eq!(
        split.observe_dns(&response(&["youtube", "com"], &[FOREIGN_IP])),
        1
    );
    assert_eq!(sink.routed(), vec![FOREIGN_IP]);
    assert!(!split.ru_enabled());
}

#[test]
fn blocked_answer_installs_nothing() {
    let mut rules = Ruleset::new();
    rules.add_domain("ads", "ads.example", 50);
    let sink = Arc::new(FakeSink::default());
    let split = router(rules, false, Arc::clone(&sink));

    let blocked = [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST];
    assert_eq!(
        split.observe_dns(&response(&["ads", "example"], &blocked)),
        0
    );
    assert!(sink.routed().is_empty());
}

#[test]
fn disabled_router_installs_nothing() {
    let sink = Arc::new(FakeSink::default());
    let split = router(Ruleset::new(), false, Arc::clone(&sink));

    assert_eq!(split.observe_dns(&response(&["yandex", "ru"], &[RU_IP])), 0);
    assert!(sink.routed().is_empty());
}
