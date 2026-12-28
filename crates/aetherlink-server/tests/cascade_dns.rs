//! P5 (partial): a verified virtual DNS exchange may inform RU routing.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use aetherlink_server::dns_observe::DnsCorrelation;
use aetherlink_server::route_policy::{Decision, RoutePolicy};

fn name(labels: &[&str], out: &mut Vec<u8>) {
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn query(id: u16, labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    name(labels, &mut out);
    out.extend_from_slice(&[0, 1, 0, 1]);
    out
}

fn a_record(labels: &[&str], ip: Ipv4Addr, ttl: u32, out: &mut Vec<u8>) {
    name(labels, out);
    out.extend_from_slice(&[0, 1, 0, 1]);
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&[0, 4]);
    out.extend_from_slice(&ip.octets());
}

fn response(id: u16, labels: &[&str], answer: &[&str], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    name(labels, &mut out);
    out.extend_from_slice(&[0, 1, 0, 1]);
    // CNAME query -> answer, followed by its A answer.
    name(labels, &mut out);
    out.extend_from_slice(&[0, 5, 0, 1]);
    out.extend_from_slice(&ttl.to_be_bytes());
    let mut target = Vec::new();
    name(answer, &mut target);
    out.extend_from_slice(&(target.len() as u16).to_be_bytes());
    out.extend_from_slice(&target);
    a_record(answer, ip, ttl * 2, &mut out);
    out
}

#[test]
fn only_matched_dns_question_and_cname_chain_adds_ttl_bounded_ru_observation() {
    let now = Instant::now();
    let flow = 5;
    let ip: IpAddr = "142.250.80.46".parse().unwrap();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let qname = &["my", "site", "ru"];
    assert!(tracker.register_query(flow, 0, &query(0x1234, qname), now, &mut routes));
    assert!(tracker.observe_reply(
        flow,
        0,
        &response(0x1234, qname, &["cdn", "foreign", "com"],
            Ipv4Addr::new(142, 250, 80, 46), 60),
        now,
        &mut routes,
    ));
    assert_eq!(routes.decide(ip, now), Decision::DirectA);
    assert_eq!(routes.decide(ip, now + Duration::from_secs(60)), Decision::UpstreamB);
}

#[test]
fn untracked_txid_wrong_flow_and_question_never_classify() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let ip: IpAddr = "142.250.80.46".parse().unwrap();
    assert!(tracker.register_query(5, 0, &query(0x1234, &["site", "ru"]), now, &mut routes));
    for (flow, id, labels) in [
        (6, 0x1234, vec!["site", "ru"]),
        (5, 0x1235, vec!["site", "ru"]),
        (5, 0x1234, vec!["else", "ru"]),
    ] {
        let reply = response(id, &labels, &labels, Ipv4Addr::new(142, 250, 80, 46), 60);
        assert!(!tracker.observe_reply(flow, 0, &reply, now, &mut routes));
        assert_eq!(routes.decide(ip, now), Decision::UpstreamB);
    }
}

#[test]
fn unrelated_address_in_answer_section_is_not_attributed_to_ru_question() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let qname = &["site", "ru"];
    assert!(tracker.register_query(1, 0, &query(7, qname), now, &mut routes));
    let mut reply = response(7, qname, &["cdn", "foreign", "com"],
        Ipv4Addr::new(142, 250, 80, 46), 60);
    reply[7] = 3; // three answer records
    a_record(&["unrelated", "example"], Ipv4Addr::new(142, 250, 80, 47), 60, &mut reply);
    assert!(tracker.observe_reply(1, 0, &reply, now, &mut routes));
    let unrelated: IpAddr = "142.250.80.47".parse().unwrap();
    assert_eq!(routes.decide(unrelated, now), Decision::UpstreamB);
}

#[test]
fn pending_query_limit_invalidates_ru_ip_fallback() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    for txid in 0..4096 {
        assert!(tracker.register_query(1, 0, &query(txid, &["site", "ru"]), now, &mut routes));
    }
    assert!(!tracker.register_query(1, 0, &query(4096, &["site", "ru"]), now, &mut routes));
    assert_eq!(
        routes.decide("77.88.8.8".parse().unwrap(), now),
        Decision::UpstreamB
    );
}

#[test]
fn recycled_id_does_not_inherit_old_generation_dns_reply() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let qname = &["site", "ru"];
    assert!(tracker.register_query(1, 0, &query(42, qname), now, &mut routes));
    let reply = response(42, qname, &["cdn", "com"],
        Ipv4Addr::new(142, 250, 80, 46), 60);
    assert!(!tracker.observe_reply(1, 1, &reply, now, &mut routes));
    tracker.forget_flow(1, 0);
    assert!(!tracker.observe_reply(1, 0, &reply, now, &mut routes));
}

#[test]
fn truncated_and_zero_ttl_dns_never_create_ru_routes() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    assert!(tracker.register_query(3, 0, &query(42, &["site", "ru"]), now, &mut routes));
    let good = response(42, &["site", "ru"], &["cdn", "foreign", "com"],
        Ipv4Addr::new(142, 250, 80, 46), 60);
    assert!(!tracker.observe_reply(3, 0, &good[..good.len() - 2], now, &mut routes));
    let zero = response(42, &["site", "ru"], &["cdn", "foreign", "com"],
        Ipv4Addr::new(142, 250, 80, 46), 0);
    assert!(tracker.observe_reply(3, 0, &zero, now, &mut routes));
    let foreign: IpAddr = "142.250.80.46".parse().unwrap();
    assert_eq!(routes.decide(foreign, now), Decision::UpstreamB);
}
