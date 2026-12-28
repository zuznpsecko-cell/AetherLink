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
        &response(
            0x1234,
            qname,
            &["cdn", "foreign", "com"],
            Ipv4Addr::new(142, 250, 80, 46),
            60
        ),
        now,
        &mut routes,
    ));
    assert_eq!(routes.decide(ip, now), Decision::DirectA);
    assert_eq!(
        routes.decide(ip, now + Duration::from_secs(60)),
        Decision::UpstreamB
    );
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
    let mut reply = response(
        7,
        qname,
        &["cdn", "foreign", "com"],
        Ipv4Addr::new(142, 250, 80, 46),
        60,
    );
    reply[7] = 3; // three answer records
    a_record(
        &["unrelated", "example"],
        Ipv4Addr::new(142, 250, 80, 47),
        60,
        &mut reply,
    );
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
    let reply = response(
        42,
        qname,
        &["cdn", "com"],
        Ipv4Addr::new(142, 250, 80, 46),
        60,
    );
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
    let good = response(
        42,
        &["site", "ru"],
        &["cdn", "foreign", "com"],
        Ipv4Addr::new(142, 250, 80, 46),
        60,
    );
    assert!(!tracker.observe_reply(3, 0, &good[..good.len() - 2], now, &mut routes));
    let zero = response(
        42,
        &["site", "ru"],
        &["cdn", "foreign", "com"],
        Ipv4Addr::new(142, 250, 80, 46),
        0,
    );
    assert!(tracker.observe_reply(3, 0, &zero, now, &mut routes));
    let foreign: IpAddr = "142.250.80.46".parse().unwrap();
    assert_eq!(routes.decide(foreign, now), Decision::UpstreamB);
}

fn compressed_response(
    id: u16,
    labels: &[&str],
    addresses: &[Ipv4Addr],
    cname_ttl: u32,
    a_ttl: u32,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[
        0x81,
        0x80,
        0,
        1,
        ((1 + addresses.len()) >> 8) as u8,
        (1 + addresses.len()) as u8,
        0,
        0,
        0,
        0,
    ]);
    name(labels, &mut out);
    out.extend_from_slice(&[0, 1, 0, 1]);
    let qname_offset = 12u16;
    let answer_start = out.len() as u16;
    // CNAME owner is a compression pointer to the question name.
    out.extend_from_slice(&(0xC000u16 | qname_offset).to_be_bytes());
    out.extend_from_slice(&[0, 5, 0, 1]);
    out.extend_from_slice(&cname_ttl.to_be_bytes());
    let target_offset = answer_start + 2 + 10;
    let target_labels = &["cdn", "foreign", "com"];
    let mut target = Vec::new();
    name(target_labels, &mut target);
    out.extend_from_slice(&(target.len() as u16).to_be_bytes());
    out.extend_from_slice(&target);
    for ip in addresses {
        // A owners compress to the CNAME target name.
        out.extend_from_slice(&(0xC000u16 | target_offset).to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 1]);
        out.extend_from_slice(&a_ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}

#[test]
fn compressed_cname_and_multiple_a_records_use_the_smallest_ttl() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let qname = &["site", "ru"];
    assert!(tracker.register_query(9, 4, &query(0x5555, qname), now, &mut routes));
    let first = Ipv4Addr::new(142, 250, 80, 46);
    let second = Ipv4Addr::new(142, 250, 80, 47);
    let reply = compressed_response(0x5555, qname, &[first, second], 30, 120);
    assert!(tracker.observe_reply(9, 4, &reply, now, &mut routes));
    assert_eq!(routes.decide(first.into(), now), Decision::DirectA);
    assert_eq!(routes.decide(second.into(), now), Decision::DirectA);
    // The CNAME TTL (30) is shorter than the A TTL (120) and bounds both.
    assert_eq!(
        routes.decide(first.into(), now + Duration::from_secs(30)),
        Decision::UpstreamB
    );
    assert_eq!(
        routes.decide(second.into(), now + Duration::from_secs(30)),
        Decision::UpstreamB
    );
}

#[test]
fn cname_only_error_and_truncated_replies_never_observe_addresses() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let qname = &["site", "ru"];
    let ip: IpAddr = "142.250.80.46".parse().unwrap();
    assert!(tracker.register_query(1, 0, &query(42, qname), now, &mut routes));

    // CNAME without an A record: syntactically valid, but no address.
    let mut cname_only = Vec::new();
    cname_only.extend_from_slice(&42u16.to_be_bytes());
    cname_only.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    name(qname, &mut cname_only);
    cname_only.extend_from_slice(&[0, 1, 0, 1]);
    cname_only.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1]);
    cname_only.extend_from_slice(&60u32.to_be_bytes());
    let mut target = Vec::new();
    name(&["cdn", "foreign", "com"], &mut target);
    cname_only.extend_from_slice(&(target.len() as u16).to_be_bytes());
    cname_only.extend_from_slice(&target);
    assert!(tracker.observe_reply(1, 0, &cname_only, now, &mut routes));
    assert_eq!(routes.decide(ip, now), Decision::UpstreamB);

    // NXDOMAIN (RCODE 3) and a truncated (TC) reply with an A record must be
    // rejected without consuming the pending query.
    assert!(tracker.register_query(1, 0, &query(42, qname), now, &mut routes));
    let mut nxdomain = compressed_response(42, qname, &[Ipv4Addr::new(142, 250, 80, 46)], 60, 60);
    nxdomain[3] |= 0x03;
    assert!(!tracker.observe_reply(1, 0, &nxdomain, now, &mut routes));
    let mut truncated = compressed_response(42, qname, &[Ipv4Addr::new(142, 250, 80, 46)], 60, 60);
    truncated[2] |= 0x02;
    assert!(!tracker.observe_reply(1, 0, &truncated, now, &mut routes));
    assert_eq!(routes.decide(ip, now), Decision::UpstreamB);

    // The pending query is still alive for the genuine compressed answer.
    let valid = compressed_response(42, qname, &[Ipv4Addr::new(142, 250, 80, 46)], 60, 60);
    assert!(tracker.observe_reply(1, 0, &valid, now, &mut routes));
    assert_eq!(routes.decide(ip, now), Decision::DirectA);
}

#[test]
fn expired_pending_and_malformed_records_do_not_poison_correlation() {
    let now = Instant::now();
    let mut tracker = DnsCorrelation::default();
    let mut routes = RoutePolicy::default();
    let qname = &["site", "ru"];
    let ip: IpAddr = "142.250.80.46".parse().unwrap();
    assert!(tracker.register_query(7, 1, &query(0xABCD, qname), now, &mut routes));

    // Malformed answer: forward compression pointer inside CNAME rdata and
    // an absurd answer count. Neither may panic or consume the pending entry.
    let mut bad_pointer = compressed_response(0xABCD, qname, &[], 60, 60);
    bad_pointer[7] = 2;
    bad_pointer.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1]);
    bad_pointer.extend_from_slice(&60u32.to_be_bytes());
    bad_pointer.extend_from_slice(&[0, 2, 0xC0, 0xFF]);
    assert!(!tracker.observe_reply(7, 1, &bad_pointer, now, &mut routes));
    let mut too_many =
        compressed_response(0xABCD, qname, &[Ipv4Addr::new(142, 250, 80, 46)], 60, 60);
    too_many[6] = 0xFF;
    too_many[7] = 0xFF;
    assert!(!tracker.observe_reply(7, 1, &too_many, now, &mut routes));
    assert!(!tracker.observe_reply(7, 1, &[], now, &mut routes));
    assert!(!tracker.observe_reply(7, 1, &[0u8; 11], now, &mut routes));
    assert_eq!(routes.decide(ip, now), Decision::UpstreamB);

    let valid = compressed_response(0xABCD, qname, &[Ipv4Addr::new(142, 250, 80, 46)], 60, 60);
    let expired = now + Duration::from_secs(11);
    assert!(!tracker.observe_reply(7, 1, &valid, expired, &mut routes));
    assert_eq!(routes.decide(ip, expired), Decision::UpstreamB);
    assert!(tracker.observe_reply(7, 1, &valid, now, &mut routes));
    assert_eq!(routes.decide(ip, now), Decision::DirectA);
}
