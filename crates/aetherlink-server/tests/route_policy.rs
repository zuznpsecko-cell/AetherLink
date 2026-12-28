//! TDD P1: opt-in RU egress classification, independent of transport/TUN.
//! These tests intentionally precede the policy implementation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use aetherlink_server::route_policy::{Decision, RouteOverrides, RoutePolicy};

fn ip(s: &str) -> IpAddr {
    s.parse().expect("test IP")
}

#[test]
fn ip_only_uses_ru_snapshot_and_defaults_unknown_to_b() {
    let routes = RoutePolicy::default();
    let now = Instant::now();
    assert_eq!(routes.decide(ip("77.88.8.8"), now), Decision::DirectA);
    assert_eq!(routes.decide(ip("142.250.80.46"), now), Decision::UpstreamB);
    assert_eq!(
        routes.decide(IpAddr::V6(Ipv6Addr::LOCALHOST), now),
        Decision::UpstreamB
    );
}

#[test]
fn observed_name_overrides_ip_country_in_both_directions() {
    let mut routes = RoutePolicy::default();
    let now = Instant::now();
    let foreign = Ipv4Addr::new(142, 250, 80, 46);
    let russian = Ipv4Addr::new(77, 88, 8, 8);
    routes.observe(foreign, "Site.RU.", Duration::from_secs(60), now);
    routes.observe(russian, "news.example.com", Duration::from_secs(60), now);
    assert_eq!(routes.decide(foreign.into(), now), Decision::DirectA);
    assert_eq!(routes.decide(russian.into(), now), Decision::UpstreamB);
    // Expiry restores IP fallback; no observations outlive the DNS TTL.
    let later = now + Duration::from_secs(60);
    assert_eq!(routes.decide(foreign.into(), later), Decision::UpstreamB);
    assert_eq!(routes.decide(russian.into(), later), Decision::DirectA);
}

#[test]
fn shared_ip_conflict_goes_to_b_without_guessing_which_site_is_opened() {
    let mut routes = RoutePolicy::default();
    let now = Instant::now();
    let russian = Ipv4Addr::new(77, 88, 8, 8);
    routes.observe(russian, "shop.ru", Duration::from_secs(30), now);
    routes.observe(russian, "shop.com", Duration::from_secs(60), now);
    assert_eq!(routes.decide(russian.into(), now), Decision::UpstreamB);
    assert_eq!(
        routes.decide(russian.into(), now + Duration::from_secs(30)),
        Decision::UpstreamB
    );
    assert_eq!(
        routes.decide(russian.into(), now + Duration::from_secs(60)),
        Decision::DirectA
    );
}

#[test]
fn explicit_upstream_override_beats_direct_and_ru_fallback() {
    use aetherlink_server::egress::Cidr;
    let now = Instant::now();
    let ru = Ipv4Addr::new(77, 88, 8, 8);
    let foreign = Ipv4Addr::new(142, 250, 80, 46);
    let mut routes = RoutePolicy::new(RouteOverrides {
        direct_cidrs: vec![
            Cidr::parse("77.88.8.0/24").unwrap(),
            Cidr::parse("142.250.80.0/24").unwrap(),
        ],
        upstream_cidrs: vec![Cidr::parse("77.88.8.8/32").unwrap()],
        direct_domains: vec!["shop.ru".to_string()],
        upstream_domains: vec!["shop.ru".to_string()],
    });
    routes.observe(foreign, "shop.ru", Duration::from_secs(30), now);
    assert_eq!(routes.decide(ru.into(), now), Decision::UpstreamB);
    assert_eq!(routes.decide(foreign.into(), now), Decision::UpstreamB);
    assert_eq!(routes.decide(ip("142.250.80.47"), now), Decision::DirectA);
}

#[test]
fn explicit_direct_domain_can_override_non_ru_ip() {
    let now = Instant::now();
    let foreign = Ipv4Addr::new(142, 250, 80, 46);
    let mut routes = RoutePolicy::new(RouteOverrides {
        direct_domains: vec!["manual.example".to_string()],
        ..RouteOverrides::default()
    });
    routes.observe(foreign, "sub.manual.example", Duration::from_secs(30), now);
    assert_eq!(routes.decide(foreign.into(), now), Decision::DirectA);
}

#[test]
fn cache_saturation_must_not_fallback_to_direct_on_a() {
    let now = Instant::now();
    let ru_ip = Ipv4Addr::new(77, 88, 8, 8);
    let mut routes = RoutePolicy::default();
    for n in 0..9 {
        routes.observe(ru_ip, &format!("site{n}.ru"), Duration::from_secs(30), now);
    }
    assert_eq!(routes.decide(ru_ip.into(), now), Decision::UpstreamB);
}

#[test]
fn observations_do_not_cross_authenticated_client_sessions() {
    let now = Instant::now();
    let foreign = ip("142.250.80.46");
    let mut first = RoutePolicy::default();
    let second = RoutePolicy::default();
    first.observe(
        Ipv4Addr::new(142, 250, 80, 46),
        "test.ru",
        Duration::from_secs(60),
        now,
    );
    assert_eq!(first.decide(foreign, now), Decision::DirectA);
    assert_eq!(second.decide(foreign, now), Decision::UpstreamB);
}

#[test]
fn stale_and_unusable_observations_do_not_override_ip_fallback() {
    let now = Instant::now();
    let ru_ip = Ipv4Addr::new(77, 88, 8, 8);
    let mut routes = RoutePolicy::default();
    routes.observe(ru_ip, "foreign.example", Duration::ZERO, now);
    routes.observe(
        Ipv4Addr::UNSPECIFIED,
        "foreign.example",
        Duration::from_secs(30),
        now,
    );
    routes.observe(ru_ip, "", Duration::from_secs(30), now);
    assert_eq!(routes.decide(ru_ip.into(), now), Decision::DirectA);
}

#[test]
fn suffixes_match_case_and_label_boundaries() {
    use aetherlink_core::ru::ru_name_matches;
    assert!(ru_name_matches("Yandex.COM."));
    assert!(ru_name_matches("site.RU."));
    assert!(ru_name_matches("site.xn--p1ai"));
    assert!(!ru_name_matches("notru"));
    assert!(!ru_name_matches("evil.ru.example.com"));
    assert!(!ru_name_matches("yandex.com.evil"));
}

#[test]
fn expired_observation_cannot_keep_explicit_domain_override_alive() {
    let now = Instant::now();
    let foreign = Ipv4Addr::new(142, 250, 80, 46);
    let russian = Ipv4Addr::new(77, 88, 8, 8);
    let mut routes = RoutePolicy::new(RouteOverrides {
        direct_domains: vec!["manual.example".to_string()],
        upstream_domains: vec!["special.ru".to_string()],
        ..RouteOverrides::default()
    });
    routes.observe(foreign, "sub.manual.example", Duration::from_secs(30), now);
    routes.observe(russian, "special.ru", Duration::from_secs(30), now);
    assert_eq!(routes.decide(foreign.into(), now), Decision::DirectA);
    assert_eq!(routes.decide(russian.into(), now), Decision::UpstreamB);
    let later = now + Duration::from_secs(31);
    // Expired observations fall back to the IP snapshot; domain overrides do
    // not outlive the DNS observation that supplied the name.
    assert_eq!(routes.decide(foreign.into(), later), Decision::UpstreamB);
    assert_eq!(routes.decide(russian.into(), later), Decision::DirectA);
}

#[test]
fn domain_open_uses_overrides_then_ru_preset_and_defaults_to_b() {
    use aetherlink_server::egress::Cidr;
    let now = Instant::now();
    let routes = RoutePolicy::new(RouteOverrides {
        direct_cidrs: vec![],
        upstream_cidrs: vec![],
        direct_domains: vec!["manual.example".to_string()],
        upstream_domains: vec!["special.ru".to_string()],
    });
    assert_eq!(routes.decide_name("special.ru", now), Decision::UpstreamB);
    assert_eq!(
        routes.decide_name("sub.manual.example.", now),
        Decision::DirectA
    );
    assert_eq!(routes.decide_name("SITE.RU.", now), Decision::DirectA);
    assert_eq!(routes.decide_name("yandex.com", now), Decision::DirectA);
    assert_eq!(routes.decide_name("example.com", now), Decision::UpstreamB);

    let mut saturated = RoutePolicy::new(RouteOverrides {
        direct_cidrs: vec![Cidr::parse("142.250.80.0/24").unwrap()],
        direct_domains: vec!["manual.example".to_string()],
        ..RouteOverrides::default()
    });
    saturated.invalidate();
    assert_eq!(
        saturated.decide_name("manual.example", now),
        Decision::UpstreamB
    );
}

#[test]
fn verified_loopback_observation_is_path_hint_but_egress_remains_separate() {
    let now = Instant::now();
    let local = Ipv4Addr::new(127, 0, 0, 2);
    let mut routes = RoutePolicy::default();
    routes.observe(local, "site.ru", Duration::from_secs(30), now);
    assert_eq!(routes.decide(local.into(), now), Decision::DirectA);
    routes.observe(local, "site.com", Duration::from_secs(30), now);
    assert_eq!(routes.decide(local.into(), now), Decision::UpstreamB);
}
