//! Linux network parser and command-builder unit tests (run on every host OS).

use std::net::Ipv4Addr;

use aetherlink_client::platform::linux;
use aetherlink_netstack::tun::{previous_gateway, Route, Snapshot};

#[test]
fn parse_ip_route_selects_lowest_metric_default_and_normalizes_rows() {
    let sample = "\
default via 192.168.88.1 dev wlan0 proto dhcp src 192.168.88.42 metric 600
default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.50 metric 100
default via 10.255.0.1 dev aether0 metric 5
10.42.0.0/24 dev wlan1 proto kernel scope link src 10.42.0.1 metric 600
192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.50 metric 100
169.254.0.22 dev eth0 scope link
unreachable 192.0.2.0/24
";
    let table = linux::parse_ip_route(sample).expect("parse ip route");
    assert_eq!(table.default_gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
    assert_eq!(table.default_iface.as_deref(), Some("eth0"));
    assert_eq!(
        table.routes.first(),
        Some(&Route {
            dest: "default".to_string(),
            via: "192.168.1.1".to_string(),
        })
    );
    assert!(table.routes.contains(&Route {
        dest: "10.42.0.0/24".to_string(),
        via: "10.42.0.1".to_string(),
    }));
    assert!(table.routes.contains(&Route {
        dest: "169.254.0.22/32".to_string(),
        via: "0.0.0.0".to_string(),
    }));
    // Stale aether0 rows must never pollute captured physical routes.
    assert!(!table.routes.iter().any(|r| r.via == "10.255.0.1"));

    let snap = Snapshot {
        routes: table.routes,
        dns_servers: vec!["192.168.1.1".to_string()],
    };
    assert_eq!(previous_gateway(&snap), Some(Ipv4Addr::new(192, 168, 1, 1)));
}

#[test]
fn parse_ip_route_handles_on_link_ppp_default_and_rejects_corrupt_dest() {
    let ppp = "default dev ppp0 proto static scope link metric 50\n";
    let table = linux::parse_ip_route(ppp).expect("ppp default");
    assert_eq!(table.default_gateway, Some(Ipv4Addr::UNSPECIFIED));
    assert_eq!(table.default_iface.as_deref(), Some("ppp0"));

    let bad = "not-a-cidr via 192.168.1.1 dev eth0\n";
    assert!(linux::parse_ip_route(bad).is_err());
}

#[test]
fn resolv_conf_and_resolvectl_parsers_extract_ipv4_and_detect_stale_tunnel() {
    let stub = "# systemd-resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\n";
    assert!(linux::resolv_conf_uses_systemd_stub(stub));

    let direct =
        "# comment\nnameserver 1.1.1.1 # inline\nnameserver 2606:4700::1111\nnameserver 8.8.8.8\n";
    assert!(!linux::resolv_conf_uses_systemd_stub(direct));
    assert_eq!(linux::parse_resolv_conf(direct), vec!["1.1.1.1", "8.8.8.8"]);

    let resolvectl = "\
Global: 9.9.9.9
Link 2 (eth0): 192.168.1.1 2001:4860:4860::8888 8.8.4.4
Link 3 (wlan0): 10.42.0.1
";
    assert_eq!(
        linux::parse_resolvectl_dns(resolvectl, Some("eth0")),
        vec!["192.168.1.1", "8.8.4.4"]
    );
    assert_eq!(
        linux::parse_resolvectl_dns(resolvectl, Some("enp3s0")),
        vec!["9.9.9.9"]
    );

    let stale = "\
Global:
Link 2 (eth0): 192.168.1.1
Link 9 (aether0): 10.255.0.1
";
    let parsed_stale = linux::parse_resolvectl_dns(stale, Some("eth0"));
    assert_eq!(parsed_stale[0], "10.255.0.1");
    assert!(parsed_stale.contains(&"192.168.1.1".to_string()));
}

#[test]
fn linux_route_and_resolvectl_builders_emit_expected_arguments() {
    assert_eq!(
        linux::tun_addr_args("aether0"),
        ["-4", "addr", "replace", "10.255.0.2/30", "dev", "aether0"]
    );
    assert_eq!(
        linux::route_replace_args("203.0.113.10", Ipv4Addr::new(192, 168, 1, 1), Some("eth0")),
        [
            "-4",
            "route",
            "replace",
            "203.0.113.10/32",
            "via",
            "192.168.1.1",
            "dev",
            "eth0",
        ]
    );
    assert_eq!(
        linux::route_replace_args("203.0.113.10", Ipv4Addr::UNSPECIFIED, Some("ppp0")),
        ["-4", "route", "replace", "203.0.113.10/32", "dev", "ppp0"]
    );
    let def_cmds = linux::default_via_tun_cmds("aether0");
    assert_eq!(
        def_cmds[0],
        vec![
            "-4",
            "route",
            "replace",
            "0.0.0.0/1",
            "via",
            "10.255.0.1",
            "dev",
            "aether0",
        ]
    );
    assert_eq!(
        def_cmds[1],
        vec![
            "-4",
            "route",
            "replace",
            "128.0.0.0/1",
            "via",
            "10.255.0.1",
            "dev",
            "aether0",
        ]
    );

    let dns_cmds =
        linux::resolvectl_force_dns_cmds("aether0", Ipv4Addr::new(10, 255, 0, 1), Some("eth0"));
    assert_eq!(dns_cmds[0], vec!["dns", "aether0", "10.255.0.1"]);
    assert_eq!(dns_cmds[1], vec!["domain", "aether0", "~."]);
    assert_eq!(dns_cmds[2], vec!["default-route", "aether0", "yes"]);
    assert_eq!(dns_cmds[3], vec!["default-route", "eth0", "no"]);
}

#[test]
fn lan_gateway_and_ipv6_builders_cover_hotspot_nat_mss_dns_and_kill_switch() {
    let v6 = linux::ipv6_chain_populate_cmds();
    assert_eq!(v6.len(), 3);
    assert!(v6[1].windows(2).any(|w| w == ["-o", "lo"]));
    assert_eq!(v6[2].last().map(String::as_str), Some("REJECT"));

    let gw = linux::lan_gateway_populate_cmds("aether0", Some("eth0"), true);
    // TCPMSS clamp on mangle, ACCEPT + kill-switch REJECT on filter,
    // MASQUERADE on nat POSTROUTING, and UDP+TCP :53 DNAT to 10.255.0.1:53
    // skipping lo, aether0, and WAN eth0.
    assert!(gw.iter().any(|c| c.iter().any(|a| a == "TCPMSS")));
    assert!(gw.iter().any(|c| c.iter().any(|a| a == "MASQUERADE")));
    assert!(gw
        .iter()
        .any(|c| c.windows(2).any(|w| w == ["-o", "eth0"]) && c.iter().any(|a| a == "REJECT")));
    assert!(gw
        .iter()
        .any(|c| c.windows(2).any(|w| w == ["-i", "eth0"]) && c.iter().any(|a| a == "RETURN")));
    let dnat_count = gw
        .iter()
        .filter(|c| {
            c.windows(2)
                .any(|w| w == ["--to-destination", "10.255.0.1:53"])
        })
        .count();
    assert_eq!(dnat_count, 2, "expected both UDP and TCP :53 DNAT");
}
