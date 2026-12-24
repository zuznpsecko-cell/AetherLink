//! TDD RED: Windows network capture/apply helpers (Phase W1, no privs).
//!
//! Pure parsers over canned `route print` / `ipconfig` output plus arg
//! builders for `route`/`netsh`. One live read-only test (cfg-gated)
//! proves parsing against the real machine without privileges.

use std::net::Ipv4Addr;

use aetherlink_client::platform::windows::{
    dns_add_args, dns_dhcp_args, dns_restore_args, dns_set_args, iface_admin_args,
    iface_metric_args, iface_name_in, parse_dns_via_dhcp, parse_ipconfig, parse_route_print,
    prefix_to_mask, route_add_args, route_add_if_args, route_delete_args, route_delete_if_args,
    tun_addr_args, TUN_IFACE_METRIC,
};

const ROUTE_PRINT: &str = "\
IPv4 Route Table\r\n\
===========================================================================\r\n\
Active Routes:\r\n\
Network Destination        Netmask          Gateway       Interface  Metric\r\n\
          0.0.0.0          0.0.0.0     192.168.31.1    192.168.31.95     25\r\n\
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r\n\
     192.168.31.0    255.255.255.0         On-link     192.168.31.95    281\r\n\
     192.168.56.0    255.255.255.0         On-link     192.168.56.1    281\r\n\
        224.0.0.0        240.0.0.0         On-link         127.0.0.1    331\r\n\
  255.255.255.255  255.255.255.255         On-link         127.0.0.1    331\r\n\
===========================================================================\r\n\
Persistent Routes:\r\n\
  None\r\n";

const IPCONFIG: &str = "\
Windows IP Configuration\r\n\
\r\n\
Ethernet adapter Ethernet0:\r\n\
\r\n\
   IPv4 Address. . . . . . . . . . . : 192.168.31.95(Preferred)\r\n\
   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n\
   Default Gateway . . . . . . . . . : 192.168.31.1\r\n\
   DNS Servers . . . . . . . . . . . : 192.168.31.1\r\n\
                                       8.8.8.8\r\n";

#[test]
fn parse_route_table_finds_default() {
    // Given: real `route print -4` output
    let table = parse_route_print(ROUTE_PRINT).expect("parse");
    // When/Then: default + interface IP extracted, LAN rows kept.
    assert_eq!(
        table.default_gateway(),
        Some("192.168.31.1".parse().expect("ip"))
    );
    assert_eq!(
        table.default_iface_ip(),
        Some("192.168.31.95".parse().expect("ip"))
    );
    assert!(table
        .routes
        .iter()
        .any(|r| r.dest == "192.168.31.0/24" || r.dest == "192.168.31.0"));
}

#[test]
fn parse_ipconfig_finds_dns_and_iface() {
    // Given: real `ipconfig /all` fragment
    let (dns, ifaces) = parse_ipconfig(IPCONFIG);
    // Then: both DNS servers (primary + continuation line) found...
    assert_eq!(dns, vec!["192.168.31.1".to_string(), "8.8.8.8".to_string()]);
    // ...and adapter name maps to its IP.
    assert_eq!(
        ifaces.get("Ethernet0").map(String::as_str),
        Some("192.168.31.95")
    );
}

const IPCONFIG_RU: &str = "\
Windows IP Configuration\r\n\
\r\n\
Адаптер Ethernet Ethernet0:\r\n\
\r\n\
    IPv4-адрес. . . . . . . . . . . : 192.168.31.95(Preferred)\r\n\
    DNS-серверы . . . . . . . . . . : 192.168.31.1\r\n";

#[test]
fn parse_localized_ipconfig_by_technical_tokens() {
    // Given: non-English labels, same technical tokens (DNS/IPv4/dotless headers)
    let (dns, ifaces) = parse_ipconfig(IPCONFIG_RU);
    // Then: DNS + adapter mapping still extracted.
    assert_eq!(dns, vec!["192.168.31.1".to_string()]);
    // The type word ("Ethernet" after "Адаптер") is header chrome, not name.
    assert_eq!(
        ifaces.get("Ethernet0").map(String::as_str),
        Some("192.168.31.95")
    );
}

#[test]
fn iface_name_in_finds_adapter_by_ip() {
    // Given: English and Russian `ipconfig /all` fixtures
    let ip: Ipv4Addr = "192.168.31.95".parse().expect("ip");
    // Then: the adapter name comes from the same text, in both locales.
    assert_eq!(
        iface_name_in(IPCONFIG, ip).as_deref(),
        Some("Ethernet0"),
        "English fixture"
    );
    assert_eq!(
        iface_name_in(IPCONFIG_RU, ip).as_deref(),
        Some("Ethernet0"),
        "Russian fixture"
    );
    // And an address no adapter owns is not guessed.
    assert_eq!(
        iface_name_in(IPCONFIG, "10.0.0.1".parse().expect("ip")),
        None
    );
}

#[test]
fn parse_russian_unknown_adapter_header() {
    // Given: "Неизвестный адаптер <name>:" (wintun-style, no type word)
    let text = "Неизвестный адаптер singbox_tun:\r\n   IPv4-адрес. . . : 172.18.0.1\r\n";
    // Then: bare name extracted.
    let (_, ifaces) = parse_ipconfig(text);
    assert_eq!(
        ifaces.get("singbox_tun").map(String::as_str),
        Some("172.18.0.1")
    );
}

#[test]
fn prefix_to_mask_table() {
    assert_eq!(prefix_to_mask(1).expect("1"), "128.0.0.0");
    assert_eq!(prefix_to_mask(8).expect("8"), "255.0.0.0");
    assert_eq!(prefix_to_mask(24).expect("24"), "255.255.255.0");
    assert_eq!(prefix_to_mask(32).expect("32"), "255.255.255.255");
    assert_eq!(prefix_to_mask(0).expect("0"), "0.0.0.0");
    assert!(prefix_to_mask(33).is_err());
}

#[test]
fn route_arg_builders() {
    assert_eq!(
        route_add_args("1.2.3.4/32", "192.168.31.1").expect("add"),
        vec![
            "add".to_string(),
            "1.2.3.4".to_string(),
            "mask".to_string(),
            "255.255.255.255".to_string(),
            "192.168.31.1".to_string()
        ],
    );
    assert_eq!(
        route_add_args("10.0.0.0/8", "192.168.31.1").expect("add"),
        vec![
            "add".to_string(),
            "10.0.0.0".to_string(),
            "mask".to_string(),
            "255.0.0.0".to_string(),
            "192.168.31.1".to_string()
        ],
    );
    assert_eq!(
        route_delete_args("1.2.3.4/32", "192.168.31.1").expect("del"),
        vec![
            "delete".to_string(),
            "1.2.3.4".to_string(),
            "mask".to_string(),
            "255.255.255.255".to_string(),
            "192.168.31.1".to_string()
        ],
    );
    assert!(route_add_args("999.1.1.1/32", "192.168.31.1").is_err());
}

#[test]
fn dns_arg_builders() {
    assert_eq!(
        dns_set_args("Ethernet0", "10.255.0.1"),
        vec![
            "interface".to_string(),
            "ip".to_string(),
            "set".to_string(),
            "dnsservers".to_string(),
            "Ethernet0".to_string(),
            "static".to_string(),
            "10.255.0.1".to_string(),
            "validate=no".to_string(),
        ],
    );
}

#[test]
fn dns_add_arg_builder() {
    // Given: a secondary resolver
    // When/Then: `add ... index=N validate=no` keeps the flag and the index.
    assert_eq!(
        dns_add_args("Ethernet 3", "192.168.31.1", 2),
        vec![
            "interface".to_string(),
            "ip".to_string(),
            "add".to_string(),
            "dnsservers".to_string(),
            "Ethernet 3".to_string(),
            "192.168.31.1".to_string(),
            "index=2".to_string(),
            "validate=no".to_string(),
        ],
    );
}

// netsh `interface ip show dnsservers` for one adapter. The source (DHCP vs
// static) decides what restore writes back: overwriting a DHCP-configured
// resolver with the captured list pins DNS until the next reboot, which is
// exactly what a laptop docking at a new network hits.
const NETSH_DHCP_EN: &str = "\
Configuration for interface \"Ethernet\"\r\n\
    DNS servers configured through DHCP:  192.168.31.1\r\n\
    Register with which suffix:           Primary only\r\n\
";

const NETSH_STATIC_EN: &str = "\
Configuration for interface \"Ethernet\"\r\n\
    Statically Configured DNS servers:    8.8.8.8\r\n\
                                        1.1.1.1\r\n\
    Register with which suffix:           None\r\n\
";

const NETSH_DHCP_RU: &str = "\
Конфигурация для интерфейса \"Ethernet\"\r\n\
    DNS-серверы, настроенные через DHCP:  192.168.31.1\r\n\
";

const NETSH_STATIC_RU: &str = "\
Конфигурация для интерфейса \"Ethernet\"\r\n\
    Статически настроенные DNS-серверы:   8.8.8.8\r\n\
";

#[test]
fn dns_source_parse_distinguishes_dhcp_from_static() {
    // Given: netsh output in both languages the server ships with
    // When/Then: the DHCP marker wins; addresses without it mean static.
    assert!(parse_dns_via_dhcp(NETSH_DHCP_EN), "EN DHCP");
    assert!(parse_dns_via_dhcp(NETSH_DHCP_RU), "RU DHCP");
    assert!(!parse_dns_via_dhcp(NETSH_STATIC_EN), "EN static");
    assert!(!parse_dns_via_dhcp(NETSH_STATIC_RU), "RU static");
    // Nothing configured (or an empty probe): restoring DHCP is the
    // harmless direction — there is no captured list to pin.
    assert!(parse_dns_via_dhcp("No DNS servers configured."));
    assert!(parse_dns_via_dhcp(""));
}

#[test]
fn dns_restore_args_pick_the_recorded_source() {
    // Given: an interface whose DNS came from DHCP
    let dhcp = dns_restore_args("Ethernet", &["8.8.8.8".to_string()], true);
    // Then: a single reset-to-DHCP call, no static overwrite.
    assert_eq!(dhcp, vec![dns_dhcp_args("Ethernet")]);

    // Given: a statically configured list
    let statics = dns_restore_args(
        "Ethernet",
        &["8.8.8.8".to_string(), "1.1.1.1".to_string()],
        false,
    );
    // Then: set the first, add the rest (the pre-existing static path).
    assert_eq!(statics.len(), 2);
    assert_eq!(statics[0], dns_set_args("Ethernet", "8.8.8.8"));
    assert_eq!(statics[1], dns_add_args("Ethernet", "1.1.1.1", 2));
}

#[test]
fn tun_addr_arg_builder() {
    // Given: wintun adapter name + TUN address
    // When/Then: netsh static-address args, no gateway (point-to-point TUN).
    assert_eq!(
        tun_addr_args("aether0", "10.255.0.2", 30).expect("args"),
        vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "set".to_string(),
            "address".to_string(),
            "name=\"aether0\"".to_string(),
            "source=static".to_string(),
            "address=10.255.0.2".to_string(),
            "mask=255.255.255.252".to_string(),
        ],
    );
    assert!(tun_addr_args("aether0", "999.0.0.1", 30).is_err());
    assert!(tun_addr_args("", "10.255.0.2", 30).is_err());
}

#[test]
fn iface_admin_arg_builder() {
    // Given: newborn (disabled) wintun adapter
    // Then: enable/disable args in the crate's quoted-name pattern.
    assert_eq!(
        iface_admin_args("aether0", true).expect("args"),
        vec![
            "interface".to_string(),
            "set".to_string(),
            "interface".to_string(),
            "name=\"aether0\"".to_string(),
            "admin=enabled".to_string(),
        ],
    );
    assert_eq!(
        iface_admin_args("aether0", false).expect("args")[4],
        "admin=disabled".to_string(),
    );
    assert!(iface_admin_args("", true).is_err());
}

#[test]
fn tun_iface_metric_arg_builder() {
    // Given: newborn wintun adapter → Then: the metric is the pinned
    // constant (1), which is what makes derived route metrics beat DHCP
    // Ethernet. A compile-time assert, not a runtime one: the value is a
    // constant, so `assert!` on it would be dead code by definition.
    const _: () = assert!(TUN_IFACE_METRIC < 25, "must beat observed physical 25");
    assert_eq!(TUN_IFACE_METRIC, 1);
    assert_eq!(
        iface_metric_args("aether0", TUN_IFACE_METRIC).expect("args"),
        vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "set".to_string(),
            "interface".to_string(),
            "name=\"aether0\"".to_string(),
            format!("metric={}", TUN_IFACE_METRIC),
        ],
    );
    assert!(iface_metric_args("", 1).is_err());
}

#[test]
fn tun_routes_bind_egress_ifindex() {
    // Given: TUN gateway + adapter index → Then: add/delete mirror the
    // `if` binding (unbound rows get pinned to the physical NIC live).
    assert_eq!(
        route_add_if_args("0.0.0.0/1", "10.255.0.1", 7).expect("args"),
        vec![
            "add".to_string(),
            "0.0.0.0".to_string(),
            "mask".to_string(),
            "128.0.0.0".to_string(),
            "10.255.0.1".to_string(),
            "if".to_string(),
            "7".to_string(),
        ],
    );
    assert_eq!(
        route_delete_if_args("128.0.0.0/1", "10.255.0.1", 7).expect("args")[5..],
        vec!["if".to_string(), "7".to_string()],
    );
    assert!(route_add_if_args("999.0.0.0/1", "10.255.0.1", 7).is_err());
}

#[test]
fn decode_utf16le_bom_ipconfig() {
    // Given: ipconfig bytes as Windows really emits them (UTF-16LE + BOM)
    let text = "Unknown adapter singbox_tun:\r\n   IPv4 Address. . . : 172.18.0.1(Preferred)\r\n";
    let mut raw = vec![0xFF, 0xFE];
    for w in text.encode_utf16() {
        raw.extend_from_slice(&w.to_le_bytes());
    }
    // When: decoding -> Then: headers end with ':' again, IPv4 mapping parses.
    let decoded = aetherlink_client::platform::windows::decode_cmd_output(&raw);
    let (_, ifaces) = parse_ipconfig(&decoded);
    assert_eq!(
        ifaces.get("singbox_tun").map(String::as_str),
        Some("172.18.0.1")
    );
    // And: plain UTF-8 passthrough still works.
    assert_eq!(
        aetherlink_client::platform::windows::decode_cmd_output(b"plain"),
        "plain"
    );
    // And: OEM IBM866 (direct-spawn ipconfig on RU Windows) decodes to text.
    let oem: Vec<u8> = vec![
        0x8D, 0xA5, 0xA8, 0xA7, 0xA2, 0xA5, 0xE1, 0xE2, 0xAD, 0xEB,
        0xA9, // Неизвестный
        0x20, // space
        0xA0, 0xA4, 0xA0, 0xAF, 0xE2, 0xA5, 0xE0, // адаптер
        0x20, // space
        b's', b'i', b'n', b'g', b'b', b'o', b'x', b'_', b't', b'u', b'n', b':',
    ];
    assert_eq!(
        aetherlink_client::platform::windows::decode_cmd_output(&oem),
        "Неизвестный адаптер singbox_tun:"
    );
}

#[test]
fn subiface_mtu_args_formats_clean_argv() {
    use aetherlink_client::platform::windows::subiface_mtu_args;

    let args = subiface_mtu_args("aether0", 1420).expect("valid mtu args");
    assert_eq!(
        args,
        vec![
            "interface",
            "ipv4",
            "set",
            "subinterface",
            "aether0",
            "mtu=1420",
            "store=active",
        ]
    );
    assert_eq!(
        subiface_mtu_args("aether0", 65535).expect("clamp high")[5],
        "mtu=1500"
    );
    assert_eq!(
        subiface_mtu_args("aether0", 100).expect("clamp low")[5],
        "mtu=576"
    );
    assert!(subiface_mtu_args("", 1420).is_err());
}

#[test]
fn dns_dhcp_args_reset_to_dhcp() {
    // Given/When: building the self-heal reset for a physical adapter.
    let args = dns_dhcp_args("Ethernet 3");
    // Then: `netsh interface ip set dnsservers "Ethernet 3" source=dhcp`.
    assert_eq!(
        args,
        vec![
            "interface".to_string(),
            "ip".to_string(),
            "set".to_string(),
            "dnsservers".to_string(),
            "Ethernet 3".to_string(),
            "source=dhcp".to_string(),
        ]
    );
}

#[test]
#[cfg(windows)]
fn live_snapshot_reads_this_machine() {
    // Given: real Windows without privileges (read-only commands need none)
    // When: capturing → Then: default route present, parse matches reality.
    let table = aetherlink_client::platform::windows::read_route_table().expect("live route print");
    assert!(table.default_gateway().is_some());
    assert!(table.default_iface_ip().is_some());
}

#[test]
#[cfg(windows)]
fn live_snapshot_single_pass_matches_legacy() {
    use aetherlink_client::platform::windows::{read_dns, read_ipconfig_text, read_route_table};
    use aetherlink_client::platform::{Platform, RealPlatform};

    // Given: a real Windows machine, read-only (no privileges)
    let mut plat = RealPlatform::new();
    // When: a single-pass snapshot runs
    let snap = plat.snapshot().expect("live snapshot");
    // Then: its DNS equals the legacy lookup...
    let legacy_dns = read_dns().expect("legacy dns");
    assert_eq!(snap.dns_servers, legacy_dns);
    // ...and the captured adapter name equals an independent route→ipconfig
    // lookup, so sharing one text lost nothing.
    let table = read_route_table().expect("live route print");
    let ip = table.default_iface_ip().expect("default iface ip");
    let text = read_ipconfig_text().expect("live ipconfig");
    assert_eq!(
        plat.captured_iface().as_deref(),
        iface_name_in(&text, ip).as_deref()
    );
}

#[test]
fn ipv6_firewall_rule_is_owned_verified_and_removed() {
    use aetherlink_client::platform::windows::{ipv6_block_args, ipv6_unblock_args};
    let add = ipv6_block_args().join(" ");
    let remove = ipv6_unblock_args().join(" ");
    assert!(add.contains("AetherLink-Block-IPv6"));
    // Windows Firewall rejects the bare `::/0` catch-all prefix on current
    // builds (E_INVALIDARG 0x80070057), so the two /1 halves must be the
    // primary spec and `::/0` may only survive as a last-resort fallback.
    assert!(add.contains("'::/1,8000::/1'"));
    assert!(add.contains("::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    let primary = add.find("'::/1,8000::/1'").expect("primary IPv6 spec");
    let fallback = add.find("'::/0'").expect("legacy fallback present");
    assert!(primary < fallback, "the /0 form must only be tried last");
    assert!(add.contains("-Action Block"));
    assert!(add.contains("-PolicyStore ActiveStore"));
    assert!(add.contains("AllowLocalFirewallRules"));
    assert!(remove.contains("AetherLink-Block-IPv6"));
    assert!(remove.contains("Remove-NetFirewallRule"));
    // The rule is looked up by name: no full `Get-NetFirewallRule` scan and
    // no `Where-Object` per-rule filter on the hot path.
    assert!(!add.contains("Where-Object Name -eq"));
    assert!(!remove.contains("Where-Object Name -eq"));
    assert!(add.contains("-Name 'AetherLink-Block-IPv6' -PolicyStore PersistentStore"));
    // Unblock must prove the firewall is reachable before claiming success.
    assert!(remove.contains("Get-NetFirewallProfile"));
    assert!(add.contains("-NoLogo"));
    // A rule that is already gone (or was never created) is a success, and
    // only that: every other lookup or removal failure is rethrown.
    assert!(remove.contains("-ne 'ObjectNotFound') { throw }"));
    // The script must end in an explicit exit 0: a caught error leaves $?
    // false, and powershell.exe -Command exits 1 on it regardless, which on
    // a real machine kept the journal exactly like the uncaught error did.
    assert!(remove.contains("exit 0"));
}

#[test]
#[cfg(windows)]
fn live_ipv6_unblock_succeeds_without_the_rule() {
    // Given: the teardown script on real Windows, pointed at a rule name that
    // cannot exist, so the test never touches the rule of a live tunnel.
    let args: Vec<String> = aetherlink_client::platform::windows::ipv6_unblock_args()
        .into_iter()
        .map(|arg| arg.replace("AetherLink-Block-IPv6", "AetherLink-Test-No-Such-Rule"))
        .collect();
    assert!(args
        .iter()
        .any(|arg| arg.contains("AetherLink-Test-No-Such-Rule")));
    // When: it runs -> Then: a missing rule is not a failure. It used to be,
    // which left the crash journal in place after a refused connect.
    let out = std::process::Command::new("powershell.exe")
        .args(&args)
        .output()
        .expect("run powershell.exe");
    assert!(
        out.status.success(),
        "unblock failed without a rule: exit {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn route_parser_keeps_localized_on_link_routes() {
    let table = parse_route_print("192.168.9.0 255.255.255.0 В сети 192.168.9.10 281\n")
        .expect("localized route");
    assert!(table
        .routes
        .iter()
        .any(|r| r.dest == "192.168.9.0/24" && r.via == "192.168.9.10"));
    assert!(parse_route_print("192.168.9.0 255.255.255.0 В сети unknown 281\n").is_err());
}
