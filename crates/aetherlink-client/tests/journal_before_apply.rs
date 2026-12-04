//! Partial Linux command sequences must remain replayable, including when
//! the failing command already changed the kernel or resolver configuration.
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use aetherlink_client::config::ClientConfig;
use aetherlink_client::lifecycle;
use aetherlink_client::platform::{FakePlatform, Platform};
use aetherlink_client::{ClientError, Result};
use aetherlink_netstack::tun::{AppliedChange, Snapshot, UpState};

struct PartialFailure {
    inner: FakePlatform,
    fail_dns: bool,
    replayed: Vec<AppliedChange>,
}

impl Platform for PartialFailure {
    fn resolve_host(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        self.inner.resolve_host(host)
    }

    fn snapshot(&mut self) -> Result<Snapshot> {
        self.inner.snapshot()
    }

    fn block_ipv6(&mut self) -> Result<()> {
        self.inner.block_ipv6()
    }

    fn tun_up(&mut self, name: &str, addr: Ipv4Addr, mtu: u32) -> Result<()> {
        self.inner.tun_up(name, addr, mtu)
    }

    fn pin_route(&mut self, dest: IpAddr, via: Ipv4Addr) -> Result<()> {
        self.inner.pin_route(dest, via)
    }

    fn default_via_tun(&mut self) -> Result<()> {
        let state = UpState::load(&self.state_path()).expect("journal before route changes");
        assert!(state.applied.contains(&AppliedChange::DefaultViaTun));
        self.inner.default_via_tun()?;
        if !self.fail_dns {
            return Err(ClientError::PlatformError("second /1 failed".into()));
        }
        Ok(())
    }

    fn force_dns(&mut self, dns: Ipv4Addr) -> Result<()> {
        let state = UpState::load(&self.state_path()).expect("journal before DNS changes");
        assert!(state
            .applied
            .contains(&AppliedChange::DnsOverride(vec!["192.168.1.1".into()])));
        self.inner.force_dns(dns)?;
        Err(ClientError::PlatformError("partial DNS failure".into()))
    }

    fn restore_applied(&mut self, state: &UpState) -> Result<()> {
        self.replayed.clone_from(&state.applied);
        self.inner.restore(&state.snapshot)
    }

    fn state_path(&self) -> PathBuf {
        self.inner.state_path()
    }
}

fn check_partial_failure(fail_dns: bool) {
    let path = std::env::temp_dir().join(format!(
        "aether-partial-{}-{fail_dns}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let mut platform = PartialFailure {
        inner: FakePlatform::working(path.clone()),
        fail_dns,
        replayed: Vec::new(),
    };
    let config = ClientConfig::parse(&serde_json::json!({
        "server_addr": "example.com:443",
        "psk": "test-psk-32-bytes-long-exactly!!",
        "dns_mode": "tunnel",
    }))
    .expect("config");
    assert!(lifecycle::up(&mut platform, &config).is_err());
    assert!(platform.replayed.contains(&AppliedChange::DefaultViaTun));
    if fail_dns {
        assert!(platform
            .replayed
            .contains(&AppliedChange::DnsOverride(vec!["192.168.1.1".into()])));
    }
    assert_eq!(platform.inner.dns(), &vec!["192.168.1.1".to_string()]);
    assert!(!platform.inner.tun_exists());
    assert!(!path.exists(), "successful rollback consumes journal");
}

#[test]
fn split_default_partial_failure_is_journaled_before_apply() {
    check_partial_failure(false);
}

#[test]
fn dns_partial_failure_is_journaled_before_apply() {
    check_partial_failure(true);
}
