//! Linux `/dev/net/tun` packet-atomic I/O tests (`LinuxTun<F>` + live kernel when root).

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aetherlink_netstack::linux_tun::{LinuxTun, TunFdOps};
use aetherlink_netstack::tun::TunPackets;

#[derive(Default)]
struct SharedState {
    rx: VecDeque<io::Result<Vec<u8>>>,
    tx: Vec<Vec<u8>>,
    fail_writes_wouldblock: usize,
    wait_calls: usize,
    close_calls: usize,
}

#[derive(Clone, Default)]
struct FakeTunFd(Arc<Mutex<SharedState>>);

impl TunFdOps for FakeTunFd {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut st = self.0.lock().unwrap();
        match st.rx.pop_front() {
            Some(Ok(pkt)) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            Some(Err(e)) => Err(e),
            None => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }

    fn write_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut st = self.0.lock().unwrap();
        if st.fail_writes_wouldblock > 0 {
            st.fail_writes_wouldblock -= 1;
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        st.tx.push(buf.to_vec());
        Ok(buf.len())
    }

    fn wait_writable(&mut self, _timeout: Duration) -> io::Result<()> {
        let mut st = self.0.lock().unwrap();
        st.wait_calls += 1;
        Ok(())
    }

    fn close(&mut self) {
        let mut st = self.0.lock().unwrap();
        st.close_calls += 1;
    }
}

fn minimal_ipv4_packet(total_len: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    let be = total_len.to_be_bytes();
    pkt[2] = be[0];
    pkt[3] = be[1];
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&[10, 255, 0, 2]);
    pkt[16..20].copy_from_slice(&[10, 255, 0, 1]);
    pkt
}

#[test]
fn try_recv_returns_none_on_wouldblock_and_recovers_from_eintr() {
    let fake = FakeTunFd::default();
    let pkt = minimal_ipv4_packet(28);
    {
        let mut st = fake.0.lock().unwrap();
        st.rx
            .push_back(Err(io::Error::from(io::ErrorKind::Interrupted)));
        st.rx.push_back(Ok(pkt.clone()));
    }
    let mut tun = LinuxTun::with_ops(fake);
    assert_eq!(tun.try_recv().expect("recv packet"), Some(pkt));
    assert_eq!(tun.try_recv().expect("empty queue -> None"), None);
}

#[test]
fn try_recv_rejects_short_and_truncated_ipv4_packets() {
    let fake = FakeTunFd::default();
    {
        let mut st = fake.0.lock().unwrap();
        st.rx.push_back(Ok(vec![0x45; 12]));
        let mut bad_v4 = minimal_ipv4_packet(28);
        bad_v4[2] = 0x01; // declares 284B in 28B buffer
        st.rx.push_back(Ok(bad_v4));
    }
    let mut tun = LinuxTun::with_ops(fake);
    let err1 = tun.try_recv().expect_err("short packet must fail");
    assert!(err1.to_string().contains("short tun packet"), "got: {err1}");
    let err2 = tun.try_recv().expect_err("truncated ipv4 must fail");
    assert!(err2.to_string().contains("ipv4 total_len"), "got: {err2}");
}

#[test]
fn send_packet_waits_for_writable_and_writes_whole_datagram_atomically() {
    let fake = FakeTunFd::default();
    fake.0.lock().unwrap().fail_writes_wouldblock = 2;
    let mut tun = LinuxTun::with_ops(fake.clone());
    let pkt = minimal_ipv4_packet(40);
    tun.send_packet(&pkt).expect("send after poll");
    let st = fake.0.lock().unwrap();
    assert_eq!(st.wait_calls, 2);
    assert_eq!(st.tx, vec![pkt]);
}

#[test]
fn close_now_and_drop_close_fd_at_most_once() {
    let fake = FakeTunFd::default();
    {
        let mut tun = LinuxTun::with_ops(fake.clone());
        tun.close_now();
        tun.close_now();
        assert!(tun.try_recv().is_err());
        assert!(tun.send_packet(&minimal_ipv4_packet(20)).is_err());
    }
    assert_eq!(fake.0.lock().unwrap().close_calls, 1);
}

#[test]
#[cfg(target_os = "linux")]
fn live_dev_net_tun_roundtrip_when_privileged() {
    use aetherlink_netstack::tun::{TunConfig, TunInterface};
    // SAFETY: `geteuid` takes no arguments.
    if unsafe { libc::geteuid() != 0 } {
        return;
    }
    let name = format!("aet{}", std::process::id() % 100_000);
    let tun = TunInterface::open_with(&TunConfig {
        name: name.clone(),
        mtu: 1400,
    })
    .expect("root can open /dev/net/tun");
    let idx = tun.adapter_index().expect("if_nametoindex > 0");
    assert!(idx > 0);
    assert!(std::path::Path::new(&format!("/sys/class/net/{name}")).exists());
    tun.delete().expect("close destroys transient tun");
    assert!(!std::path::Path::new(&format!("/sys/class/net/{name}")).exists());
}
