//! P4 (partial): per-session flow ids/keys are translated, not forwarded raw.

use aetherlink_core::session::ClientSession;
use aetherlink_crypto::keys::SessionKeys;
use aetherlink_frame::codec::FrameHeader;
use aetherlink_mux::manager::MuxManager;
use aetherlink_server::cascade_mux::CascadeMux;

fn session() -> ClientSession {
    ClientSession {
        keys: SessionKeys::new_with_salt(b"a-separate-test-psk-for-B", b"fresh-B-session"),
        mux: MuxManager::new(),
    }
}

#[test]
fn open_data_reply_uses_independent_upstream_id_and_session_keys() {
    let mut bridge = CascadeMux::new(session());
    let mut b_keys = SessionKeys::new_with_salt(b"a-separate-test-psk-for-B", b"fresh-B-session");
    b_keys.swap();
    let mut b_mux = MuxManager::new();

    let open = bridge.open(37, 3, "142.250.80.46", 443, false).unwrap();
    let target =
        MuxManager::parse_open_tcp(b_keys.rx_key(), &open.header, &open.ciphertext).unwrap();
    assert_eq!(target.addr, "142.250.80.46");
    assert_eq!(target.port, 443);
    b_mux
        .register_inbound_at(
            open.header.stream_id,
            open.header.generation,
            &target.addr,
            target.port,
            false,
        )
        .unwrap();
    let upload = bridge.payload(37, 3, b"hello", false).unwrap();
    assert_eq!(
        b_mux
            .open_data(b_keys.rx_key(), &upload.header, &upload.ciphertext)
            .unwrap(),
        b"hello"
    );
    let reply = b_mux
        .seal_data(b_keys.tx_key(), open.header.stream_id, b"world", 128)
        .unwrap();
    let (origin_id, origin_gen, plaintext, udp) =
        bridge.reply(&reply.header, &reply.ciphertext).unwrap();
    assert_eq!(
        (origin_id, origin_gen, plaintext, udp),
        (37, 3, b"world".to_vec(), false)
    );
}

#[test]
fn recycled_id_and_late_reply_never_mix_two_incarnations() {
    let mut bridge = CascadeMux::new(session());
    let old = bridge.open(3, 0, "142.250.80.46", 443, false).unwrap();
    let next = bridge.open(3, 1, "142.250.80.47", 443, false).unwrap();
    assert_ne!(
        (old.header.stream_id, old.header.generation),
        (next.header.stream_id, next.header.generation)
    );
    let old_reply = FrameHeader {
        stream_id: old.header.stream_id,
        generation: old.header.generation,
        ..old.header.clone()
    };
    assert!(bridge.reply(&old_reply, &old.ciphertext).is_err());
    assert!(bridge.payload(3, 0, b"late", false).is_err());
    assert!(bridge.payload(3, 1, b"current", false).is_ok());
    bridge.reset(3, 1);
    assert!(bridge.payload(3, 1, b"after reset", false).is_err());
}
