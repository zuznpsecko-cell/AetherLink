//! Session management: AUTH handshake + key schedule over TLS.
//!
//! Wire (inside the TLS stream, which already gives confidentiality):
//! `PREFACE[PROTOCOL_VERSION]` + plaintext AUTH frame
//! (`Frame::auth(client_nonce, token)` with a 24B header), then the server
//! replies `server_nonce[32] + status u8` (`0` = ok). Both sides derive
//! traffic keys via HKDF over `client_nonce || server_nonce` with the PSK
//! as master; the server swaps tx/rx to its own perspective.
//!
//! PSK, nonces and keys never appear in errors or logs.

use std::io::{Read, Write};

use aetherlink_crypto::auth::{self, ClientNonce, NonceCache};
use aetherlink_crypto::keys::SessionKeys;
use aetherlink_frame::codec::FrameHeader;
use aetherlink_frame::types::{Frame, FramePayload};
use aetherlink_mux::manager::MuxManager;
use aetherlink_protocol::{FrameType, PROTOCOL_VERSION};
use bytes::BytesMut;

use crate::tls::{ClientTlsStream, ServerTlsStream};
use crate::{CoreError, Result};

/// Handshake status byte meaning "authenticated".
pub const AUTH_OK: u8 = 0;

/// Exact AUTH payload size: `client_nonce[32] || token[32]`.
///
/// The AUTH frame is plaintext (the TLS layer already gives confidentiality),
/// so its declared length is attacker-controlled. Anything other than this
/// value is rejected **before** the body is allocated.
pub const AUTH_FRAME_LEN: usize = 64;

/// Established client session: fresh mux + traffic keys.
///
/// The TLS stream stays with the caller (borrowed mutably during the
/// handshake), so a failed handshake still leaves the transport open —
/// the server needs it to serve the G2 static fallback on the same
/// connection.
pub struct ClientSession {
    /// Fresh multiplexer for this session.
    pub mux: MuxManager,
    /// Traffic keys (`tx` = client→server).
    pub keys: SessionKeys,
}

/// Established server session: fresh mux + traffic keys.
///
/// The TLS stream stays with the caller, see [`ClientSession`].
pub struct ServerSession {
    /// Fresh multiplexer for this session.
    pub mux: MuxManager,
    /// Traffic keys (`tx` = server→client).
    pub keys: SessionKeys,
}

/// KDF salt: `client_nonce || server_nonce` (64 bytes).
fn session_salt(client_nonce: &ClientNonce, server_nonce: &ClientNonce) -> Vec<u8> {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(client_nonce);
    salt.extend_from_slice(server_nonce);
    salt
}

/// Client side: send PREFACE + AUTH, read server nonce, derive keys.
///
/// Borrows the stream so the caller keeps driving it afterwards.
pub fn handshake_client(
    stream: &mut ClientTlsStream,
    psk: &[u8],
    nonce: &ClientNonce,
) -> Result<ClientSession> {
    if psk.is_empty() {
        return Err(CoreError::AuthError("empty psk".to_string()));
    }
    let token = auth::generate_auth_token(psk, nonce);
    let frame = Frame::auth(*nonce, token);
    let plaintext = frame.serialize_payload();
    // AUTH is plaintext and never AEAD-sealed, so its generation is not a
    // nonce input: 0 keeps the handshake byte-identical across sessions.
    let header = FrameHeader {
        length: plaintext.len() as u32,
        frame_type: FrameType::Auth,
        flags: 0,
        stream_id: 0,
        sequence: 0,
        generation: 0,
    };
    stream.write_all(&[PROTOCOL_VERSION])?;
    let mut hb = BytesMut::new();
    header.encode(&mut hb);
    stream.write_all(&hb)?;
    stream.write_all(&plaintext)?;
    stream.flush()?;

    let mut reply = [0u8; 33];
    stream.read_exact(&mut reply)?;
    if reply[32] != AUTH_OK {
        return Err(CoreError::AuthError("server rejected auth".to_string()));
    }
    let mut server_nonce = [0u8; 32];
    server_nonce.copy_from_slice(&reply[..32]);
    let keys = SessionKeys::new_with_salt(psk, &session_salt(nonce, &server_nonce));
    Ok(ClientSession {
        mux: MuxManager::new(),
        keys,
    })
}

fn arm_client_socket(
    sock: &std::net::TcpStream,
    deadline: std::time::Instant,
) -> Result<std::time::Duration> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "client handshake overall deadline exceeded",
        )));
    }
    let poll = remaining.min(std::time::Duration::from_millis(100));
    let _ = sock.set_read_timeout(Some(poll));
    let _ = sock.set_write_timeout(Some(poll));
    Ok(poll)
}

fn flush_client_writes(stream: &mut ClientTlsStream, deadline: std::time::Instant) -> Result<()> {
    while stream.conn.wants_write() {
        arm_client_socket(stream.get_ref(), deadline)?;
        match stream.conn.write_tls(&mut stream.sock) {
            Ok(0) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "client tls write returned 0",
                )));
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "client handshake overall deadline exceeded",
                    )));
                }
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(())
}

fn write_client_plain(
    stream: &mut ClientTlsStream,
    mut plain: &[u8],
    deadline: std::time::Instant,
) -> Result<()> {
    while !plain.is_empty() {
        flush_client_writes(stream, deadline)?;
        arm_client_socket(stream.get_ref(), deadline)?;
        match stream.conn.writer().write(plain) {
            Ok(0) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "client tls writer returned 0",
                )));
            }
            Ok(n) => plain = &plain[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "client handshake overall deadline exceeded",
                    )));
                }
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    flush_client_writes(stream, deadline)
}

fn read_client_plain_exact(
    stream: &mut ClientTlsStream,
    buf: &mut [u8],
    deadline: std::time::Instant,
) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        match stream.conn.reader().read(&mut buf[off..]) {
            Ok(0) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "client auth handshake eof",
                )));
            }
            Ok(n) => off += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(CoreError::Io(e)),
        }
        if off >= buf.len() {
            break;
        }
        flush_client_writes(stream, deadline)?;
        arm_client_socket(stream.get_ref(), deadline)?;
        match stream.conn.read_tls(&mut stream.sock) {
            Ok(0) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "client auth handshake eof",
                )));
            }
            Ok(_) => {
                stream.conn.process_new_packets().map_err(|e| {
                    CoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                })?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "client handshake overall deadline exceeded",
                    )));
                }
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(())
}

/// Client side AUTH with one overall deadline for the whole exchange.
///
/// Unlike [`handshake_client`], a peer trickling bytes cannot extend the
/// budget one socket timeout at a time. The caller clears/re-arms socket
/// timeouts after this returns (the upstream worker sets its own poll).
pub fn handshake_client_with_deadline(
    stream: &mut ClientTlsStream,
    psk: &[u8],
    nonce: &ClientNonce,
    deadline: std::time::Instant,
) -> Result<ClientSession> {
    if psk.is_empty() {
        return Err(CoreError::AuthError("empty psk".to_string()));
    }
    let token = auth::generate_auth_token(psk, nonce);
    let frame = Frame::auth(*nonce, token);
    let payload = frame.serialize_payload();
    let header = FrameHeader {
        length: payload.len() as u32,
        frame_type: FrameType::Auth,
        flags: 0,
        stream_id: 0,
        sequence: 0,
        generation: 0,
    };
    let mut out = Vec::with_capacity(1 + aetherlink_frame::FRAME_HEADER_SIZE + payload.len());
    out.push(PROTOCOL_VERSION);
    let mut hb = BytesMut::new();
    header.encode(&mut hb);
    out.extend_from_slice(&hb);
    out.extend_from_slice(&payload);
    write_client_plain(stream, &out, deadline)?;

    let mut reply = [0u8; 33];
    read_client_plain_exact(stream, &mut reply, deadline)?;
    if reply[32] != AUTH_OK {
        return Err(CoreError::AuthError("server rejected auth".to_string()));
    }
    let mut server_nonce = [0u8; 32];
    server_nonce.copy_from_slice(&reply[..32]);
    let keys = SessionKeys::new_with_salt(psk, &session_salt(nonce, &server_nonce));
    Ok(ClientSession {
        mux: MuxManager::new(),
        keys,
    })
}

/// Server side: check PREFACE + AUTH, verify token, enforce nonce
/// uniqueness, reply with server nonce, derive (swapped) keys.
///
/// Borrows the stream so the caller can serve the static fallback on it
/// when authentication fails (G2).
pub fn handshake_server(
    stream: &mut ServerTlsStream,
    psk: &[u8],
    cache: &NonceCache,
) -> Result<ServerSession> {
    let mut consumed = Vec::new();
    handshake_server_with_preface(
        stream,
        psk,
        cache,
        &mut consumed,
        std::time::Instant::now() + crate::tls::DEFAULT_HANDSHAKE_TIMEOUT,
    )
}

/// `handshake_server`, reporting every connection byte the exchange consumed
/// into `consumed`.
///
/// The handshake must look at the wire to decide anything — the preface byte
/// and, for a peer that claims to be a tunnel, a 24-byte frame header and a
/// 64-byte AUTH body. All of it is ordinary request bytes for a browser: on
/// HTTPS the first byte is the `G` of `GET`, so a plain `GET` costs one byte
/// and a tunnel-shaped probe can cost up to 89. `consumed` is filled as the
/// bytes are read (not only on success), so the G2 fallback can answer the
/// request the peer actually sent instead of a spliced one.
///
/// A pinned `[u8; 1]` here is not enough: it made every browser receive `405`
/// for `ET / HTTP/1.1` (see DEC-027).
/// Socket poll slice: every syscall only ever waits this long, so the
/// driving loop regains control often enough to enforce the OVERALL
/// deadline even while the peer keeps trickling bytes (a per-syscall
/// timeout alone never fires between 150 ms gaps).
const AUTH_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Arm the socket for the lesser of "time left until `deadline`" and one
/// poll slice; expired deadlines become a `TimedOut` error.
fn arm(sock: &std::net::TcpStream, deadline: std::time::Instant) -> Result<()> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "auth overall deadline exceeded",
        )));
    }
    let poll = remaining.min(AUTH_POLL);
    let _ = sock.set_read_timeout(Some(poll));
    let _ = sock.set_write_timeout(Some(poll));
    Ok(())
}

/// `read_exact` that honours an overall deadline: a `WouldBlock` from the
/// short poll slice is not fatal while time remains, and the deadline
/// error (rather than the peer stopping) is what ends a trickling read.
fn read_exact_until(
    sink: &mut UnreadPostProcessor<'_>,
    buf: &mut [u8],
    deadline: std::time::Instant,
    sock: &std::net::TcpStream,
) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        arm(sock, deadline)?;
        match sink.stream.read(&mut buf[off..]) {
            Ok(0) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "auth handshake eof",
                )));
            }
            Ok(n) => off += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "auth overall deadline exceeded",
                    )));
                }
                continue;
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    sink.seen.extend_from_slice(buf);
    Ok(())
}

pub fn handshake_server_with_preface(
    stream: &mut ServerTlsStream,
    psk: &[u8],
    cache: &NonceCache,
    consumed: &mut Vec<u8>,
    deadline: std::time::Instant,
) -> Result<ServerSession> {
    // `SO_RCVTIMEO` lives on the socket, not on the handle: a duplicate
    // handle re-arms the remaining budget before every read without
    // fighting the `consumed` borrow of the stream. A peer that trickles
    // one AUTH byte per read therefore meets ONE overall deadline instead
    // of a fresh timeout per byte.
    let sock = stream.get_ref().try_clone().map_err(CoreError::Io)?;
    let outcome = (|| -> Result<ServerSession> {
        let mut consumed = UnreadPostProcessor::new(stream, consumed);
        if psk.is_empty() {
            return Err(CoreError::AuthError("empty psk".to_string()));
        }
        let mut version = [0u8; 1];
        read_exact_until(&mut consumed, &mut version, deadline, &sock)?;
        if version[0] != PROTOCOL_VERSION {
            return Err(CoreError::SessionError(format!(
                "bad preface version {}",
                version[0]
            )));
        }
        let mut hb = [0u8; aetherlink_frame::FRAME_HEADER_SIZE];
        read_exact_until(&mut consumed, &mut hb, deadline, &sock)?;
        let mut hbuf = BytesMut::from(&hb[..]);
        let header = FrameHeader::decode(&mut hbuf)?;
        if header.frame_type != FrameType::Auth {
            return Err(CoreError::SessionError("expected AUTH frame".to_string()));
        }
        // Pre-auth allocation guard: the AUTH body is a fixed 64 bytes, so a
        // header claiming more is either a bug or an attempt to make the server
        // reserve memory before proving anything. Check, then allocate.
        let declared = header.length as usize;
        if declared != AUTH_FRAME_LEN {
            // `limit == 0` marks "not an upper bound, an exact size", so the error
            // reads correctly for both the oversized and the truncated case.
            return Err(CoreError::FrameTooLarge { declared, limit: 0 });
        }
        let mut body = vec![0u8; declared];
        read_exact_until(&mut consumed, &mut body, deadline, &sock)?;
        let frame = Frame::deserialize_payload(
            FrameType::Auth,
            &body,
            header.stream_id,
            header.sequence,
            header.flags,
        )?;
        let (client_nonce, token) = match frame.payload {
            FramePayload::Auth {
                client_nonce,
                token,
            } => (client_nonce, token),
            _ => return Err(CoreError::SessionError("expected AUTH payload".to_string())),
        };
        auth::verify_auth_token(psk, &client_nonce, &token)
            .map_err(|_| CoreError::AuthError("bad token".to_string()))?;
        cache
            .check_and_insert(client_nonce)
            .map_err(|_| CoreError::AuthError("nonce replay".to_string()))?;

        let server_nonce = auth::generate_nonce();
        stream.write_all(&server_nonce)?;
        stream.write_all(&[AUTH_OK])?;
        stream.flush()?;

        let mut keys = SessionKeys::new_with_salt(psk, &session_salt(&client_nonce, &server_nonce));
        keys.swap();
        Ok(ServerSession {
            mux: MuxManager::new(),
            keys,
        })
    })();
    // Hand the socket back with clean timeouts (success or failure): the
    // caller re-arms its own poll pattern afterwards.
    let _ = sock.set_read_timeout(None);
    let _ = sock.set_write_timeout(None);
    outcome
}

/// Record every plaintext byte the handshake reads off the TLS stream.
///
/// rustls decrypts whole records, so one `read_exact` of 24 bytes can pull a
/// full 65-byte record through the socket. For a tunnel peer those extra bytes
/// are the start of its first frame, which `tunnel_loop` reads next — they are
/// therefore handed back as a `Channel` so the tunnel sees the byte stream the
/// client actually sent, not a spliced one. For a browser they are the start of
/// its `GET`, and the fallback answers from them.
struct UnreadPostProcessor<'a> {
    stream: &'a mut ServerTlsStream,
    seen: &'a mut Vec<u8>,
}

impl<'a> UnreadPostProcessor<'a> {
    fn new(stream: &'a mut ServerTlsStream, seen: &'a mut Vec<u8>) -> Self {
        Self { stream, seen }
    }
}
