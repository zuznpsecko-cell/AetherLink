//! Per-inbound-session id and AEAD translation for the A→B bridge.
//!
//! This is transport-independent; one bridge driver owns this state. Raw
//! ciphertext from the client is never forwarded to B because the two sessions
//! use different keys, ids, sequences and generations.

use std::collections::HashMap;

use aetherlink_core::session::ClientSession;
use aetherlink_frame::codec::FrameHeader;
use aetherlink_mux::manager::SealedFrame;
use aetherlink_protocol::FrameType;

use crate::{Result, ServerError};

#[derive(Clone, Copy)]
struct Route {
    generation: u32,
    upstream_id: u16,
    is_udp: bool,
}

#[derive(Clone, Copy)]
struct Origin {
    id: u16,
    generation: u32,
    upstream_generation: u32,
    is_udp: bool,
}

/// The B-side incarnation behind one inbound flow. Control frames are not
/// AEAD-sealed, but they still must name B's independently allocated id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamRef {
    pub id: u16,
    pub generation: u32,
    pub is_udp: bool,
}

/// One outbound B session per inbound A session, with independent ids.
pub struct CascadeMux {
    pub session: ClientSession,
    origin: HashMap<u16, Route>,
    upstream: HashMap<u16, Origin>,
    latest_gen: HashMap<u16, u32>,
}

fn fail(why: &str) -> ServerError {
    ServerError::RelayError(format!("cascade frame: {why}"))
}

impl CascadeMux {
    #[must_use]
    pub fn new(session: ClientSession) -> Self {
        Self {
            session,
            origin: HashMap::new(),
            upstream: HashMap::new(),
            latest_gen: HashMap::new(),
        }
    }

    /// Open one outbound flow. The caller has authenticated the inbound OPEN
    /// and fixed its path. Duplicate or stale OPEN never repeats an AEAD nonce.
    pub fn open(
        &mut self,
        inbound_id: u16,
        generation: u32,
        target: &str,
        port: u16,
        is_udp: bool,
    ) -> Result<SealedFrame> {
        if self
            .latest_gen
            .get(&inbound_id)
            .is_some_and(|old| generation <= *old)
        {
            return Err(fail("stale or duplicate OPEN"));
        }
        let mux = &mut self.session.mux;
        let upstream_id = if is_udp {
            mux.open_udp(target, port)
        } else {
            mux.open_tcp(target, port)
        }
        .map_err(|e| fail(&e.to_string()))?;
        let frame = if is_udp {
            mux.seal_open_udp(self.session.keys.tx_key(), upstream_id, 128)
        } else {
            mux.seal_open_tcp(self.session.keys.tx_key(), upstream_id, 128)
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => {
                let _ = mux.close(upstream_id);
                return Err(fail(&e.to_string()));
            }
        };
        if let Some(old) = self.origin.insert(
            inbound_id,
            Route {
                generation,
                upstream_id,
                is_udp,
            },
        ) {
            self.upstream.remove(&old.upstream_id);
            let _ = mux.close(old.upstream_id);
        }
        self.latest_gen.insert(inbound_id, generation);
        self.upstream.insert(
            upstream_id,
            Origin {
                id: inbound_id,
                generation,
                upstream_generation: frame.header.generation,
                is_udp,
            },
        );
        Ok(frame)
    }

    /// Re-encrypt plaintext sent by the client for B's independent session.
    pub fn payload(
        &mut self,
        inbound_id: u16,
        generation: u32,
        data: &[u8],
        is_udp: bool,
    ) -> Result<SealedFrame> {
        let route = self
            .origin
            .get(&inbound_id)
            .copied()
            .filter(|route| route.generation == generation && route.is_udp == is_udp)
            .ok_or_else(|| fail("unknown outbound flow"))?;
        if is_udp {
            self.session
                .mux
                .seal_datagram(self.session.keys.tx_key(), route.upstream_id, data, 128)
        } else {
            self.session
                .mux
                .seal_data(self.session.keys.tx_key(), route.upstream_id, data, 128)
        }
        .map_err(|e| fail(&e.to_string()))
    }

    /// Authenticate and open B's reply; caller re-seals its plaintext for
    /// the original A→client session only if (id, generation) is still live.
    pub fn reply(
        &mut self,
        header: &FrameHeader,
        ciphertext: &[u8],
    ) -> Result<(u16, u32, Vec<u8>, bool)> {
        let origin = self
            .upstream
            .get(&header.stream_id)
            .copied()
            .filter(|origin| origin.upstream_generation == header.generation)
            .ok_or_else(|| fail("late or unknown upstream reply"))?;
        let plaintext = match (header.frame_type, origin.is_udp) {
            (FrameType::Data, false) => {
                self.session
                    .mux
                    .open_data(self.session.keys.rx_key(), header, ciphertext)
            }
            (FrameType::UdpDatagram, true) => {
                self.session
                    .mux
                    .open_datagram(self.session.keys.rx_key(), header, ciphertext)
            }
            _ => return Err(fail("wrong reply type")),
        }
        .map_err(|e| fail(&e.to_string()))?;
        Ok((origin.id, origin.generation, plaintext, origin.is_udp))
    }

    /// Current B-side id/generation for a live inbound flow, if any.
    #[must_use]
    pub fn route_ref(&self, inbound_id: u16) -> Option<UpstreamRef> {
        let route = self.origin.get(&inbound_id)?;
        let origin = self.upstream.get(&route.upstream_id)?;
        Some(UpstreamRef {
            id: route.upstream_id,
            generation: origin.upstream_generation,
            is_udp: route.is_udp,
        })
    }

    /// Reverse lookup for an unsealed RST/GOAWAY arriving from B.
    #[must_use]
    pub fn origin_of_upstream(&self, upstream_id: u16) -> Option<(u16, u32, bool)> {
        self.upstream
            .get(&upstream_id)
            .map(|origin| (origin.id, origin.generation, origin.is_udp))
    }

    /// Remove and close one inbound incarnation, returning the B-side id so
    /// the driver can tell B to stop its relay before reusing the mapping.
    pub fn reset_route(&mut self, inbound_id: u16, generation: u32) -> Option<UpstreamRef> {
        let route = self
            .origin
            .get(&inbound_id)
            .copied()
            .filter(|route| route.generation == generation)?;
        let upstream_generation = self
            .upstream
            .get(&route.upstream_id)
            .map_or(route.generation, |origin| origin.upstream_generation);
        self.origin.remove(&inbound_id);
        self.upstream.remove(&route.upstream_id);
        let _ = self.session.mux.close(route.upstream_id);
        Some(UpstreamRef {
            id: route.upstream_id,
            generation: upstream_generation,
            is_udp: route.is_udp,
        })
    }

    /// Remove whatever incarnation currently owns `inbound_id` (OPEN recycle).
    pub fn remove_inbound(&mut self, inbound_id: u16) -> Option<UpstreamRef> {
        let route = self.origin.get(&inbound_id).copied()?;
        self.reset_route(inbound_id, route.generation)
    }

    /// Snapshot and clear every live mapping when B's transport dies.
    pub fn drain_routes(&mut self) -> Vec<(u16, u32, bool)> {
        let mut out: Vec<(u16, u32, bool)> = self
            .origin
            .iter()
            .map(|(inbound_id, route)| (*inbound_id, route.generation, route.is_udp))
            .collect();
        out.sort_unstable_by_key(|(inbound_id, _, _)| *inbound_id);
        for route in self.origin.values() {
            let _ = self.session.mux.close(route.upstream_id);
        }
        self.origin.clear();
        self.upstream.clear();
        out
    }

    /// Forget both sides of the mapping on RST/FIN/UDP reap. The caller must
    /// send a control frame to B before discarding the upstream id if needed.
    pub fn reset(&mut self, inbound_id: u16, generation: u32) -> Option<u16> {
        self.reset_route(inbound_id, generation)
            .map(|route| route.id)
    }
}
