//! Bounded per-client-session DNS correlation for split-egress classification.
//!
//! Pure parser; integration must call `register_query` only for virtual DNS
//! flows and `observe_reply` only AFTER B's TLS/AEAD authentication. Neither
//! function performs any network I/O or changes a route already chosen.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::route_policy::RoutePolicy;

const MAX_PENDING: usize = 4096;
const PENDING_TTL: Duration = Duration::from_secs(10);
const MAX_RECORDS: usize = 64;
const MAX_CNAME_DEPTH: usize = 8;

struct Pending {
    name: String,
    expires: Instant,
}

#[derive(Default)]
pub struct DnsCorrelation {
    pending: HashMap<(u16, u32, u16), Pending>,
}

struct Question {
    txid: u16,
    name: String,
    end: usize,
}

fn name(payload: &[u8], start: usize) -> Option<(String, usize)> {
    let mut parts = Vec::new();
    let mut pos = start;
    let mut consumed = 0;
    let mut jumped = false;
    for _ in 0..32 {
        let &len = payload.get(pos)?;
        if len == 0 {
            if !jumped {
                consumed = pos.checked_add(1)?.checked_sub(start)?;
            }
            let out = parts.join(".");
            if out.len() > 253 || out.is_empty() {
                return None;
            }
            return Some((out, consumed));
        }
        if len & 0xC0 == 0xC0 {
            let target =
                ((usize::from(len & 0x3f)) << 8) | usize::from(*payload.get(pos.checked_add(1)?)?);
            if !jumped {
                consumed = pos.checked_add(2)?.checked_sub(start)?;
                jumped = true;
            }
            // A pointer must refer backwards. This also stops cycles.
            if target >= pos {
                return None;
            }
            pos = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        let end = pos.checked_add(1 + usize::from(len))?;
        let label = payload.get(pos + 1..end)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        parts.push(String::from_utf8(label.to_vec()).ok()?.to_ascii_lowercase());
        pos = end;
    }
    None
}

fn question(payload: &[u8], is_response: bool) -> Option<Question> {
    if payload.len() < 12 || (payload[2] & 0x80 != 0) != is_response
        || payload[2] & 0x78 != 0 // standard QUERY opcode only
        || u16::from_be_bytes([payload[4], payload[5]]) != 1
    {
        return None;
    }
    let (name, consumed) = name(payload, 12)?;
    let end = 12usize.checked_add(consumed)?.checked_add(4)?;
    let tail = payload.get(end - 4..end)?;
    // Only IN/A is tracked; AAAA is not classified by the IPv4 snapshot.
    if tail != [0, 1, 0, 1] {
        return None;
    }
    Some(Question {
        txid: u16::from_be_bytes([payload[0], payload[1]]),
        name,
        end,
    })
}

struct Record {
    owner: String,
    ttl: u32,
    value: RecordValue,
}

enum RecordValue {
    Alias(String),
    Address(Ipv4Addr),
}

fn answer_records(payload: &[u8], mut pos: usize) -> Option<Vec<Record>> {
    let count = usize::from(u16::from_be_bytes([payload[6], payload[7]]));
    if count > MAX_RECORDS {
        return None;
    }
    let mut records = Vec::new();
    for _ in 0..count {
        let (owner, consumed) = name(payload, pos)?;
        pos = pos.checked_add(consumed)?;
        let fixed = payload.get(pos..pos.checked_add(10)?)?;
        let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let size = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        pos = pos.checked_add(10)?;
        let body = payload.get(pos..pos.checked_add(size)?)?;
        if class == 1 {
            let value = match (kind, size) {
                (1, 4) => Some(RecordValue::Address(Ipv4Addr::new(
                    body[0], body[1], body[2], body[3],
                ))),
                (5, _) => {
                    let (alias, used) = name(payload, pos)?;
                    (used == size).then_some(RecordValue::Alias(alias))
                }
                _ => None,
            };
            if let Some(value) = value {
                records.push(Record { owner, ttl, value });
            }
        }
        pos = pos.checked_add(size)?;
    }
    Some(records)
}

impl DnsCorrelation {
    /// Drop pending queries when the associated UDP flow closes or recycles.
    pub fn forget_flow(&mut self, flow: u16, generation: u32) {
        self.pending
            .retain(|(id, gen, _), _| *id != flow || *gen != generation);
    }

    /// Retain the question only while waiting for a matching response.
    /// `false` means untracked, NOT that DNS should be dropped: continue
    /// forwarding the original query. Overflow invalidates the route policy
    /// (safe B default) before forwarding any subsequent reply.
    pub fn register_query(
        &mut self,
        flow: u16,
        generation: u32,
        payload: &[u8],
        now: Instant,
        routes: &mut RoutePolicy,
    ) -> bool {
        let Some(q) = question(payload, false) else {
            return false;
        };
        if self.pending.len() >= MAX_PENDING {
            self.pending.retain(|_, entry| entry.expires > now);
            if self.pending.len() >= MAX_PENDING {
                routes.invalidate();
                return false;
            }
        }
        self.pending.insert(
            (flow, generation, q.txid),
            Pending {
                name: q.name,
                expires: now + PENDING_TTL,
            },
        );
        true
    }

    /// Parse and match one authenticated reply, then apply its A/CNAME chain
    /// before it is sent back to the client. Returns false for no match or
    /// malformed data. The DNS reply itself stays byte-for-byte untouched.
    pub fn observe_reply(
        &mut self,
        flow: u16,
        generation: u32,
        payload: &[u8],
        now: Instant,
        routes: &mut RoutePolicy,
    ) -> bool {
        let Some(q) = question(payload, true) else {
            return false;
        };
        if payload[2] & 0x02 != 0 || payload[3] & 0x0f != 0 {
            return false; // truncated/error reply: no confirmed address
        }
        let Some(pending) = self.pending.get(&(flow, generation, q.txid)) else {
            return false;
        };
        if pending.expires <= now || pending.name != q.name {
            return false;
        }
        let Some(records) = answer_records(payload, q.end) else {
            return false;
        };
        self.pending.remove(&(flow, generation, q.txid));
        let mut reachable = HashMap::from([(q.name.clone(), u32::MAX)]);
        for _ in 0..MAX_CNAME_DEPTH {
            let mut changed = false;
            for record in &records {
                if let RecordValue::Alias(alias) = &record.value {
                    if let Some(&from_ttl) = reachable.get(&record.owner) {
                        let ttl = from_ttl.min(record.ttl);
                        match reachable.get_mut(alias) {
                            Some(existing) if ttl < *existing => {
                                *existing = ttl;
                                changed = true;
                            }
                            None => {
                                reachable.insert(alias.clone(), ttl);
                                changed = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for record in records {
            if let RecordValue::Address(ip) = record.value {
                if let Some(&chain_ttl) = reachable.get(&record.owner) {
                    routes.observe(
                        ip,
                        &q.name,
                        Duration::from_secs(u64::from(chain_ttl.min(record.ttl))),
                        now,
                    );
                }
            }
        }
        true
    }
}
