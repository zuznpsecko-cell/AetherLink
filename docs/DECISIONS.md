# AetherLink v1.5 — Design Decisions

This document records all architectural and implementation decisions for AetherLink v1.5.
Each decision includes the context, alternatives considered, and rationale.

---

## DEC-001: Netstack Choice — smoltcp + Custom Async Wrapper

**Date:** 2025-01-18  
**Status:** Accepted

### Context
Need a userspace network stack for TCP/UDP/ICMP processing in the data plane (TUN → IP packets → TCP/UDP flows).

### Alternatives Considered
1. **smoltcp** — Pure Rust, mature, MIT/0BSD, used in embedded/production
2. **tun2socks5-rs / tokio-tun** — High-level, tokio-based, easier integration
3. **gVisor netstack (Go)** — Not Rust, FFI complexity
4. **Custom from scratch** — Too much effort, reinventing wheel

### Decision
**Use smoltcp with a custom async wrapper** (`aetherlink-netstack` crate).

### Rationale
- Full control over TCP/UDP state machines
- No GPL/copyleft issues (MIT/0BSD)
- Proven in production (embedded, VPN projects like wireguard-rs)
- Aligns with "userspace netstack like gVisor" requirement
- Can evolve to support custom protocols if needed
- Pure Rust, no C dependencies

### Implementation
- `smoltcp::iface::Interface` manages L3 routing
- `smoltcp::socket::TcpSocket` for TCP connections
- `smoltcp::socket::UdpSocket` for UDP flows
- `tokio` runtime for async I/O
- Custom `NetstackManager` bridges smoltcp ↔ multiplexer

---

## DEC-002: TUN Subnet and Virtual DNS IP

**Date:** 2025-01-18  
**Status:** Accepted

### Context
Need to allocate a virtual subnet for the TUN interface and a virtual DNS resolver IP.

### Decision
- **TUN Subnet:** `10.255.0.0/30` (4 addresses: .0 network, .1 gateway/DNS, .2 client, .3 broadcast)
- **Virtual DNS IP:** `10.255.0.1:53`
- **Virtual Gateway IP:** `10.255.0.1`

### Rationale
- `/30` provides exactly 2 usable host addresses (gateway + client)
- 10.255.0.0/16 is reserved for carrier-grade NAT, unlikely to conflict
- Single IP serves as both gateway and DNS resolver (simplifies routing)
- Client gets 10.255.0.2, gateway/DNS is 10.255.0.1

---

## DEC-003: UDP Frame Layout

**Date:** 2025-01-18  
**Status:** Accepted

### Context
Need to define frame types for UDP flows (including DNS).

### Decision
| Type | Name | Purpose |
|------|------|---------|
| 7 | OPEN_UDP | Open UDP flow: addr_type, addr, port |
| 8 | UDP_DATAGRAM | UDP payload for existing flow |
| — | DNS frames | **Not used** — DNS is regular UDP flow to virtual DNS IP |

### Rationale
- DNS queries are just UDP packets to `10.255.0.1:53`
- No need for special DNS frame types
- Simplifies protocol: all UDP is uniform
- Server relays UDP flows to configured upstreams (1.1.1.1, 8.8.8.8)

---

## DEC-004: Wintun Version and License

**Date:** 2025-01-18  
**Status:** Accepted (open path verified; live session needs admin)

### Context
Windows TUN implementation requires Wintun driver.

### Decision
- Use `wintun` crate 0.5 (latest available; there is no 0.14)
- Bundle `wintun.dll` alongside executable (like v2rayN)
- Load order: next to the exe first, then default search rules; missing
  DLL and missing admin both fail with named errors, never silently
- API: `load_from_path`/`load` → `Adapter::open`, else `Adapter::create`
  ("AetherLink") → `start_session(MAX_RING_CAPACITY)

### Rationale
- Official Rust bindings maintained by WireGuard team
- Same approach as v2rayN (proven pattern)
- No driver installation required for users (just DLL)

---

## DEC-005: DNS Upstream List

**Date:** 2025-01-18  
**Status:** Accepted

### Context
Server needs default upstream DNS resolvers for tunnel DNS queries.

### Decision
**Default upstreams:** `1.1.1.1:53` (Cloudflare), `8.8.8.8:53` (Google)
- Configurable via `server.dns_upstream` in YAML
- Round-robin or latency-based selection (TBD)

### Rationale
- Both are fast, reliable, privacy-respecting
- Geographic diversity
- Support both UDP and TCP DNS

---

## DEC-006: Nonce Replay Cache TTL

**Date:** 2025-01-18  
**Status:** Accepted

### Context
Auth protocol uses client nonce; server must reject replays.

### Decision
**Default TTL: 5 minutes (300 seconds)**
- In-memory HashMap with periodic cleanup
- Configurable via `server.auth_nonce_ttl_secs`

### Rationale
- 5 minutes covers reasonable clock skew + network latency
- Short enough to limit memory growth
- Long enough for slow clients

---

## DEC-007: TLS ClientHello Fingerprint

**Date:** 2025-01-18  
**Status:** Accepted

### Context
G1 invariant requires TLS fingerprint to look like browser HTTPS.

### Decision
- Use `rustls` defaults (best-effort)
- Configure ALPN: `h2`, `http/1.1`
- No custom fingerprinting for MVP (defer to post-MVP)

### Rationale
- rustls defaults are reasonable for Chrome-like fingerprint
- Custom fingerprinting is complex and brittle
- MVP goal: working tunnel, not perfect stealth

### Amendment (2026-11-25, documenting existing code)
ALPN differs by side (`crates/aetherlink-core/src/tls.rs`):
- **Client** offers `h2`, `http/1.1` (browser-like ClientHello).
- **Server** offers only `http/1.1`. The static fallback answers in raw
  HTTP/1.1; a browser that negotiated `h2` would expect HTTP/2 framing and
  fail to render the decoy page. The tunnel itself ignores ALPN, so the
  client still connects.

Checking the server by hand: `openssl s_client -alpn http/1.1`.

---

## DEC-008: Frame Padding Strategy

**Date:** 2025-01-18  
**Status:** Accepted

### Context
Frames support padding to `pad_multiple` for traffic analysis resistance.

### Decision
- Pad encrypted payload to multiple of `pad_multiple` (default 128 bytes)
- Padding bytes are random
- Length field includes padding

### Rationale
- 128 bytes balances overhead vs. privacy
- Random padding prevents length-based fingerprinting
- Configurable per connection

---

## DEC-009: Routing Rules Precedence

**Date:** 2025-01-18  
**Status:** Accepted (from AGENT_INSTRUCTIONS.md)

### Context
Need fixed precedence for routing rules.

### Decision
1. Loopback
2. Pin server IP(s) via physical GW
3. Routing rules `direct` (by priority + longest prefix)
4. Android app split (allow/deny) — Android/TV only
5. Default → tunnel

### Rationale
- Ensures server connectivity always maintained
- Explicit rules override default tunnel
- Android split tunnel only on Android

---

## DEC-010: DNS Mode — Tunnel Only When Connected

**Date:** 2025-01-18  
**Status:** Accepted

### Context
DNS must not leak when tunnel is up.

### Decision
- `dns_mode: tunnel` (only valid value when connected)
- System DNS overridden to virtual DNS IP (`10.255.0.1`)
- On `down`: full restore of original DNS
- Domain direct rules: resolve via tunnel DNS first, then install direct route to IP

### Rationale
- Prevents all DNS leaks by design
- Domain direct rules still work (resolve via tunnel, then route direct)
- Full restore on disconnect prevents broken network state

### Implementation addendum (desktop split, RU preset)
The desktop pump inspects DNS answers before injecting them into TUN and
installs a `/32` route via the captured physical gateway for every address
that must bypass the tunnel. Domain/suffix rules now work on Windows (only
IP/CIDR rules used to be installed). `routing.presets: [ru]` adds Russian
suffixes (`.ru`, `.su`, `.рф`, `.moscow`, `.москва`, `.мск`, plus
`yandex.com`, `yandex.net`, `vk.com`) and uses the embedded RIR IPv4
allocation list as a classifier, not as a wholesale route table: routes are
created lazily from visited answers and deduplicated per session. An explicit
`tunnel` rule for a name still wins over the preset. Routes are journaled as
`AppliedChange::DirectRoute` so `down`/`cleanup` removes them with the rest of
bring-up state.

---

## DEC-011: Android minSdk 26, targetSdk 35

**Date:** 2026-09-18
**Status:** Accepted (owner pinned minSdk 26)

### Context
No minimum Android version was specified; `apps/android` had no manifest or
gradle files, so no targeting existed at all. Phone + Android TV / Google TV
must be covered with one floor.

### Decision
- **minSdk 26** (Android 8.0), **targetSdk/compileSdk 35**
- Package `link.aether.client`; `VpnService` declared with
  `BIND_VPN_SERVICE`; Leanback feature optional (TV)
- Native ABIs: `arm64-v8a`, `armeabi-v7a`, `x86_64` (Rust core `.so` per ABI
  via cargo-ndk into `jniLibs/<abi>/libaetherlink_core.so`)

### Rationale
- API 26 covers ~99% of phones and all maintained TV boxes while avoiding
  legacy branches (notification channels for the foreground VPN service,
  Java 8 APIs)
- API 21 floor imposed by `addAllowedApplication`/`addDisallowedApplication`
  is satisfied with margin; going below 26 would only buy ancient TV boxes
  at the cost of version checks throughout the Kotlin layer
---

## DEC-012: TLS-Fidelity Hardening (G1/G2)

**Date:** 2026-09-24
**Status:** Accepted (supplements DEC-007 for the hardening phase)

### Context
DEC-007 settled TLS appearance on rustls defaults (best-effort) to unblock
MVP. Live operation on restrictive networks showed the gap explicitly:
handshakes succeed, but the connection is trivially distinguishable from
generic browser HTTPS by ClientHello composition and fallback behavior.
G1/G2 require the session to look like ordinary HTTPS traffic to both
passive observation and unsolicited connection attempts.

### Decision
- Single TLS profile for the whole data plane, owned by Rust core:
  fixed ALPN order, restricted TLS 1.3 cipher list, no unique
  extensions/values, SNI strictly from config, uniform resumption policy.
- Server fallback answers exactly like a generic static web server
  (statuses, headers, timing, close semantics); no tunnel markers anywhere,
  including error paths and timing side channels.
- ClientHello composition covered by golden vectors (protocol/tests):
  any deviation fails the build.
- No per-host TLS stacks: thin hosts keep calling core over FFI
  (enforced by `check_thin_hosts.ps1`).

### Rationale
- Compatibility framing: middleboxes, corporate proxies and antivirus TLS
  interception all treat unusual handshakes as suspicious; looking exactly
  like mainstream browsers maximizes connectivity everywhere.
- One profile in one place (core) instead of per-host tweaks: fewer
  fingerprints, single audit surface, tests stay deterministic.
- Static-only fallback (no reverse proxy) keeps the unauthenticated
  surface minimal and behaviorally identical to commodity hosting.

### Non-goals (explicitly out of scope)
- Custom per-browser ClientHello mimicry libraries; ECH; traffic decoys.
  Revisit only with measured need, as separate DECs.

---

## DEC-013: Endpoint Profiles in Client YAML

**Date:** 2026-10-27
**Status:** Accepted (Windows GUI; Android accepted 2026-12-01)

### Context
The Windows GUI exposed exactly one server (`server_addr`, `outer_sni`,
`psk`). Users switching between VPS endpoints had to retype all three fields
and could not keep a named backup. The core, FFI and CLI are deliberately
single-server, and moving endpoint selection into Rust would widen the
protocol surface and break the thin-host rule.

### Decision
- A connection profile ("endpoint") is `name`, `server_addr`, `outer_sni`,
  `psk`. Full tunnel, MTU, DNS mode and routing rules stay shared and are not
  duplicated per profile.
- Profiles live in the existing `client.local.yaml` under
  `client.endpoints`, with `client.active_endpoint` naming the selection.
- The active profile is mirrored into the legacy
  `client.server_addr/outer_sni/psk` on every save. Core and CLI keep reading
  those three keys and never learn about the list; an empty `outer_sni` is
  mirrored as the host.
- A legacy single-server file is migrated on load into one profile named
  `default`. The list wins over a stale mirror when both are present.
- Switching is manual. Selecting another profile while the tunnel is up runs
  `Down → save config → Up`; while down it only saves. A failed reconnect
  leaves the tunnel down with the network restored and the profile selected
  for retry.
- `name` is the identity: unique case-insensitively, 1..64 chars. The last
  profile cannot be deleted. PSK stays plaintext in YAML as before and is
  never logged.

### Android implementation (2026-12-01)

The non-goal above is lifted: the Android client keeps the same model
without a second config path in the core.

- The list (`ProfileBook`) plus the active id is one JSON document in the
  existing private `SharedPreferences` (`profiles_json`); the active profile
  is mirrored into the legacy single-server keys on every save, exactly like
  the GUI mirrors into `client.server_addr`. The service keeps reading
  `ConfigStore.load()` and never learns about the list.
- A pre-profiles install migrates into one profile named `default`; a
  corrupt list is rebuilt from the mirror instead of losing the last known
  settings.
- Import adds the file as a **new** profile with a unique name and selects
  it (GUI parity); it no longer replaces the current fields, so there is no
  confirmation dialog. Export always writes the active profile.
- Switching, editing and import are disabled while the tunnel is up (the
  Android service reads the config once at connect): no silent mid-session
  replacement, matching the desktop rule that edits apply on reconnect.
- The app-picker selection stays shared across profiles, like routing rules
  on the desktop.

### Rationale
- One protocol stack (Rust) and one document (YAML): the GUI adds a list and a
  mirror, not a second config path. `gui_endpoint_list_is_ignored_by_core`
  pins the contract.
- Mirroring keeps CLI, Android and any config reader working unchanged
  during the transition.
- Down-before-up avoids two live sessions, stale routes and DNS pointing at a
  dead tunnel; explicit failures beat silent failover while transport quality
  is still being measured.

### Non-goals (explicitly out of scope)
- Automatic failover, health checks, latency probes, subscriptions, QR/import,
  PSK encryption at rest, and endpoint lists in core/FFI/CLI. Revisit with
  measured need as separate DECs.
- ~~Android UI profiles: separate effort after live Windows testing; it can
  read the same `client.endpoints` shape later.~~ Done 2026-12-01, see the
  Android implementation below.

### Tests
- `dotnet/AetherLink.Gui.Tests`: EndpointRules (14), EndpointBook (11),
  ConfigService (8), EndpointSwitcher (4), MainViewModel (12) — 49 total.
- `crates/aetherlink-client/tests/config_schema.rs`:
  `gui_endpoint_list_is_ignored_by_core`.
- Gates: `scripts/check_gui_endpoints.ps1`, `scripts/check_thin_hosts.ps1`.
- Log: `docs/WINDOWS_GUI.md`.

---

## DEC-014: Per-frame generation in the header (protocol v2)

**Date:** 2026-11-23
**Status:** Accepted

### Context
Protocol v1 derived the AEAD nonce from `(stream_id, sequence, type)` while
`MuxManager` deliberately recycles stream ids: a session outlives the 16-bit id
space and `alloc_id` wraps after 32 768 allocations. The OPEN frame always uses
`sequence = 0`, so the first repeated nonce under the single per-session
traffic key was `(id, 0, OpenTcp)` — with the dial target inside the sealed
payload. There is no rekey mechanism anywhere in the tree.

Repeating a ChaCha20-Poly1305 nonce is catastrophic, not degrading: it repeats
the keystream (XOR of two ciphertexts recovers plaintext) and repeats the
Poly1305 one-time key (tags become forgeable).

### Alternatives Considered
1. **Per-stream key** (`HKDF(session_key, dir || id || generation)`) — stronger
   compartmentalisation, but the generation must be negotiated through the
   OPEN frame; when an OPEN is skipped server-side (blocklist hit, parse error,
   `continue` in the accept loop) the two sides desynchronise and the stream
   breaks.
2. **Full rekey epochs** — the textbook answer (QUIC/WireGuard), but it needs
   an epoch-agreement frame or a trigger both sides observe deterministically.
   Neither exists today; it is a much larger change.
3. **Random 4-byte nonce prefix** — birthday collisions after ~2^16 frames per
   session, i.e. minutes of traffic. Rejected.

### Decision
Carry a 32-bit `generation` in the frame header (offset 11, inside the 13
reserved bytes v1 already transmitted as zeros, so frames do not grow) and
derive

```
nonce12 = id(u16 BE) || generation(u32 BE) || seq(u32 BE) || type(u8) || 0
```

`generation` is monotonic per `(id, direction)` for the whole session: a
`last_generation` tombstone survives `close`, and every fresh incarnation of an
id (local `open_tcp`/`open_udp`, `register_inbound`) claims `last + 1`.
Exhausting the 32-bit space is a hard error (`MuxError::NonceSpaceExhausted`),
never a wrap.

The remaining 9 reserved bytes are filled with fresh randomness on every frame.
They carried no meaning in v1 (constant zeros, a free fingerprinting signal) and
every reader ignores them, so this costs nothing on the wire.

The layout lives once in `aetherlink_protocol::build_nonce`; the mux wraps it.

### Consequences
- **Breaking.** `PROTOCOL_VERSION` is 2. A v1 peer is refused at the preface
  byte (`handshake_server`), which is a clean, explicit failure — v1 would
  otherwise fail every AEAD open with a misleading "authentication failed".
- `open` (DATA/UDP) rejects a frame whose generation differs from the live
  incarnation, before decryption: late frames from a closed life of the id
  cannot be replayed into the new one, and a peer that re-opened an id it has
  not registered yet fails closed instead of corrupting the new stream.
- Ids are still recycled, so the id space stays as large as before; the cost is
  one `HashMap` entry per id ever used (bounded by 65 536).
- Non-goal: full per-stream keys and rekey epochs stay open (alternatives 1 and
  2); `generation` removes the immediate nonce-reuse break, it does not add
  compartmentalisation or forward secrecy.

### Tests
- `crates/aetherlink-mux/tests/nonce_generation.rs`: 600 incarnations of one
  id produce no duplicate OPEN or DATA nonce; generation advances on recycle;
  stale/newer generations are refused.
- `crates/aetherlink-frame/src/codec.rs`: generation round-trips at the
  documented offset; the reserved tail differs per frame and does not disturb
  decoding.
- `protocol/tests/golden.rs`: pinned v2 header bytes and nonce layout; a nonce
  from another generation cannot open the frame.

### Amendment (2026-12-22): the server takes the generation from the OPEN

Both sides counted `last + 1` on their own. An OPEN the server skips (blocked
target, full table) counts for the client only, so from then on every frame of
that id was refused as stale: the desync alternative 1 warns about. The number
already travels in the OPEN header, so the server now registers the id with it
(`MuxManager::register_inbound_at`). It has to be newer than every earlier one
of the id, otherwise replies would repeat nonces. Nothing changes on the wire.

---

## DEC-015: Server resilience — unwind, pre-auth bounds, connection cap

**Date:** 2026-11-23
**Status:** Accepted

### Context
Three independent properties of the server made one unauthenticated peer
enough to take the process (or a slot) down:

1. `[profile.release] panic = "abort"` made every `catch_unwind` guard dead
   code in the shipped binary. The guards are the *only* containment between a
   single malformed flow and the whole host: `serve_background` spawns one
   thread per connection, `forward_tcp` one per stream, `RelayPool` one per
   relay job.
2. `session::handshake_server` read the AUTH frame length out of a clear-text
   header and did `vec![0u8; header.length]` **before** verifying the token —
   up to 16 MiB of server RAM per unauthenticated TLS connection.
3. The accept loop was unbounded (documented as "DoS hardening is a
   follow-up"), one 4 MiB-stack thread per socket, with no handshake deadline.

### Decision
1. **`panic = "unwind"` in the release profile.** Panics are contained per
   connection/stream/job; the containment function logs the event. Chosen over
   "remove the guards and accept fail-fast" because a VPN server whose entire
   client base drops when one flow misbehaves is not an acceptable failure
   mode for a process that also repairs routes and DNS on the way out.
2. **Fixed AUTH size, checked before allocating.** The AUTH payload is exactly
   `AUTH_FRAME_LEN` (64 B: nonce + token). Any other declared length fails with
   `CoreError::FrameTooLarge`. Post-auth frames are bounded the same way by
   `MAX_WIRE_BODY` (`24 B header + 64 KiB`), which is one TLS record plus
   slack — the client chunks at 16 KiB, so a larger header is a lying header.
3. **`server.max_connections`** (default `DEFAULT_MAX_CONNECTIONS = 512`,
   zero clamped to 1). Enforced twice: a cheap check in the accept loop avoids
   spawning a thread, and `serve_connection` takes an RAII `ConnectionSlot`
   so capacity is returned on drop, including on panic. Past the cap sockets
   are dropped (shed), never queued.
4. **Handshake deadline.** `tls::accept_tls_with_timeout`
   (`DEFAULT_HANDSHAKE_TIMEOUT = 10 s`) arms `SO_RCVTIMEO`/`SO_SNDTIMEO` for
   `complete_io` and **clears them afterwards** — a leftover 10 s read timeout
   would silently interact with the tunnel's own 5 ms poll.

While in the same code, `server.max_streams` is no longer ignored
(`MuxManager::set_max` is applied at session start), and `RelayPool` had two
liveness bugs fixed: `dispatch` reserved its slot only *after* the job became
visible (a fast worker could make `active` underflow to `usize::MAX`, wedging
the pool at "busy" forever), and a panicking job never posted a completion, so
its slot leaked.

### Consequences
- A panic no longer aborts the process; it costs one connection and a log
  line. Binary size grows slightly (unwind tables).
- `Vec`-free handshake: no unauthenticated allocation above 64 B.
- Capacity is now a config knob; the default 512 connections x 4 MiB stack is
  ~2 GiB of virtual address space, not resident memory, but it is the number to
  tune on small VPS instances.
- Not addressed here: per-IP rate limiting, TLS-handshake-completion
  accounting, and `max_streams` being per connection rather than per host.

### Tests
- `crates/aetherlink-server/tests/resilience.rs`: slot release on drop and on
  panic; over-cap connection shed as `Path::Closed` with no bytes served;
  handshake deadline fails closed on a silent peer; deadline does not leak into
  the served stream.
- `crates/aetherlink-server/tests/relay_pool.rs`: `fast_worker_never_underflows_the_active_counter`,
  `panicking_job_returns_its_slot`.
- `crates/aetherlink-core/tests/session_handshake.rs`:
  `oversized_auth_body_is_refused_before_allocation`,
  `truncated_auth_body_is_refused`.
- `crates/aetherlink-server/tests/config_schema.rs`: `max_connections_parses_and_defaults`.

---

## DEC-016: Frame header is AEAD associated data

**Date:** 2026-11-23
**Status:** Accepted — **breaking wire change** (release this with DEC-014)

### Context
`encode_frame`/`decode_frame` sealed the payload with `aad = &[]`. The 24-byte
header travels in clear text inside TLS, so every header field was
*unauthenticated*: an attacker positioned inside the TLS-terminating layer
(a compromised client, a hostile TLS terminator, a buggy relay, or simply a
later refactor that trusts the header) could rewrite it and the ciphertext
would still decrypt.

The consequences are concrete, not academic:

- `stream_id` selects which TUN flow the plaintext is injected into. Editing
  it moves bytes between flows — cross-stream injection with a valid AEAD tag.
- `generation` is the nonce component DEC-014 depends on. Unauthenticated, a
  peer can claim any generation and steer which key stream position is tried.
- `length` decides how many bytes are read as ciphertext (already bounded by
  DEC-015, but the bound was the only check).
- `flags` is reserved and ignored today — which is precisely why it must be
  authenticated *before* something starts trusting it.

### Decision
The AAD is the header without its random tail:

```text
length(3) || type(1) || flags(1) || stream_id(2) || sequence(4) || generation(4)
```

15 bytes, produced by `codec::header_aad(&FrameHeader)` and used by both
directions. The 9 random bytes are excluded on purpose: they carry no meaning,
and including them would make the AAD depend on bytes the sender regenerates
per frame (it would still work, but it would authenticate noise).

`encode_frame` now builds the header *before* encrypting, so the length field
(known: plaintext + fixed 16-byte tag) is part of the committed data.

### Consequences
- Any header edit fails AEAD authentication: `stream_id`, `sequence`,
  `generation`, `flags`, `type` and `length` are all protected.
- **Wires are incompatible with earlier builds of v2.** v2 was never released,
  so this rides along with it; a v2 peer built before this commit fails
  decryption, not the preface check. Ship both sides together.
- Cost: 15 extra bytes of AAD per frame in Poly1305 — no extra RAM, no extra
  packets, no extra round trip.
- `header_aad` is duplicated nowhere: both codec directions and both hosts go
  through `codec::encode_frame`/`decode_frame`, so there is one definition.

### Tests
`crates/aetherlink-frame/tests/header_auth.rs`:
`aad_covers_every_meaningful_header_field`, `untampered_frame_still_roundtrips`,
`tampered_header_is_rejected_by_the_aead`,
`tampered_reserved_tail_is_accepted`, `frame_cannot_be_moved_to_another_stream_id`.

---

## DEC-017: Replay handling is typed, and the dead `ReplayWindow` is gone

**Date:** 2026-11-23
**Status:** Accepted

### Context
Two replay mechanisms existed and neither did its job:

1. `aetherlink_frame::codec::ReplayWindow` (window 1024, `u64` bitmap) was
   **never constructed anywhere**. Its three unit tests passed against a
   struct no caller uses, which is worse than having no tests: it advertised
   replay protection the mux did not implement.
2. The real window lives in `MuxManager` and did work, but reported every
   rejection as `MuxError::Internal("replay seq")` / `("stale seq")` —
   indistinguishable from genuine state corruption, and indistinguishable from
   `StaleGeneration`. Callers could only log, so a retransmit and a tampered
   stream looked identical in the logs.

The mux anchor (`max_seen`) was also updated only for `seq > max_seen`, which
was correct, but the surrounding code made the rule easy to break because the
`seen` set and the distance check disagreed about what "old" meant.

### Decision
1. Delete `codec::ReplayWindow` and its tests. The mux owns the only window;
   a second, unused implementation is a liability. `FrameError::ReplayDetected`
   stays (published error surface) with a comment saying the mux is the owner.
2. Add `MuxError::ReplayDetected { stream_id, seq }` and
   `MuxError::StaleGeneration { stream_id, got, expected }`. Both mean "drop
   this frame, the stream is fine". `Internal` now means only what it says.
3. Keep the window semantics but state them explicitly in the code comment:
   `seen` catches duplicates inside `REPLAY_WINDOW`, the distance check rejects
   anything older, and an accepted out-of-order frame updates the anchor.
4. Client: a rejected DATAGRAM no longer propagates as a frame error. UDP is
   lossy by definition and the caller can only log, so the drop is logged and
   the flow is kept — the same policy DATA already followed.

### Consequences
- One replay implementation, exercised by real callers.
- Errors carry enough data to log the *reason* (duplicate vs stale vs old).
- Behaviour change: `open_data`/`open_datagram` now return `ReplayDetected`
  instead of `Internal` for replays. Any host matching on the variant must
  update; the practical handling (log and continue) is unchanged.
- Still not done: defending against an attacker who can *delay* frames past the
  window. That needs a rekey-based bound, not a bitmap.

### Tests
`crates/aetherlink-mux/tests/replay_window.rs`:
`duplicate_sequence_is_a_typed_replay_rejection`,
`stale_generation_is_reported_separately_from_replay`,
`out_of_order_frame_advances_the_anchor`,
`sequence_zero_data_frame_is_rejected`,
`header_that_does_not_match_the_ciphertext_fails_authentication`,
`unexpected_frame_type_is_not_a_replay`.

---

## DEC-018: Host tuning belongs to the deployment, not the library

**Date:** 2026-11-23
**Status:** Accepted

### Context
`accept::serve_connection` called `ensure_linux_wan_tuning()` on the first
accepted connection: it wrote six `/proc/sys/net/*` files (16 MiB buffers, `fq`,
`bbr`). `aetherlink-server` is a library as well as a daemon — it is linked
into the FFI `.so` that .NET hosts, tests and Android load. A library silently
rewriting host-wide kernel settings on a network event is wrong on three
counts: it changes state the embedder never asked for, it fails silently
without `CAP_NET_ADMIN` (the `let _ =` swallowed the error), and the
`Once` made the failure permanent for the process lifetime.

### Decision
Replace the writer with `warn_if_wan_tuning_missing()`: read `rmem_max` and
`wmem_max` once, and log a single hint when they are below 16 MiB, naming the
file `deploy/linux/install.sh` already installs
(`/etc/sysctl.d/99-aetherlink.conf`) and the command to apply it. The
deployment script keeps doing the tuning; the process reports the mismatch.

### Consequences
- The library no longer mutates `/proc/sys`; embedding it is side-effect free.
- Operators who never ran `install.sh` get a log line instead of silently poor
  throughput.
- `tcp_rmem`/`tcp_wmem`/`default_qdisc`/`congestion_control` are no longer
  checked: their formats are lists/modules and the diagnosis would be noisy.
  `install.sh` remains the single source of truth for all six.

---

## DEC-019: FFI handle lock is never held across network I/O

**Date:** 2026-11-23
**Status:** Accepted

### Context
The C ABI keeps every client and server handle in one process-global
`Mutex<HandleMap>`. `aether_client_up`, `aether_client_down`,
`aether_client_status` and `set_rules` held that mutex for the whole call, so a
single `aether_client_up` (TLS handshake + route repair + TUN bring-up, easily
seconds on a bad network) serialised *every* handle operation in the process:
`aether_server_stop` on an unrelated server, and the `status` poll a GUI runs on
its UI thread, both blocked behind it. A slow connect froze the whole host
application — a lock-ordering bug that only shows up under real network
conditions, which is why it survived.

### Decision
Split the map operation from the work:

1. `take_client(handle)` removes the client under the lock (O(1), microseconds).
2. The network call runs with **no** lock held.
3. `return_client(handle, client)` re-inserts under the lock.

`return_client` uses `entry(handle).or_insert(client)`: if the handle was
`aether_client_free`d while the call was in flight, the entry is gone and the
returned client is dropped, which runs exactly the teardown `free` would have
run. Re-inserting would resurrect a freed handle — worse than dropping.

`aether_client_free` removes the client and runs `down()` outside the lock too.

### Consequences
- One slow connect no longer blocks unrelated handles or the GUI thread.
- ~~While a client is checked out, a concurrent `aether_client_free` on the
  same handle sees "invalid handle" and does nothing. The client is then
  dropped when the in-flight call returns, so no leak.~~ **Wrong, superseded
  by DEC-024:** `or_insert` *re-inserted* the client (the entry was absent, so
  `or_insert` inserted), resurrecting the freed handle with its live session;
  and even a dropped `Client` would only stop its pump threads
  (`PumpHandle::drop`) — routes and DNS are restored by `down()` alone. Rule 1 above (no lock across
  network I/O) still stands; the take/return mechanics were replaced.
- ~~`servers` intentionally still run `request_stop`/`join` under the
  lock.~~ Since DEC-024 the server is removed under the lock and joined
  outside it, so a stop never queues other handles behind the accept loop's
  sleep.
- A per-handle lock would remove the remaining window; it is not worth a
  new dependency (or a hand-rolled `Arc<Mutex<Client>>` plumbing) until a host
  actually reports the race.

### Tests
Covered indirectly: the FFI surface is exercised by the .NET host and has no
Rust integration test for lock behaviour (the race needs a real embedding).
Upstream gate: the existing FFI compile check in CI.

---

## DEC-020: A retransmitted OPEN must not restart a live stream

**Date:** 2026-11-23
**Status:** Accepted

### Context
`accept.rs` treated every incoming `OPEN_TCP` / `OPEN_UDP` as "the peer recycled
this id": it dropped the relay worker, called `mux.close(id)` and re-dialled the
target. That is right for a genuinely recycled id, but the id and the frame
carry no evidence of recycling other than the header's `generation` — and the
accept-loop ignored it.

The peer's mux allocates a *new generation* when it reuses an id, so a
retransmitted OPEN (the ACK was lost, the client resent the same sealed frame)
arrives with the **same** generation as the incarnation already running. The
server still reset the flow, and `register_inbound` claimed the *next*
generation. From then on the two sides disagreed: the server sealed its echoes
under generation N+1 while the client's window still expected N. Every reply
failed `MuxError::StaleGeneration` on the client, the client never accumulated
the echoed bytes, and the tunnel hung until the read timeout — the
`burst_and_edge_traffic_keeps_server_alive` failure, with a duplicate OPEN on
every 10th flow.

### Decision
`MuxManager::generation(id)` exposes the live incarnation's generation, and the
accept-loop compares it with the unauthenticated header before touching any
state:

- **same generation** → retransmit: log, `continue`. The live flow, its replay
  window, its relay worker and its route are left exactly as they are.
- **different generation** (or id not open) → recycle: drop the stale worker,
  `mux.close(id)` and `register_inbound` as before, which claims the next
  generation and hands the new flow a fresh replay window.

Same rule for `OPEN_UDP`.

### Consequences
- Duplicate OPENs are now idempotent, which is what the wire format already
  claimed: OPEN is seq 0 and a duplicate is byte-identical, so it carries no
  new information.
- The generation comparison happens on an *unauthenticated* header, but that is
  safe: it only selects between "ignore" and "reset and re-dial", and the frame
  body is authenticated right after (`parse_open_*`). A forged header can at
  worst make the server ignore an OPEN (the client retries) or drop one flow.
- A reset now costs what it says it costs: only a real recycle re-dials the
  target, so retransmits no longer leak a dial or a worker thread per retry.
- Not addressed: a peer that recycles an id *without* bumping the generation
  cannot be distinguished from a retransmit. The mux allocator always bumps it
  (`claim_generation`), so this is a local invariant, not a wire assumption.

### Tests
- `server/tests/e2e_tunnel.rs::retransmitted_open_keeps_the_live_flow` — OPEN,
  payload/echo, byte-identical duplicate OPEN, payload/echo again; asserts the
  echo keeps the original generation and the target saw exactly one dial.
- `server/tests/e2e_tunnel.rs::burst_and_edge_traffic_keeps_server_alive` — the
  original soak, which is where the bug showed up.

---

## DEC-021: The server enforces an egress policy on resolved addresses

**Date:** 2026-11-23
**Status:** Accepted

### Context
After AUTH the client names every target itself: `OPEN_TCP` / `OPEN_UDP` carry an
`addr` + `port` that the server resolves and connects to. Nothing restricted
those addresses. The blocklist in `accept.rs` is an ads/tracker domain list — it
matches suffixes, and an IP literal never matches — so it never was an egress
control.

Consequences on a deployed VPS: a client can reach the server's own loopback
(including the listener on `127.0.0.1:443`), the private LAN behind the host,
link-local, and `169.254.169.254`, which is the cloud metadata endpoint on
EC2/GCE/Azure/OpenStack. That turns the tunnel into an internal-network proxy
for anyone holding the PSK, and leaks instance credentials on the providers
that authenticate metadata by reachability alone.

### Decision
A new `server::egress::EgressPolicy` filters the target **after resolution**,
never by name:

- `deny_private` (default `true`) rejects loopback, private, link-local,
  CGNAT, ULA and unspecified addresses, IPv4 and IPv6, including v4-mapped v6.
- `allow` / `deny` CIDR lists, checked in that order, for deployments that need
  a specific hole (e.g. a local cache on `10.0.0.5`).
- The check runs on **every** resolved address, right before `connect_timeout`
  (TCP, `relay::dial_tcp`) and before `connect` (UDP, `relay::relay_udp`).
  Checking after resolution is the point: `127.0.0.1.nip.io` resolves to
  loopback and is rejected like a literal would be.

A rejected target is a per-flow failure, not a session failure: the stream gets
RST, the loop and the other flows stay up, matching how blocked domains are
already handled.

### Consequences
- Default-deny breaks reachability of private targets for legitimate cases
  (relaying to a host on the same LAN). Those deployments set
  `egress.deny_private: false` explicitly — an informed opt-out, not an
  insecure default.
- The DNS intercept (`10.255.0.1:53`) is unaffected: it is translated to an
  upstream *before* the policy, and upstreams are operator-controlled. The
  `dns_upstream` entries are not filtered — an operator pointing the server at
  a private resolver is configuration, not a client request.
- Tests that relay to `127.0.0.1` (most of `e2e_tunnel.rs`) build their
  `ServerCtx` with `deny_private: false`; the default stays `true`.
- This is not an allowlist of ports or of the whole internet: it stops lateral
  movement and metadata access, not a client reaching any public host.

### Tests
`server/tests/egress_policy.rs` (v4/v6 range boundaries, allow/deny order,
v4-mapped v6) and `server/tests/egress_tests.rs` (OPEN to `127.0.0.1` is
refused while the session and unrelated flows survive).

---

## DEC-022: Name resolution never runs on the tunnel event-loop

**Date:** 2026-11-23
**Status:** Accepted

### Context
`tunnel_loop` is single-threaded and multiplexes every flow of a connection.
On `OPEN_TCP` / `OPEN_UDP` it called `dial_addr()`, i.e. a blocking
`getaddrinfo` (`to_socket_addrs`) **inside** that loop, purely to learn a
`SocketAddr` for the `routes` table. Measured effect (see `docs/LIVE_ISSUES.md`):
one slow lookup stalls the entire tunnel — uploads, downloads, UDP and pings of
all flows — until the system resolver answers. On a VPS with a broken
`/etc/resolv.conf` that is seconds to full timeout, and the client sees it as a
frozen session.

The resolved address was also thrown away and resolved a second time in
`stream_worker` (`relay::dial_tcp`), so the loop paid the blocking cost for a
value nobody used.

### Decision
`routes` stores the **target name**, `HashMap<u16, (String, u16)>`, not a
`SocketAddr`. Resolution happens only where blocking is harmless:

- TCP: in the per-stream worker thread (`stream_worker` → `relay::dial_tcp`).
- UDP: in the relay pool worker (`relay::relay_udp` / `dns::resolve_any`).

The loop only ever parses and dispatches, so no client-supplied name can block
it, whatever the resolver does.

### Consequences
- Public signature change: `serve_connection` takes `&mut HashMap<u16, (String,
  u16)>`, and `FlowKey.target` / the dead-cooldown key become the same pair, so
  the "one target, two representations" split is gone.
- Tests that pre-register routes pass a tuple instead of a `SocketAddr`.
- A name that never resolves now costs a worker slot (bounded by `DIAL`
  timeouts and `SEND_HOLD`), not the whole session; the flow fails closed with
  RST while healthy flows keep flowing.
- Nothing caches DNS yet. Each new stream resolves once, in its worker; adding a
  cache is a separate change and does not affect the loop either way.

### Tests
`server/tests/accept_loop.rs::unresolvable_target_does_not_stall_the_session` —
an OPEN to a name that cannot resolve followed immediately by traffic on a
healthy flow: the healthy flow still gets its echo within the normal timeout.

---

## DEC-023: CI gates are measured, not assumed

**Date:** 2026-11-23
**Status:** Accepted

### Context
`.github/workflows/ci.yml` ran `cargo test --workspace` on Linux and
`cargo test --workspace --no-run` on Windows — compilation only. Nothing else
was gated: no formatting, no lints, no .NET tests, no contract scripts, no
dependency audit. Two consequences showed up in practice:

- The .NET GUI suite (49 tests) had never run in CI. It passes, but a future
  regression would have shipped silently.
- Windows never executed a single Rust test. A test that exists specifically to
  catch platform-specific behaviour could not fail on Windows.

Adding `cargo clippy -- -D warnings` and `cargo fmt --check` on a hunch would
have been the opposite mistake: the repo's own docs recorded a clippy debt of
88 warnings and `cargo fmt --check` failing in `threads.rs` and friends. A gate
that is red on `main` is worse than no gate — everyone learns to ignore it.

### Decision
Every gate was **measured on this repository first**, then made blocking:

| Gate | Measured | Now |
|---|---|---|
| `cargo fmt --all --check` | red, 38 hunks across 18 files | fixed (formatting-only commit), blocking |
| `cargo clippy --workspace --all-targets -- -D warnings` | **clean, 0 warnings** | blocking |
| `cargo test --workspace` | green | blocking, now also on Windows |
| `dotnet test` (GUI) | 49 passed, 0 failed | blocking |
| `check_thin_hosts.ps1` | fails only on missing staged `.so` | contract part blocking |
| `check_gui_endpoints.ps1`, `check_quickstart.ps1` | pass | blocking |
| `cargo audit` | runs, reports findings | **non-blocking**, loud |

Ordering inside a job is cheapest-first (`fmt` → `clippy` → tests) so a
formatting slip fails in seconds instead of after a full build.

### Consequences
- **No vendor action needed**: the formatting debt was paid in one mechanical
  commit generated by `rustfmt` itself, not by hand-editing 18 files.
- **Windows now runs the tests it compiles.** This doubles the chance of
  catching a platform-specific hang; it also doubles Windows CI time (~2m20s →
  ~4m), which is the honest price.
- `check_thin_hosts.ps1` is not invoked wholesale in CI: it also asserts that
  `apps/android/app/src/main/jniLibs/*/libaetherlink_core.so` exists, but
  `.gitignore` excludes those binaries. Gating a *source* PR on a build output
  nobody commits would make the gate permanently red for everyone. The staged
  binaries stay guarded by `scripts/check_android_build.ps1`, which builds them
  first — that is an Android-release gate, not a PR gate.
- `cargo audit` is the one gate that stays advisory: a RustSec advisory is
  often unfixable without waiting for an upstream release, and blocking on it
  would train people to bypass CI. It is printed and annotated on every run;
  flipping it to blocking is one line once the report is clean.
- No `cargo-deny`/licence gate yet: the dependency set is small and all
  permissive, so it would add maintenance for no measured signal.
- The Android build itself is still not gated (needs an NDK + SDK in the
  runner); see `docs/STATUS.md` "still open".

### Addendum: the gate code is itself a source of false verdicts
Turning the gates on and then reading only the check-run annotations (CI logs
were unreachable from the working environment) exposed three failure modes
that had nothing to do with the code under test. All three produced a *red*
gate on a green tree, so each is fixed at the root:

1. **A gate must be readable, or it is not a gate.** `cargo fmt --check` prints
   no file names at all; a failed step showed only "exit code 1". The
   formatting steps now run `cargo fmt --all`, then annotate one `::error::`
   per changed file. Annotations with a `title=` and percent-encoded newlines
   are silently dropped on this repository, and oversized messages are dropped
   too — plain short `::error::` lines are the only form that reliably
   survives. This is why the clippy step greps `^(error|warning)`.
2. **A passing script must say so in its exit code.** The three `check_*.ps1`
   scripts printed "all … checks passed" but never called `exit 0`, leaving
   `$LASTEXITCODE` as `$null` for the calling step. In PowerShell
   `$null -ne 0` is *true*, so a green script marked the gate red. The scripts
   now end with an explicit `exit 0`, and the caller normalises a missing exit
   code instead of treating it as failure.
3. **Do not test a command's output when you mean its exit code.** On Windows
   the formatting gate read `if (git diff --quiet)`, which inspects the
   command's (always empty) *output*, so it reported "dirty" unconditionally.
   It now checks `$LASTEXITCODE`, with `core.autocrlf=false` so a CRLF
   checkout cannot masquerade as a formatting change.

Two real defects were found by the newly enabled Windows test gate, both of the
same class — the Winsock/Unix split in timeout reporting:

- `read_tls_step` treated only `WouldBlock` as "no data yet". A `SO_RCVTIMEO`
  expiry is `TimedOut` on Winsock, so on Windows every timed read surfaced as a
  fatal error. Fixed in `crates/aetherlink-server/src/accept.rs`.
- The regression test for the same behaviour asserted `WouldBlock` outright and
  so could only ever pass on Unix (`crates/aetherlink-server/tests/resilience.rs`);
  it now accepts either spelling, which is what the contract actually is.

The lesson generalises: **when a timeout kind is asserted, it is a platform
contract, not an implementation detail.** Grep for `WouldBlock` when porting
socket code, and handle `TimedOut` beside it.

### Verification
All numbers above came from a throwaway workflow run against this branch
(`probe` jobs) that printed `clippy` warnings/errors, the `rustfmt` hunk count,
`dotnet test` totals and each contract script's exit code. The probe jobs were
removed before the final commit.

---

## DEC-024: FFI boundary is panic-safe, and `free` racing a call is deferred

**Date:** 2026-11-25
**Status:** Accepted (supersedes the take/return mechanics of DEC-019)

### Context
Three defects at the host boundary, all invisible in a happy-path test run:

1. **Free during an in-flight call resurrected the handle.** DEC-019 checks a
   client *out* of the map (removes it) for the duration of `up`/`down`/
   `status`. A `free` arriving meanwhile found nothing (C ABI: "invalid
   handle"; JNI `clientFree`: "success" without doing anything), and the
   in-flight call then put the client back with `entry().or_insert()` — which
   inserts precisely because the entry was gone. The host believed the client
   freed; the core kept a live TLS session (and on desktop, routes/DNS) behind
   a handle nobody would ever call again.
2. **A Rust panic crossed `extern "C"`.** Since Rust 1.81 that aborts the
   *host* process: the GUI, the Android app, the .NET server. Any `unwrap`/
   index bug in the core became a crash of a foreign process.
3. **One panic poisoned the global handle mutex**, after which every
   `HANDLES.lock().unwrap()` panicked too — the whole FFI was dead until
   restart.

The server side had a sibling problem: the accept loop ended on *any* error
other than `WouldBlock` (`Err(_) => break`). A single `ECONNABORTED` or an
`EMFILE` under load stopped accepting forever while the process stayed
"running", so systemd's `Restart=on-failure` never fired.

### Decision
- **Slots, not removal** (`crates/aetherlink-ffi/src/handles.rs`). A
  checked-out client leaves a `Busy` slot behind. A concurrent call on the
  same handle gets the new code `Busy` (-12) instead of a misleading
  `InvalidHandle`; a concurrent `free` is *recorded* on the slot (handle is
  invalid from that moment) and returns `Success`; the call holding the client
  tears it down when it checks it in (`down()` for desktop hosts,
  `android_disconnect()` for Android — whichever host freed it). The only
  borrow API is `Lease`; its `Drop` handles the panic path by discarding the
  slot and tearing the client down, so no slot stays `Busy` forever.
- **Every export runs in `ffi_guard`** (`catch_unwind`): a panic becomes
  `InternalError` (or 0 / null for handle- and string-returning functions)
  plus `"{op}: internal error (panic: …)"` in `last_error`. JNI exports
  included. This relies on `panic = "unwind"` in the release profile, which
  the server already requires (see the root `Cargo.toml`).
- **All FFI mutexes are poison-tolerant** (`unwrap_or_else(into_inner)`). The
  table's invariants hold between method calls, so data behind a poisoned
  lock is still valid.
- **Invalid UTF-8 in a C string argument is an error** (`InvalidArgument` /
  0 with "… is not valid UTF-8"), not silently `""`.
- **The accept loop classifies errors** (`classify_accept_error` in
  `crates/aetherlink-server/src/lib.rs`): per-peer errors retry (backing off
  only after a burst of 16), resource exhaustion and unknown errors back off
  exponentially (10 ms → 1 s), only a broken listener (`EBADF`, `ENOTSOCK`,
  `EINVAL`) ends the loop. Then `ServerGuard::is_running()` turns false and
  `failure()` carries the reason; `aether_server_is_running` exposes both,
  and the .NET server host polls it once a second and exits non-zero, so the
  supervisor restarts it. A failed connection-thread spawn is logged and
  paced instead of `let _ =`.
- **Typed TLS keys.** `tls::server_config_with_key` takes the
  `PrivateKeyDer` that `load_cert_key` returns; `Server::bind` no longer
  re-labels PKCS#1 (`BEGIN RSA PRIVATE KEY`) or SEC1 (`BEGIN EC PRIVATE KEY`)
  bodies as PKCS#8, which made rustls reject valid keys at startup.
  `server_config(chain, pkcs8_der)` stays as a PKCS#8 convenience for tests.

### Consequences
- C ABI contract changes, all additive: new code `Busy = -12`; new export
  `aether_server_is_running`; `aether_client_free` on a busy handle returns
  `Success` (deferred) where it used to return `InvalidHandle`. Hosts that
  treat unknown negative codes as generic failure keep working.
- `status` polled while `up` is in flight now reports `Busy` (the old code
  reported `InvalidHandle` in the same window).
- Staged TUN/split configs are dropped when their handle is released (handles
  are never reused, so they only accumulated).
- A panicking call loses its client: the state after a panic is unknown, and
  a tunnel left up without a handle could never be brought down.

### Tests
- `crates/aetherlink-ffi/src/handles.rs` (unit): busy slot, deferred free,
  first-free-wins, discard of a lost slot, idle reads.
- `crates/aetherlink-ffi/src/lib.rs` (unit): panic → `InternalError` + text;
  panic while leasing releases the handle; poisoned table keeps serving;
  `status` during a call is `Busy`; free during a call is honoured on return
  and never resurrects the handle; invalid UTF-8 config is reported.
- `crates/aetherlink-server/tests/accept_errors.rs`: errno classification
  (Linux values), survives `ECONNABORTED`, backs off on `EMFILE` and recovers,
  abort storm backs off after the burst, success resets the streak, a broken
  listener ends the loop with its error.
- `crates/aetherlink-server/tests/bind_serve.rs`: `bind` accepts a SEC1 key
  and completes a real TLS handshake with it; the PEM helper reproduces
  rcgen's PKCS#8 armour. There is no PKCS#1 test: rcgen (ring backend) cannot
  generate RSA keys; a fixed RSA PEM fixture would be needed. *(Closed by
  DEC-025: `bind_accepts_a_pkcs1_rsa_private_key` with a committed fixture.)*

## DEC-025: Dead-peer detection, PSK floor, O(1) replay cache, locked builds

**Date:** 2026-11-26
**Status:** Accepted

### Context
Review follow-ups, each small, each a real gap:

1. **Cargo.lock had drifted from the manifests** (core listed `tracing` and
   `webpki`, crypto/frame/protocol listed `hex`; frame lacked `rand`, protocol
   lacked `bytes`). CI ran without `--locked`, so every runner silently
   rewrote the lock and builds were not reproducible.
2. **No dead-peer detection when idle.** The client sent a keepalive PING
   every 15 s (hard-coded; `keepalive_s` was parsed and ignored), the server
   swallowed it (`Ping => continue`), so a hung server or a blackholed return
   path stayed "up" until a write eventually stalled.
3. **.NET hosts ignored `Busy = -12`** (DEC-024), and the CLI host had no
   `StaleState = -11` recovery at all (only the GUI did).
4. **Any non-empty PSK was accepted**, `"x"` included. The PSK is the only
   secret behind the HMAC token and the HKDF session keys, and a captured
   handshake allows offline guessing.
5. **`NonceCache` was a `Vec`**: O(n) replay scan and `remove(0)` under one
   lock on every accepted handshake (10 000 entries by default),
   `lock().unwrap()` (one panic poisons auth for the whole server), and
   `max_entries = 0` panicked on `remove(0)` of an empty vector.
6. **DEC-024's PKCS#1 key path had no test.**

### Decision
- **Locked builds.** The lock is reconciled with the manifests (no version
  changes, no new packages; `hex` and `webpki` were referenced only by the
  stale entries and are gone). Every `cargo clippy/test/build` step in CI —
  Linux, Windows and the Android clippy — runs with `--locked`.
- **Echo PING.** The server echoes each PING verbatim (unsealed, same body).
  The client accepts PING in `receive_mux`, takes the idle interval from
  `client.keepalive_s` (default 15, `0` rejected at parse time) and, once the
  server has echoed at least one PING, ends the transport when nothing at all
  arrives for `3 × keepalive_s` after a PING ("keepalive timeout"). The
  resilient pump then re-dials as for any transport drop. Plumbing:
  `threads::TlsPumpOptions` (`from_config`) + `spawn_pump_tls_with`; the old
  `spawn_pump_tls(…, pad)` / `spawn_pump_tls_resilient` keep their
  signatures (default keepalive).
- **Shared host policy for result codes.** `dotnet/Shared/CoreRecovery.cs`
  (compiled into the GUI and the CLI via `<Compile Link>`) owns the codes and
  the policy: Busy → bounded retry (5 × 200 ms, the core did nothing), up
  answering StaleState → restore the network (`force_cleanup`) and retry once.
  The GUI retries Busy on `up`/`down` (its StaleState flow in the view model is
  unchanged); the CLI `up` now recovers from StaleState like the GUI. Kotlin
  already handled both upstream.
- **PSK floor: `MIN_PSK_LEN = 16` bytes** (`aetherlink_crypto`), checked where
  client and server configs are parsed. Bytes, not characters — that is what
  HMAC/HKDF consume. The error says "psk too short" and never echoes the value.
- **`NonceCache` = `HashSet` + insertion-ordered `VecDeque`.** `Instant` is
  monotonic and every insert stamps `now`, so expiry and capacity eviction pop
  from the front: O(1) amortised lookup/insert. The lock is taken with
  `PoisonError::into_inner` (every mutation keeps both structures consistent
  before anything can panic); `max_entries` is clamped to ≥ 1. Only nonces
  that passed token verification reach the cache, so capacity eviction cannot
  be driven by an unauthenticated peer.
- **PKCS#1 regression test** with a committed throwaway RSA-2048 identity
  (`crates/aetherlink-server/tests/fixtures/`, narrow `.gitignore` exception,
  README states it is not a secret).

### Consequences
- Configs with a PSK under 16 bytes now fail to load (server: no start;
  client: `aether_client_create` fails with "psk too short"). The Windows GUI
  (`EndpointRules.MinPskBytes`) and the Android form
  (`ConfigCodec.MIN_PSK_BYTES` → `PSK_TOO_SHORT`) check the same 16-byte
  floor before calling native, so the user sees it in the form and nothing
  connects. The shipped examples (22 bytes) and
  `openssl rand -base64 32` (44 bytes) pass.
- Protocol compatibility both ways: an old client logs the server's echo as a
  dropped frame and carries on; a new client never times out a server that
  has not echoed (old servers are treated exactly as before).
- A Cargo.lock that drifts again fails CI instead of being rewritten.

### Tests
- Lock: reconciled by inspection (no cargo in the authoring sandbox); the
  `--locked` gates accept it (CI green on PR #22).
- `crates/aetherlink-server/tests/e2e_tunnel.rs`: zero-length and 16-byte
  PINGs are echoed verbatim and the session keeps working.
- `crates/aetherlink-client/tests/pump.rs`: a PING echo is accepted without
  touching the TUN.
- `crates/aetherlink-client/tests/pump_tls.rs`: an echoing server that goes
  silent is dropped with "keepalive timeout"; a server that never echoes is
  kept, and the configured interval (not 15 s) paces the PINGs.
- `crates/aetherlink-client/src/threads.rs` (unit): liveness rules (no echo →
  never dead, clock not restarted by later PINGs, any byte clears it) and
  `TlsPumpOptions::from_config`.
- PSK: `server_fallback_relay.rs` (15 bytes rejected without echo, 16 accepted)
  and `client/tests/config_schema.rs` (same, plus UTF-8 counted in bytes);
  short-PSK fixtures across the client/server/FFI tests were lengthened.
- `crates/aetherlink-crypto/src/auth.rs` (unit): capacity evicts only the
  oldest, zero cap clamped, expiry purges set and queue, poisoned lock keeps
  replay protection; the existing replay/expiry tests are unchanged.
- `crates/aetherlink-server/tests/bind_serve.rs`: `bind` accepts a PKCS#1 RSA
  key and completes a real TLS handshake with it.
- `dotnet/AetherLink.Gui.Tests/CoreRecoveryTests.cs`: code values, up policy,
  bounded Busy retry, StaleState cleanup + single retry, failed cleanup.

## DEC-026: Connect before touching the system; heal DNS and resolve once

**Date:** 2026-12-02
**Status:** Accepted

### Context
Windows `up` had two problems that made a failed connect expensive and a stale
DNS wedge permanent:

1. **Mutations before proof.** `up` resolved, snapshotted, created the TUN,
   pinned the route, switched the default and forced DNS *before* the TLS/AUTH
   handshake. A wrong PSK or a dead server therefore rewrote the machine and
   then rolled it back, and the user waited for the whole sequence to fail.
2. **Resolve after a dead tunnel.** When a teardown died before consuming its
   state file, the physical adapter kept `10.255.0.1`. `cleanup` could no
   longer resolve the server name (its system DNS went into the dead TUN), so
   the documented "run cleanup first" recovery itself failed.
3. **IPv6 could win the dial** while `block_ipv6` cut the transport, and
   `attach_transport` re-resolved the name even though `up` had just pinned one
   exact address.

### Decision
- **Connect first, mutate second.** `Client::up_full` now:
  `prepare_connect` (state check + stale-DNS heal + one resolve) →
  `connect_any` (TCP/TLS/AUTH to a real address) → `up_with_server` (snapshot
  and mutations, pinned to the winning address) → `attach_connected` (pump).
  A connect failure returns before any mutation, so T_fail is the network
  round-trip and the system is untouched. The transport is dropped if a
  mutation or the pump attach fails.
- **IPv4 only.** `resolve_server` filters the DNS answer to IPv4 and reports
  `no IPv4 server address (IPv6-only is not supported)`. IPv6 pin routes are
  not implemented, and `block_ipv6` would cut an IPv6 transport.
- **One shared connect budget.** `connect_any` gets `CONNECT_ANY_BUDGET`
  (15 s) for all addresses; each gets `min(CONNECT_TIMEOUT, remaining)` and the
  loop stops under one second left. A refused `protect()`, a TLS failure and an
  AUTH rejection are final; only a TCP `PlatformError` moves to the next
  address. It returns the address that actually won.
- **Heal before resolve, without a snapshot.** `Platform::dns_servers()` reads
  DNS only (desktop: one `ipconfig /all`); `heal_stale_dns` uses it and resets
  to DHCP when `10.255.0.1` is present. `route print` is no longer part of the
  heal path, so it cannot look like an up-time snapshot.
- **`attach_transport` stops resolving.** `Client` records
  `selected_server_addr` from `up`/`up_full`; `attach_transport` dials it with
  `connect_to` and shares `attach_connected` with `up_full`. No selected
  address means `up first`. The doc comment marks `up_full` as the main path;
  no `#[deprecated]` (the tests call it and `-D warnings` would fail).
- **Deadlock/lock invariant unchanged.** `prepare_connect` holds
  `RECONFIGURE` through the state check, heal and resolve, then releases it
  before any network connect (DEC-019). `up_with_server` re-checks the state
  file under the same mutex, so a stale state that appears during connect is
  still reported as `StaleState`.

### Why it is safe
- The TCP connection is established over the physical default before any
  mutation; the pin `/32` is installed on exactly that address before
  `default_via_tun`, so the live socket keeps bypassing the TUN.
- A snapshot taken after connect is still pre-mutation: an open TCP socket adds
  no route and changes no DNS.
- The pump starts only after `force_dns`, as before, so DNS_NO_LEAK is
  unchanged. A debug-only log fires if more than 10 s pass between connect and
  pump start; it never fails a working connect.

### Consequences
- A wrong PSK or unreachable server now fails in roughly one TCP+TLS+AUTH
  round-trip with no adapter, firewall rule, route or DNS change.
- A leftover `10.255.0.1` no longer wedges `up` or `cleanup`; the name
  resolves after the adapter is healed.
- `N` dead A records cost at most 15 s, not `N × 10 s`.
- Wire protocol, crypto, GAC, DNS_NO_LEAK, journal-before-mutation and FFI
  lock invariants are untouched.

### Tests
- `crates/aetherlink-client/tests/connect_first.rs`: connect failure leaves the
  system untouched; the connector receives the resolved address and the pin
  uses the winner (before the default switch); stale state is reported before
  network I/O; resolve runs once; stale DNS is healed before resolve without a
  snapshot; IPv6-only is rejected before mutations; a post-connect platform
  failure drops the transport and rolls back.
- `crates/aetherlink-client/tests/connect.rs`: `connect_to` uses the given
  address without DNS; `connect_any` returns the winning address.
- `crates/aetherlink-client/tests/client_tunnel.rs`: attaching without `up`
  returns `up first` without a network call.
- `crates/aetherlink-client/tests/cleanup_android.rs`: the desktop heal path
  reads `dns_servers` and never `snapshot`.

### Fast bring-up revisions (P3–P8)

The same plan revised the remaining hot path; each item is a separate commit
with the same gates:

- **P3 — no `netsh` DNS validation.** `dns_set_args` ends with `validate=no`
  (a forced `10.255.0.1` is not answering yet). `restore_dns_on` builds the
  `add` branch with an explicit `dns_add_args(iface, dns, index)` instead of
  mutating the `set` vector (the old `remove(5)` index was fragile).
  `dns_dhcp_args` is unchanged.
- **P4 — firewall rule by name.** The IPv6 block/unblock look the owned rule
  up with `Get-NetFirewallRule -Name 'AetherLink-Block-IPv6' -PolicyStore
  PersistentStore` instead of scanning every rule with `Where-Object`; unblock
  first calls `Get-NetFirewallProfile` so it never reports success while the
  firewall service is unreachable. Both PowerShell calls use `-NoLogo`.
- **P5 — single-pass snapshot.** `snapshot` runs one `route print` and one
  `ipconfig /all`; DNS and the default adapter name come from that same text
  via the new pure `iface_name_in`. `capture_default_iface` stays only as the
  `default_iface()` fallback when no snapshot exists.
- **P6 — short bring-up backoff.** Newborn Wintun adapters register
  asynchronously; `BRINGUP_ATTEMPTS = 10` with `bringup_backoff(attempt)` of
  `50, 100, 200, 400, 800, 1000…` ms replaces the fixed 10 × 500 ms sleeps in
  the friendly-name sync and the `netsh` enable/metric/address loops. The nine
  gaps still sum to 5.55 s, but the common case returns in tens of ms, and no
  sleep runs after the last attempt.
- **P7a — overlap connect with setup.** `UpHooks { abort, pin_ip,
  before_default }`, `up_with_server_hooked` and `bring_up_concurrent` run
  `connect_any` on an `aether-connect` helper thread while the platform
  snapshots, blocks IPv6, creates the TUN and installs direct rules. The pin
  step waits for the winner, still before `default_via_tun`; the helper thread
  is always joined, so a failed setup leaves no socket behind.
- **P7b — async IPv6 block.** Measured locally (read-only, before any live L3
  run): the block script's fixed cost (`powershell.exe -NoProfile
  -NonInteractive -NoLogo` + `Get-NetFirewallProfile -PolicyStore ActiveStore`)
  is **807–913 ms** over five runs, above the ~500 ms threshold. `up` now
  spawns the firewall child right after journalling `Ipv6Block`
  (`block_ipv6_begin`), brings up the TUN and the pin/direct routes while it
  runs, and joins it (`block_ipv6_wait`) before `default_via_tun`. A failed
  join is a full rollback; `failed()` joins a still-running child before
  replaying `Ipv6Block`, so PowerShell can never create the rule after the
  unblock; `RealPlatform::drop` kills a child left by a panic. The live L3
  confirmation (`timing: ipv6_block` vs `timing: ipv6_wait`) is `PENDING`.
- **P8a — stable adapter GUID.** `AETHER_ADAPTER_GUID =
  0x07d1_ebc5_ab49_47f2_97b5_3558_c980_3b31` (UUIDv4, generated once). Windows
  keys the network profile by adapter GUID, so a random GUID per `up` piled up
  "Network 2, 3, …" profiles. Creation retries three times with
  `bringup_backoff` (the previous device may still be deleting) and then falls
  back to a random GUID with a log instead of failing the connect.
- **P8b — opt-in adapter reuse.** `full_tunnel.reuse_adapter` (default
  `false`, file-only: no GUI toggle) keeps the adapter between sessions.
  Because Wintun removes an adapter when the creating handle closes, the
  platform *parks* the handle (`TunInterface::park` → `ReusableAdapter`) and
  the next `tun_up` resumes a session on it, skipping create and friendly-name
  sync; addresses/metric persist (`netsh` defaults to `store=persistent`).
  Without the flag the adapter is deleted as before. A new FFI export
  `aether_adapter_remove(name)` and the CLI `remove-adapter` subcommand remove
  it idempotently; `deploy/windows/uninstall.ps1` calls it before deleting the
  binaries and only falls back to `pnputil /remove-device` when the exe is
  already gone. `up_full` and the wire protocol are unchanged.

---

## DEC-027: The static fallback is a real site, not one canned page

**Date:** 2026-12-09
**Status:** Accepted (extends DEC-012)

### Context
The G2 fallback was one hardcoded answer: `200 OK` + `Content-Type: text/html`
+ the bytes of `local_static_root/index.html`, whatever was requested. That is
visible from the outside in three independent ways:

- **Probing shape.** `/robots.txt`, `/sitemap.xml`, `/favicon.ico` and any
  random path all returned the same HTML page with `200`. A host that answers
  `200 text/html` to `/favicon.ico` is not a real site, which is precisely the
  signal DEC-012 says must not exist.
- **Indexing shape.** A one-page decoy with no `robots.txt`, no `sitemap.xml`
  and no canonical links cannot be indexed as a site, and every missing URL
  becomes duplicate content (soft 404). Operators asked for a decoy that
  survives a "does this look like a real business site" check, including the
  search-engine one.
- **Protocol shape.** No `Date` header, no validators, no `HEAD` handling,
  `POST` answered as `GET`, and `Connection: close` on every single request —
  none of that matches a static host, all of it is trivially fingerprintable.

### Decision
- The fallback is a **small static HTTP/1.1 origin** (`static_site.rs`):
  request parsing, path → file resolution, MIME by extension, real `404`/`403`/
  `405`/`431`, `HEAD`, request-body draining (fixed-length and chunked), and
  keep-alive with an idle timeout.
- **Traversal is closed by construction**: `..` is denied, control bytes are
  rejected, and every candidate must `canonicalize()` inside the root, so a
  symlink cannot turn the decoy into a file-disclosure endpoint.
- **Error pages are pages of the site** (`four-oh-four.html`), rendered without
  a stack trace and without any tunnel/proxy/VPN marker; `X-Robots-Tag:
  noindex` on every error response.
- **`/services` → `services.html`** (nginx's `$uri.html` convention) so the
  pages can be linked extensionless without the files drifting out of sync.
  `/404` deliberately does **not** exist: the 404 template is a template, not
  an indexable duplicate of every error response.
- **Per-page metadata** is injected by the server without editing files:
  `index.html`'s own `<title>`/description are removed from the in-memory
  template and put back at the same offset, so the home page is byte-identical
  to the file while the error page does not inherit its description. A page
  with no metadata of its own is streamed verbatim from disk.
- **Optional knobs** stay inert by default: `canonical_host` and
  `canonical_links` (`false`) exist for operators who want the decoy tied to a
  fixed name; the shipped pages carry their own canonical links.
- `Server: nginx/1.24.0` is sent. Announcing nothing is itself a rarity among
  static hosts, and the value carries no version of ours.

### Non-goals (explicitly out of scope)
- HTTP/2 on the fallback: the server offers `http/1.1` only (DEC-007
  amendment), and `h2` framing would be a much larger surface for a decoy.
- gzip/brotli, ranges, directory listings, `If-Range`, `Vary`, dynamic
  content, forms, reverse proxying. Files under the root and nothing else
  (`No-Proxy-Surface`).
- Cache headers beyond validators (`Cache-Control`): the pages are tiny and a
  short `keepalive_timeout` is deliberate (one thread per connection).

### Consequences
- The unauthenticated surface grew from ~3 KB of one page to a router plus a
  multi-page site. It is reachable only after AUTH fails, holds no secrets, and
  its failure modes are "a file is missing" (404) or "the peer is hostile"
  (close) — both already bounded by the connection cap (`DEC-015`).
- Tests: `server/tests/static_site_http.rs` drives the shipped site over TLS
  (pages, assets, 404, `HEAD`, `405`, `304`, keep-alive, traversal; see the
  2026-12-09 amendment below for the preface byte);
  `scripts/check_static_site.py` checks content invariants (dead links,
  sitemap ↔ pages, duplicate titles, banned words) without a Rust build.
- Deploy installs the whole `deploy/linux/fallback/` tree and refreshes it on
  every run: an outdated decoy page is exactly what a prober notices.

### Amendment (2026-12-09): the bytes the AUTH gate eats

Implementation note found by the new tests, worth writing down because it is
easy to reintroduce: `session::handshake_server` must read from the wire before
it can decide anything, and everything it reads belongs to the peer's request.

* A browser sends `GET`. The gate reads one byte looking for the preface, so
  the router used to receive `ET / HTTP/1.1` and answered `405` to every
  browser and crawler.
* A peer whose request happens to look like an AUTH frame makes the gate read
  the 24-byte header and the 64-byte body as well — 89 bytes that are the head
  of *its* request.

`handshake_server_with_preface(stream, psk, cache, &mut consumed)` reports every
byte the exchange read into the caller's buffer, filled as it reads, so the
bytes survive the failure path. `accept::serve_connection` passes them to
`Site::serve(stream, consumed)`, which seeds the request buffer with them.

Nothing about AUTH changed: the handshake reads the same bytes in the same
order, proposes the same keys, and a wrong preface/token still fails. A
hostile or truncated AUTH still closes the connection without a page. The
pre-existing `handshake_server()` keeps its signature (tunnel call sites
untouched) and simply discards the buffer, so a tunnel peer's first frame,
which rustls keeps in its own read buffer, is read by `tunnel_loop` exactly as
before. `server/tests/{static_site_http,bind_serve,accept_loop}.rs` drive the
plain browser shape (TLS + `GET`, no AUTH) and the AUTH-shaped probe, so a
refactor cannot drop the replay silently.

---

## DEC-028: The client delivers downloads like a TCP sender and tells the server how much to send

**Date:** 2026-12-22
**Status:** Accepted

### Context
The pump ends the app's TCP connection itself, so only the pump can hold bytes
back or repeat them. Uploads got that with LIVE_ISSUES §0m, downloads did not:
`receive_mux` wrote every payload into the TUN at once, whatever room the app's
window had, never looked at the app's ACKs and never repeated a segment. As soon
as an app read slower than the tunnel delivered, its socket buffer overflowed,
the operating system dropped the excess, and the connection hung for good. A
model of that code at 20 Mbit/s lost a download after a pause of one second. A
refused TUN write left the same hole.

### Alternatives Considered
1. **Block the pump until the app reads** — one slow app would stop every flow.
2. **Pause and resume a stream** — the first version of this decision. After a
   resume the server sends without a limit until the next pause reaches it, so
   several slow apps at once overran their queues: at 300 Mbit/s and 25 ms one
   way, four or five of ten slow downloads were reset.
3. **Credits for every stream from the start (HTTP/2 style)** — a download whose
   app keeps up would then depend on the round trip and on a free uplink.
4. **A complete user-space TCP stack for the app side** — replaces the half that
   works (handshake, upload window) for the sake of the missing one.

### Decision
- **A sender per flow** (`client/src/downlink.rs`): keeps the bytes the app has
  not confirmed and stays inside the app's window. It repeats a segment after a
  timeout, three duplicate ACKs or a refused TUN write, probes a closed window,
  and counts the FIN as part of the stream. It outlives the flow: the stream id
  is free as soon as the server is done, while the app is still reading.
- **The pump thread stays awake while an ACK is due.** With the window full, the
  next bytes wait for the app's ACK, and an idle round that slept its 1 ms would
  give the app one window per sleep: a model with the timing of Windows fell
  from 800 to 180 Mbit/s. For up to 1 ms after a write the thread looks at the
  TUN again instead of sleeping.
- **The app's window is not scaled**, so at most 64 KiB are on their way. For an
  app on this machine that is no limit. A phone behind the Wi-Fi hotspot gets
  64 KiB per round trip, about 50 Mbit/s at 10 ms. More would overflow the queue
  of a slow radio, and without SACK every lost segment costs a round trip: in a
  model 256 KiB instead of 64 cut a download from 72 to 6 Mbit/s.
- **Bounded queues.** Every 50 ms the client looks at how far each app is behind:
  the shortest its queue has been since the last look, so a burst that the app
  took in at once does not count. An app may be behind by an eighth of what is
  left of 16 MiB, at least by 64 KiB. Beyond that the stream gets a limit:
  WINDOW_UPDATE carries how many of its bytes the server may send in all, which
  is what the app has confirmed plus that share. The server's worker reads no
  more than that from the target, whose TCP then slows down. The limit moves
  ahead as the app reads. An app that has read everything while its server is
  close to the limit is waiting for the limit, so the share doubles until it is
  no longer in the way.
- **Mixed versions keep working.** A server without this decision ends the
  session on WINDOW_UPDATE. Hence the server sets the flag `DATA_FLOW_CONTROL` in
  its DATA frames, and the client sends WINDOW_UPDATE only after it has seen it.
  Older clients do not look at the flags. No new frame type, `PROTOCOL_VERSION`
  stays 2.
- **A cap on all queues together.** Beyond it the flow with the longest one is
  reset, so its app sees an error, not a hang. With an older server it is 48 MiB,
  and one slow download is enough to get there. With a server that obeys it is
  128 MiB: that leaves room for what is on its way until the server hears of its
  limits, up to 95 MiB with a hundred slow downloads at 1 Gbit/s and 75 ms one way.

### Consequences
- One slow app costs the client at most its queue, not the other flows.
- An app that leaves ten repeats unanswered (a bit over a minute) is reset on
  both sides.
- WINDOW_UPDATE travels unsealed inside TLS, like PING and RST.
- Tests: `client/src/downlink.rs` (sender and limits),
  `client/tests/client_downlink.rs`, `server/tests/e2e_tunnel.rs` (the server
  stops exactly at the limit), and `ffi/tests/client_server.rs`, where the real
  client meets the real server.

---

## DEC-029: A full stream table gives up the UDP flow that was silent the longest

**Date:** 2026-12-22
**Status:** Accepted

### Context
A UDP flow has no end, and every DNS query is one. The client forgets a flow
after 300 s without a datagram, but it never told the server. There the flows
piled up until all 4096 places of the session were taken, and from then on the
server refused every OPEN, TCP included. PING was still echoed, so the client
did not reconnect either: the tunnel looked healthy and opened nothing new.

### Decision
- The client sends RST for a UDP flow it forgets. Older servers accept it.
- On both sides an OPEN that finds the table full takes the place of the UDP
  flow that has been silent the longest (`MuxManager::make_room`). On the server
  this also covers older clients, which send no RST. TCP streams are never
  given up: they end by themselves.
- **No idle timeout on the server.** On Linux and Android the client's clock
  stands still while the machine sleeps. After a long sleep it would keep using
  flows the server had timed out, and their datagrams would vanish. A full table
  is the only reason to drop one.

### Consequences
- A client with more than 4096 UDP flows in use at the same time loses the
  quietest ones. It used to lose every new connection.
- Tests: `mux/tests/udp_dns.rs`, `client/tests/client_downlink.rs`,
  `server/tests/e2e_tunnel.rs`, and 5000 DNS queries followed by a TCP
  connection in `ffi/tests/client_server.rs`.

---

## DEC-030: Optional RU split-egress cascade

**Date:** 2026-12-28

**Status:** Accepted for the local implementation and two-server E2E; live
two-VPS verification remains **PENDING**. Supersedes the proposed draft in
commit `8b1fab4`.

### Contract

Without `server.cascade`, existing direct server egress is unchanged: no
outbound B connection, no TUN and no host route change. With split mode, the
client talks to A only. A routes recognised RU flows directly from A and all
remaining flows via one authenticated AetherLink server B. B runs as an
ordinary direct server with its own certificate and PSK and must not have a
`cascade` block. A lost B session MUST NOT fall back to direct for B-assigned
flows; existing RU flows continue. The client `ru` bypass preset and
`action: direct` rules must be off: they bypass A on the device, not choose
the A/B exit.

Classification is fixed once per TCP stream / UDP flow at OPEN. Explicit
operator overrides apply first (`upstream_*` beats `direct_*`), then
TTL-bound DNS observations from the same authenticated client session, then
the shared Russian IPv4 allocation snapshot. Any IP observed with both RU and
non-RU names goes to B; expired observations fall back to the IP snapshot.
Unknown IPv6 and unknown non-RU IPv4 go to B. A shared IP, DoH/DoT, ECH or
geo-dependent DNS prevents a universal guarantee for all RU websites; exact
per-domain routing would require additional per-flow metadata and its own
protocol/compatibility decision. In split mode virtual DNS
(`10.255.0.1:53`) is forwarded via B, including RU names; DNS egress is B,
not A. A still enforces its blocklist on DNS QNAMEs and OPEN targets before
forwarding.

**Product acceptance (2026-12-28):** the owner explicitly accepts this
best-effort RU-IP plus observed-DNS classification, including the shared-IP,
DoH/DoT and geolocation limitations above. Exact per-domain routing is **not**
a release requirement for this cascade; it would be a separate feature if
requested later. This acceptance does not replace the pending two-VPS live
verification or the existing fail-closed requirements.

### Implementation (2026-12-28)

- `aetherlink-server::cascade::CascadeSession` owns one per-client-session
  classifier (`RoutePolicy` + `DnsCorrelation`) and lazily spawns one
  `cascade-B` worker per incoming authenticated session. The worker owns the
  independent TLS+AUTH connection and `CascadeMux`; it never touches a TUN or
  host routes. `Server::bind` now accepts a validated `cascade` block.
- Frames are decrypted on A, re-encrypted on B and the reverse; raw ciphertext
  is never forwarded. `CascadeMux` maps inbound `(id, generation)` to B's
  independently allocated id/generation and uses each session's own keys,
  sequence numbers and anti-replay windows. OPEN, TCP DATA, UDP datagrams,
  replies, FIN (empty DATA), RST and WINDOW_UPDATE are translated. Late or
  stale B replies are dropped before reaching a new incarnation.
- Command and event queues are bounded (`256` each). The inbound loop only
  uses `try_send` toward B and drains verified events non-blockingly; on a
  full/disconnected queue the B session is dropped and only its bound flows
  are closed (TCP gets an empty-DATA FIN, UDP is forgotten). New B flows
  during backoff are refused, never sent direct. Reconnect backoff is
  exponential `200 ms … 5 s`. B's connect has a 10 s overall budget, DNS
  resolution runs under a deadline, and AUTH has a separate 5 s budget so a
  wrong PSK against the real static-fallback server closes promptly.
- A's egress policy is checked before forwarding a literal IP to B; domain
  targets are resolved and checked on A's B worker before OPEN is sent.
  B independently applies its own egress policy to the address it actually
  dials (including DNS rebinding), so both servers must keep egress enabled.
  A DNS observation is recorded only after B's TLS+AEAD reply was verified
  and parsed with matching flow id+generation, txid, QNAME/QTYPE, A/CNAME
  chain and TTL. Malformed, truncated, NXDOMAIN, unrelated-address and
  expired replies never classify; pending overflow invalidates the session
  classifier to B.

### Verification and limitations

- Local two-server E2E: `server/tests/cascade_e2e.rs` (17 tests) covers
  RU→A and non-RU→B, TCP/UDP/DNS, multiple clients with the same id, large
  transfers, FIN/RST, recycled id/generation, B offline/recovery, B
  disconnect, wrong PSK/CA, private-egress denial on A and B, blocked DNS,
  slow-B handshake with queue overflow, WINDOW_UPDATE translation, and the
  real `Server::bind` config path.
- Unit/integration: `route_policy.rs` (12), `cascade_dns.rs` (9),
  `cascade_config.rs` (6), `cascade_mux.rs` (2), `upstream_connect.rs` (4).
  `cargo fmt --all --check` and workspace clippy with `-D warnings` pass.
- On the authoring Windows machine the full workspace test gate without any
  `--skip` now passes: `cargo test --locked --workspace --no-fail-fast` —
  **633 passed, 0 failed**. The two pre-existing baseline defects were fixed:
  `connect_protected` now verifies nonblocking TCP completion instead of
  trusting `socket2::connect_timeout`'s false success on Windows, and the
  infinite-download E2E raw client is now full duplex (reader thread drains
  old download frames while uploads are written) with a bounded 20 s wait.
  GitHub Actions run
  [`52317042984`](https://github.com/zuznpsecko-cell/AetherLink/actions/runs/52317042984)
  on `cd06a53` is **success**: Linux Rust 631 passed, Windows Rust 633 passed,
  full Android job with JDK 21 (3 ABI `.so`, Kotlin L1/Robolectric, debug APK)
  and contracts/audit all green.
  Live two-VPS capture of egress A/B and B-failure fail-closed is **PENDING**.
- Loopback DNS observations are kept as a path hint for local E2E; they do
  not bypass egress policy, which still refuses private/metadata targets
  unless explicitly allowed by the operator.
