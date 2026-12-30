# AetherLink

VPN with userspace netstack. Single Rust core + thin FFI hosts (.NET/Android).

## Platform support

| Component | Windows | Linux | Android |
|-----------|---------|-------|---------|
| Server (`AetherLink.Server`) | ✅ runs | ✅ runs (systemd, `docs/DEPLOY_UBUNTU.md`) | — |
| Desktop client (CLI + GUI) | ✅ runs (Wintun, live-tested against a VPS) | ✅ runs (TUN via `/dev/net/tun`, rollback, WiFi-hotspot share) | — |
| Android client | — | — | 🔄 core + Kotlin host wired end to end, CI-built APK; not yet run on a device |

## Run (server + client)

Windows (client elevated): `.\scripts\run_server_windows.ps1`, `.\scripts\run_client_windows.ps1`

Ubuntu: `./scripts/run_server_ubuntu.sh` runs the server, and
`sudo ./scripts/run_client_ubuntu.sh` runs the CLI client (TUN + routing +
optional WiFi hotspot). The GUI: `sudo ./scripts/run_gui_ubuntu.sh`.

The server reads its TLS key as PKCS#8 (`BEGIN PRIVATE KEY`), PKCS#1
(`BEGIN RSA PRIVATE KEY`) or SEC1 (`BEGIN EC PRIVATE KEY`). If the listener
dies, the host exits with code 1 so systemd restarts it (DEC-024).

## Optional RU split-egress cascade (A → B)

Without `server.cascade` the server keeps the original direct-only behaviour.
With it, clients still connect **only to server A**; A sends classified RU
flows out from A and sends everything else over an independent TLS+AUTH
AetherLink session to server B, which is an ordinary direct server (no
`cascade` block, its own PSK and certificate). A does not create a TUN or
change host routes for A→B. The A→B session is lazy, one per authenticated
client session, with bounded queues/backoff and no raw-ciphertext forwarding.
B can be addressed by public IP alone if its TLS certificate has that IP in
SAN; a separate DNS name for B is not required.

```yaml
# A: existing server fields plus:
server:
  cascade:
    mode: ru_direct_other_upstream
    upstream:
      server_addr: "b.example.com:443"
      outer_sni: "b.example.com"
      psk: "<separate A-B secret, >=16 bytes, not the client PSK>"
      # ca_pem: "<inline PEM trust anchor>"  # optional; system roots otherwise
    # upstream_* outrank direct_* and the RU preset:
    direct_cidrs: []
    upstream_cidrs: []
    direct_domains: []
    upstream_domains: []
```

See `configs/server.example.yaml` and `docs/DEPLOY_UBUNTU.md` for operator
notes and the `deploy/linux/install-cascade.sh` curl bootstrap: run it with
`b` on B, copy its one-line secret handoff, then run it with `a` on A and paste
at the hidden prompt. For DNS SNI, either VPS can optionally use Let's Encrypt
via a hidden Cloudflare DNS API token; IP-only setup remains self-signed.
It clones and installs locally; neither installer connects over SSH.
In split mode A's blocklist is
applied before path selection and virtual DNS (`10.255.0.1:53`) is forwarded through B (including RU names), so
DNS egress is B, not A. The client must keep full tunnel/DNS as usual, point
only at A, and **disable `routing.presets: [ru]` and `action: direct` rules**:
those bypass A on the device and are a different feature.

Classification is per OPEN and never changes for a live flow: explicit
overrides, then verified TTL-bound DNS observations of that client session
(`.ru`/`.su`/`.рф`/etc. and the RU IP snapshot), with unknown IPv4 falling back
to the snapshot and unknown IPv6 to B. A shared IP observed with both RU and
non-RU names goes to B. DoH/DoT, ECH and shared CDN IPs mean this is **not a
guarantee for all RU websites**; exact per-domain routing would need a
separate protocol/metadata design. Egress policy remains mandatory on A and
B (private/metadata targets are refused). If B is down, slow or rejects the
credentials, only flows assigned to B are closed — they are never sent direct
through A; RU flows keep working and new B flows retry after bounded backoff.
Local two-server E2E is green; live two-VPS verification is **PENDING**.

## GUI client (Windows + Linux, Avalonia)

Tray icon + main window (status/egress IP, endpoint profiles, routing rules,
logs). Thin host like the console client: same `aetherlink_core` library
via FFI, no protocol code in C#. Requires admin/root at startup (TUN).
On Linux the Hotspot tab shares the tunnelled traffic over WiFi.

```powershell
.\scripts\run_gui_windows.ps1   # build + stage to dist/win-gui, then run AetherLink.Gui.exe
```

```bash
sudo ./scripts/run_gui_ubuntu.sh   # build + stage to dist/ubuntu-gui, then run the GUI
```

The Server tab keeps named endpoint profiles (name, address, SNI, PSK) with
Add / Duplicate / Delete. MTU, DNS mode and routing rules are shared; the tunnel is always
full-tunnel in v1.5 (no GUI toggle — the core rejects
`full_tunnel.enabled=false`). Selecting another profile while connected reconnects (`Down → Up`);
there is no automatic failover.

Config: `client.local.yaml` next to the exe (edited in the Server tab,
validated by the core on connect). The active profile is mirrored into the
legacy `server_addr`/`outer_sni`/`psk`, so core and CLI still read one server;
old single-server configs migrate to a `default` profile. Logs:
`logs/gui-<date>.log`. Details: `docs/WINDOWS_GUI.md`, decision DEC-013.

## Android client

**Status: wired end to end, not yet run on a device.** The core plans the
Android interface and split tunneling, connects with the socket
`VpnService.protect()`-ed through a JNI callback, and pumps the detached
`establish()` fd. The app has two screens: server settings + Connect/status,
and an app picker (empty list = every app bypasses the tunnel, checked apps =
allowlist). Connection settings are kept as named profiles (add, rename,
delete, import from a `.aether` file as a new profile, export), mirroring the
desktop GUI (DEC-013); the app selection is shared across profiles. The VPN
runs as a foreground service; a dead pump tears the
tunnel down instead of black-holing traffic. A 1×1 home-screen widget is a
single power button, grey while the tunnel is down and green while it is up,
that toggles the connection with the last selected profile; if the VPN consent
is still missing (or the settings do not validate), the widget opens the app
with a pending Connect instead. Thin host: no crypto or frame parsing in
Kotlin.

```powershell
.\scripts\build_android.ps1        # cargo-ndk for 3 ABIs + assembleDebug
.\scripts\check_android_build.ps1  # wrapper, ABI payload, JNI symbols
```

Requires Rust Android targets, `cargo-ndk`, Android SDK/NDK and JDK 17-23
(tested on 21). `libaetherlink_ffi.so` is staged as `libaetherlink_core.so`;
`.so` files are built, never committed. Details: `docs/ANDROID.md`,
plan: `PLAN_ANDROID.md`.

## Protocol

Frame header is 24 bytes; the wire layout is pinned by `protocol/tests/golden.rs`
and owned by `protocol/src/lib.rs`:

```text
 0  length (24-bit)      5  stream id (u16)
 3  frame type           7  sequence  (u32)
 4  flags               11  generation(u32)   <- protocol v2
                        15  reserved  (9 random bytes, ignored on read)
```

The AEAD nonce is derived, never transmitted:
`id(u16) || generation(u32) || seq(u32) || type(u8) || 0`.

The header itself is the AEAD **associated data** (`codec::header_aad`):
`length(3) || type(1) || flags(1) || id(2) || seq(4) || generation(4)`.
Editing any of those fields in flight fails authentication, so a frame cannot
be re-routed to another stream or replayed under a different incarnation. The
9 random tail bytes are excluded on purpose — they carry no meaning. Rationale:
DEC-016 (this makes v2 builds from before that commit wire-incompatible; ship
client and server together).

**Why `generation` matters:** stream ids are recycled (a session outlives the
16-bit id space), and v1 derived the nonce from `(id, seq, type)` alone while
OPEN always used `seq = 0`. Repeating a ChaCha20-Poly1305 nonce leaks the
keystream and makes tags forgeable, so v2 advances a per-id monotonic
generation on every re-incarnation. `PROTOCOL_VERSION` is `2`; a v1 peer is
refused at the preface byte rather than failing frame authentication. Client
and server must be updated together. Rationale: DEC-014 in `docs/DECISIONS.md`.

Because the generation rides in every header, the receiver can also tell a
**retransmitted OPEN** (same generation — the ACK was lost) from a **recycled
id** (new generation). Only the latter resets the flow: the former is ignored,
so a duplicate OPEN no longer restarts a live stream, its replay window or its
relay. Rationale: DEC-020 in `docs/DECISIONS.md`.

## FFI contract (for host authors)

Hosts (.NET, Kotlin) talk to `aetherlink_core` through a C ABI
(`crates/aetherlink-ffi/src/lib.rs`) and JNI (`jni.rs`). Rules (DEC-024):

- Every export is wrapped in a panic guard: a Rust panic returns
  `InternalError` (-8) with the message in `aether_last_error`, it never
  unwinds into the host.
- Return codes: `0` Success, `-1` InvalidHandle, `-2` InvalidConfig,
  `-3` AlreadyRunning, `-4` NotRunning, `-5` NetworkError, `-6` DnsError,
  `-7` AuthError, `-8` InternalError, `-9` InvalidArgument,
  `-10` PermissionDenied, `-11` StaleState (leftover state file: call
  `aether_client_force_cleanup`, retry once), `-12` Busy (another call on the
  same handle is in flight; the handle is valid, retry later).
- `aether_client_free` during an in-flight call is deferred: the handle is
  invalid at once, the running call tears the client down when it returns,
  and `free` still returns Success.
- `aether_server_is_running` returns `1` while serving and `0` once the
  listener has died (reason in `aether_last_error`); hosts poll it and exit
  non-zero.

## Known limitations

- **TLS fingerprint is rustls defaults.** Phase T (golden TLS profile,
  DEC-012) is not done. ALPN: the client offers `h2,http/1.1`, the server only
  `http/1.1` (DEC-007 amendment).
- **The fallback is HTTP/1.1 only** (no `h2`, no gzip): a small static origin
  with real statuses, validators and keep-alive (DEC-027, `docs/FALLBACK_SITE.md`).

- **IPv4 only.** IPv6 targets are parsed but dropped: dial targets are built as
  `"{addr}:{port}"`, which is not a valid IPv6 literal. On Windows the client
  installs an outbound IPv6 firewall block while up; all Windows Firewall
  profiles must be enabled and local rules allowed. Changes to firewall policy
  while connected can invalidate that protection; verify it on the target host.
- **Desktop routing restrictions.** Conflicting `direct`/`tunnel` IP rules are
  rejected rather than applied with incorrect priority. Disabling LAN-direct
  also fails closed when an existing LAN route would bypass the tunnel.
- **No rekey / per-stream keys.** `generation` removes nonce reuse; it adds no
  forward secrecy or compartmentalisation (DEC-014 non-goals).
- **`kill_switch` and `restore_on_exit` are parsed but not enforced** by the
  core; the GUI hosts the YAML keys, the tunnel does not act on them.
- **Android is not proven on a device**: CI builds the APK and runs the L1
  suite, the live tunnel still needs a manual run (`docs/ANDROID.md`).
- **Egress policy is address-based, not a full allowlist.** `deny_private`
  (default on) keeps the server off loopback, LAN, link-local and cloud
  metadata; `allow`/`deny` CIDRs cover the exceptions. It does not restrict
  which public hosts a client may reach, and it does not filter
  `dns_upstream` (operator config). Rationale: DEC-021.
- **No per-IP rate limiting.** `server.max_connections` (default 512) bounds
  concurrent sockets and the TLS handshake has a 10 s deadline, but a single
  peer can still consume all slots.
- **No DNS cache on the server.** Each new stream resolves its target once, in
  its own worker; the tunnel loop never resolves (DEC-022), so a slow resolver
  costs one flow, not the session.
- **Replay window is sequence-based only.** A peer that can *delay* frames past
  the 1024-frame window is not detected (needs a rekey bound, not a bitmap).
- **Kernel tuning is the deployment's job.** The server only logs when
  `rmem_max`/`wmem_max` are below 16 MiB; `deploy/linux/install.sh` writes
  `/etc/sysctl.d/99-aetherlink.conf` (DEC-018). Running the binary without that
  file works, just slower.

## Checks

CI (`.github/workflows/ci.yml`) runs, cheapest first: `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`
(Linux **and** Windows), `dotnet test` for the GUI suite, the contract scripts
and a `cargo audit` report. Rationale and the measured before/after: DEC-023.
All of these are green on `main` and block PRs; `cargo audit` is advisory.
The `android` job builds the core for 3 ABIs with the runner's NDK, runs the
Kotlin L1 suite and uploads the debug APK. Not covered by CI: anything live
(TUN, a real VPS, a device).

Locally: `cargo fmt --all`, `cargo clippy --workspace --all-targets`,
`scripts/check_thin_hosts.ps1`, `scripts/check_gui_endpoints.ps1`,
`scripts/check_quickstart.ps1`, `scripts/check_android_build.ps1`,
`python3 scripts/check_static_site.py` (fallback-site content: links, sitemap,
duplicate titles, no tunnel markers).

## Docs

| Document | What it is |
|----------|------------|
| `docs/STATUS.md` | Current state by phase, test counts, next steps |
| `docs/LIVE_ISSUES.md` | Live-run journal: open and closed problems with evidence |
| `docs/DECISIONS.md` | Architecture decisions DEC-001…DEC-030 (cascade accepted for local E2E; live pending) |
| `docs/DEPLOY_UBUNTU.md` | Server on Ubuntu: certificate, systemd, troubleshooting |
| `docs/FALLBACK_SITE.md` | The G2 fallback site: pages, routing, indexing checklist |
| `docs/WINDOWS_GUI.md` | Windows GUI: usage, endpoint profiles, TDD log |
| `docs/ANDROID.md` | Android: build, current limitations, TDD log |
| `docs/LIVE_W4.md` | Live Windows runbook (W4) and its results |
| `PLAN_CASCADE_SPLIT_TDD.md` | Opt-in RU-direct-on-A / other-via-B cascade contract, status and live-PENDING checklist |
| `docs/CASCADE_PROGRESS.md` | Cascade TDD journal: baseline failures, implementation and actual gate results |
| `docs/CASCADE_ISSUES.md` | Remaining cascade limitations, live checks and baseline defects |
| `PLAN_*.md` | Other plans (status banner at the top of each); `PLAN_TDD.md` is historical |

## License

Dual-licensed under the MIT License or the Apache License, Version 2.0 —
see `LICENSE-MIT` and `LICENSE-APACHE` (matching the `license` field in
`Cargo.toml`).
