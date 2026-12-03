# Connect timing — Windows client

Updated: 2026-12-03 (P1–P8).

## Environment

- OS: Windows 11, build `10.0.26200`.
- Locale: `ru-RU` (system and user).
- Network adapters (`Get-NetAdapter`): 4.
- VPS: **PENDING** — this run had no `configs/client.local.yaml` and no
  `dist/win-client/AetherLink.Client.exe`, so the live tunnel could not be
  raised. The table below is filled after an elevated run against a VPS.

## Method

`scripts/measure_connect.ps1` runs `AetherLink.Client.exe <cfg> up` with
`AETHERLINK_DEBUG=1` and reads the redirected logs through
`[IO.File]::Open(path, 'Open', 'Read', 'ReadWrite')` + `StreamReader`
(no `Get-Content -Tail`: it can hit the writer's lock).

- Primary number: `timing: up_full_total` from stderr.
- Control: `Stopwatch` from process start to the `Tunnel up` line.
- Child processes: counted from the `run:` lines (all launches now go through
  one logging helper, including `route`/`ipconfig`), not from an estimate.
- `stale` scenario: a first `up` is killed right after `up: tun ok`, then the
  measured `up` replays the state file via StaleState/CoreRecovery.

## Baseline (P1)

```powershell
.\scripts\measure_connect.ps1 -Scenario clean -Runs 5
.\scripts\measure_connect.ps1 -Scenario stale -Runs 5
.\scripts\measure_connect.ps1 -WrongPsk -Runs 3
```

| Scenario | Runs | T_up median | T_fail median | Child processes (median) | Status |
|---|---:|---:|---:|---:|---|
| clean | 5 | PENDING | — | PENDING | PENDING (no VPS) |
| stale | 5 | PENDING | — | PENDING | PENDING (no VPS) |
| wrong PSK | 3 | — | PENDING | — | PENDING (no VPS) |

## P2 — connect-first (this revision)

`up_full` now connects (TCP + TLS + AUTH) to a resolved IPv4 address **before**
any system mutation, then pins exactly that address. Expected measurement
effects, to be confirmed on L3 against a VPS:

- `wrong PSK` / dead server: fails after one TCP+TLS+AUTH round-trip, with no
  adapter, firewall rule, route or DNS change.
- `clean` / `stale`: `up_full_total` gains the connect time but loses any
  rollback of a failed attempt; the `run:` process count should not change
  (the same `netsh`/`route`/`ipconfig` calls, only later).
- Multiple A records: total connect budget is 15 s, not `N × 10 s`.

| Scenario | Runs | T_up median | T_fail median | Child processes (median) | Status |
|---|---:|---:|---:|---:|---|
| clean | 5 | PENDING | — | PENDING | PENDING (no VPS) |
| stale | 5 | PENDING | — | PENDING | PENDING (no VPS) |
| wrong PSK | 3 | — | PENDING | — | PENDING (no VPS) |

## P3–P8 — implementation status

Every phase below is code-complete with L1/L2 green; the live (L3) numbers
stay **PENDING** because this environment still has no VPS and no
`dist/win-client/AetherLink.Client.exe` to raise a real tunnel.

| Phase | Change | L1/L2 | L3 |
|---|---|---|---|
| P3 | `netsh set dnsservers … validate=no`; explicit `dns_add_args` | `windows_net` 18/18, `up_down` 20/20 | PENDING |
| P4 | IPv6 rule by name + firewall reachability precheck + `-NoLogo` | `windows_net` 18/18, `up_down` 20/20 | PENDING |
| P5 | Single-pass snapshot (`route print` + `ipconfig /all`) | `windows_net` 20/20 (incl. live single-pass), `up_down` 20/20 | PENDING |
| P6 | `BRINGUP_ATTEMPTS` + `bringup_backoff` (50…1000 ms, 5.55 s budget) | netstack 13/13 + 13 unit, client tests green | PENDING |
| P7a | `bring_up_concurrent` overlaps TCP/TLS/AUTH with setup | `connect_overlap` 3/3, `connect_first` 8/8, `up_down` 20/20 | PENDING |
| P7b | Async IPv6 block (`begin`/`wait`, joined before the default route) | `up_down` 21/21, client suite green (2 admin tests skipped) | PENDING |
| P8a | Fixed Wintun adapter UUIDv4 + create retry/fallback | netstack `adapter_guid_is_a_stable_uuid_v4` | PENDING (profile count) |
| P8b | Opt-in adapter reuse + `aether_adapter_remove` + `remove-adapter` | `config_schema` 6/6, `ffi_surface` 6/6 | PENDING |

**Why P7b was implemented without a VPS.** The plan made it conditional on
the P4 IPv6 block taking more than ~500 ms. A local read-only measurement of
the same script's fixed cost (`powershell.exe -NoProfile -NonInteractive
-NoLogo` + `Get-NetFirewallProfile -PolicyStore ActiveStore`) took
**807–913 ms** over five runs; bare PowerShell startup is 171–267 ms and one
`netsh` call 58–83 ms. The block step therefore cannot be below the threshold
even before creating the rule. `up` now spawns the PowerShell right after the
journal, brings up TUN/pin/direct routes while it runs, and joins it before
`default_via_tun` (the first egress switch). A failed join is a full rollback;
`failed()` joins a still-running child before replaying `Ipv6Block`, and
`RealPlatform::drop` kills one left by a panic. The live L3 confirmation
(`timing: ipv6_block` vs `timing: ipv6_wait`) is still PENDING.

**P8b measurement.** The flag is off by default. On a host with it enabled the
expected win is one create + friendly-name sync per reconnect; the L3 check is
`Get-NetAdapter aether0` still present after `down` and a second `up` logging
`wintun reused parked adapter`. `uninstall.ps1` removes it with
`remove-adapter` (and `pnputil` only when the exe is already gone).

## Gates for this revision

- `cargo fmt --all`: clean.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test -p aetherlink-netstack --lib`: 2/2.
- `cargo test -p aetherlink-client --test connect_first`: 8/8.
- `cargo test -p aetherlink-client --test connect`: 6/6.
- `cargo test -p aetherlink-client --test up_down`: 21/21.
- `dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -c Release`: 110/110.
- `cargo build --locked --release -p aetherlink-ffi`: ok.
- Full `cargo test -p aetherlink-client` passes in this environment except
  `cleanup_is_idempotent` and `client_down_stops_pump`: both call the real
  `force_cleanup`/`down` against the machine's existing
  `C:\ProgramData\AetherLink\state.json`, which needs Administrator rights to
  replay and cannot be consumed here. They are unchanged by P2 and pass on a
  clean CI runner (no leftover state file). The live L3 matrix (flushdns,
  stale `10.255.0.1`, two A records, wrong PSK, black-hole) remains **PENDING**
  because this environment has no VPS/config/client build.
