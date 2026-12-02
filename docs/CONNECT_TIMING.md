# Connect timing — Windows client

Updated: 2026-12-02 (P1–P2).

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

## Gates for this revision

- `cargo fmt --all`: clean.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test -p aetherlink-netstack --lib`: 2/2.
- `cargo test -p aetherlink-client --test connect_first`: 8/8.
- `cargo test -p aetherlink-client --test connect`: 6/6.
- `cargo test -p aetherlink-client --test up_down`: 20/20.
- Full `cargo test -p aetherlink-client` passes in this environment except
  `cleanup_is_idempotent` and `client_down_stops_pump`: both call the real
  `force_cleanup`/`down` against the machine's existing
  `C:\ProgramData\AetherLink\state.json`, which needs Administrator rights to
  replay and cannot be consumed here. They are unchanged by P2 and pass on a
  clean CI runner (no leftover state file). The live L3 matrix (flushdns,
  stale `10.255.0.1`, two A records, wrong PSK, black-hole) remains **PENDING**
  because this environment has no VPS/config/client build.
