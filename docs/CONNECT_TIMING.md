# Connect timing — Windows client

Updated: 2026-12-02 (P1).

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

## Gates for this revision

- `cargo fmt --all`: clean.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test -p aetherlink-netstack --lib`: 2/2.
- `cargo test -p aetherlink-client --test up_down`: 20/20.
- Full workspace test run, release FFI build, .NET GUI tests and the live L3
  matrix: pending in this environment.
