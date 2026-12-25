# Changelog

All notable changes to AetherLink are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
AetherLink is pre-release (1.5.0 in development) and has no tagged
releases yet, so everything below is recorded under **Unreleased**.

## [Unreleased]

### Added

- Strict config validation on client and server: unknown keys are
  rejected, unimplemented `full_tunnel` options (`enabled=false`,
  `kill_switch=true`, `restore_on_exit=false`) are refused with an
  explanation instead of silently ignored, `routing.default_action` is
  applied, and `mtu` is range-checked. Placeholder PSKs are refused at
  parse time on both sides.
- Server: `max_connections_per_ip` — per-IP cap on established
  connections, so one authenticated peer cannot occupy every global slot.
  Unset or `0` means unlimited (previous behaviour); the shipped example
  config uses `64`.
- Repository hygiene: dual MIT/Apache-2.0 license texts, `SECURITY.md`,
  this changelog, pinned Rust toolchain (`rust-toolchain.toml`), CI
  actions pinned by commit SHA, and Dependabot for actions/Cargo.

### Changed

- Relay TCP dial now tries every egress-allowed candidate address: a
  denied first address no longer torpedoes allowed siblings (UDP relay
  already behaved this way). The UDP relay socket now binds in the
  destination's address family, so IPv6 destinations work.
- State/journal files are replaced atomically (unique temp file, fsync,
  rename) instead of truncate-then-write.
- The Windows/Linux GUI no longer offers a "Full tunnel" toggle: the v1.5
  core is always full-tunnel and rejects `full_tunnel.enabled=false`, so
  the checkbox could only produce a config the core refuses. The GUI
  drops the legacy `enabled`/`kill_switch`/`restore_on_exit` keys on
  save instead of round-tripping values the core rejects.

### Fixed

- Secrets are masked in debug output: hand-written `Debug` impls for
  session keys and configs, and `--psk=...` redaction in the debug trace.
- GUI/FFI smoke paths accept the shipped example configs again after the
  placeholder-PSK refusal.

### Removed

- Dead `relay::exchange_stream` helper (and its tests); nothing in the
  server called it.
