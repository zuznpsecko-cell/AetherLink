# Contributing

## Ground rules

- **One Rust core.** Wire protocol and cryptography live only in Rust
  (`crates/`, `protocol/`). .NET and Android hosts talk to it exclusively
  through FFI — no second protocol stack in C# or Kotlin
  (see `AGENT_INSTRUCTIONS.md`).
- **Never log secrets**: no PSKs, session keys, or passwords in logs,
  errors, or debug traces.
- **Config strictness**: the client/server config parsers reject unknown
  keys and refuse values for unimplemented options instead of silently
  ignoring them. If you add a config key, keep every producer in sync —
  `configs/*.example.yaml`, the GUI (`ConfigService`), the Android app,
  and the deploy installers — or their files will fail to load.

## Prerequisites

- Rust via `rustup` — the exact toolchain is pinned in
  `rust-toolchain.toml` (components `rustfmt`, `clippy` are installed
  automatically on first use).
- .NET 10 SDK for the Windows/Linux hosts and the GUI tests.
- JDK 21 plus the Android SDK/NDK only for the Android build
  (`scripts/build_android.sh`).

## Checks (the same gates as CI)

```bash
cargo fmt --all                                  # CI fails on any diff
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
dotnet test dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj -f net10.0-windows
cargo build --locked --release -p aetherlink-ffi
```

On Windows also run the contract scripts:

```powershell
scripts/check_thin_hosts.ps1 -SkipArtifacts
scripts/check_gui_endpoints.ps1
scripts/check_quickstart.ps1
scripts/check_android_host.ps1
```

CI additionally builds the Android core for all three ABIs and runs
`cargo audit`. Please make sure the gates above pass before opening a PR.
