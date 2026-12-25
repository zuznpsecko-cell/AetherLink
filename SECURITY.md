# Security Policy

## Supported versions

AetherLink is pre-release (workspace version 1.5.0, in development). Only
the current `main` branch is supported; older commits are not patched.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the
repository's **Security** tab → **Advisories** → **New draft advisory**.
Do not open a public issue for security reports.

Include, where possible:

- affected component (core, server, client, GUI, Android) and version/commit;
- a minimal reproduction (config with the PSK redacted, sanitized logs);
- the expected vs. actual behaviour.

Debug logs are designed to mask PSKs and session keys; if you believe one
leaked, please say so explicitly in the report — that is itself a finding.

Note: the tunnel's confidentiality rests on the PSK in your config. Use a
high-entropy PSK, keep it out of logs and version control, and rotate it if
it may have been exposed. The core refuses known placeholder PSKs.
