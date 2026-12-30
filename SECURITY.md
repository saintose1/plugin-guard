# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0   | No        |

## Security Architecture & Threat Model

PluginGuard is a **local Zero-Trust security inspector, silent-update diff watcher, capability profiler, and reversible quarantine vault** for IDE extensions, AI agent plugins, skills, rules, and workspace hooks.

Key security invariants:

- **Zero Execution During Inspection**: PluginGuard performs purely static, deterministic analysis on manifests, source files, Markdown rules/skills, hooks, and `.vsix`/`.zip` archives. It never executes inspected extensions, npm lifecycle scripts, or repository hooks.
- **Archive & Filesystem Hardening**: `.vsix`/`.zip` inspection enforces zip-slip rejection (no `..`, absolute paths, backslashes, NULs, or symlink entries), zip-bomb caps (`100 MiB` max expanded size, `5,000` max entries, `50 MiB` upload cap, serialized uploads via `uploadMu`), bounded per-file reads (`4 MiB`), and symlink loop / repository escape prevention during discovery.
- **Local-Only Hub Binding & Session Isolation**: The Hub binds strictly to loopback (`127.0.0.1:4041`; port `4040` is explicitly rejected as reserved for MCP-Guard). Browser console requests use an ephemeral per-process session token restricted to `Sec-Fetch-Site: same-origin` (never exposing `~/.plugin-guard/hub.token` in HTML), while CLI/tray clients authenticate via `hub.token` (`0600`) and verify Hub ownership via HMAC challenge-response (`X-PluginGuard-Proof`). Strict `Host`, `Origin`, `Sec-Fetch-Site`, `Cross-Origin-Resource-Policy: same-origin`, `safeRoute`, and CSP (`frame-ancestors 'none'`, no inline scripts) headers defend against CSRF and DNS rebinding.
- **Non-Locking Windows-Safe Watcher & Atomic State**: Background polling uses lightweight metadata stat trees without holding persistent OS directory handles on IDE folders. State files (`pins.json`, quarantine metadata, backups) use atomic write-temp-fsync-rename (`filetxn`) with cross-platform file locking.
- **Reversible Quarantine & Verified Rollback**: Directory moves, `extensions.json` edits, and surgical JSON hook neutralization verify hashes before restore so concurrent user edits are never overwritten silently. Rollback isolates the drifted version before extracting the verified snapshot.
- **Verified Distribution & Safe CI Action**: One-line installers (`install.ps1`, `install.sh`) and the composite GitHub Action (`action.yml`) enforce `SHA256SUMS.txt` verification and `--version` checks before installing or executing downloaded binaries, pass action inputs strictly through `env:` without `eval`, and keep GitHub Code Scanning SARIF upload opt-in.
- **Zero Cloud Dependencies**: All detection rules, decoders, Merkle pinning, and embedded console assets (`embed.FS`) execute 100% locally with zero telemetry and zero external LLM API calls.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, submit vulnerability reports privately through **GitHub Security Advisories**:

- https://github.com/saintose1/plugin-guard/security/advisories/new

Please include:

1. Affected component (`discover`, `analyzer`, `zipguard`, `pinning`, `quarantine`, `watcher`, `hub`, `dashboard`, `tray`, `autostart`, `action`).
2. Reproduction steps or minimal proof-of-concept fixture (inert sample or archive).
3. Impact assessment and suggested remediation, if known.

We aim to acknowledge reports within 48 hours and coordinate a fix promptly.
