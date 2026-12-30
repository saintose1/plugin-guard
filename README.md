# PluginGuard

[![CI](https://github.com/saintose1/plugin-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/saintose1/plugin-guard/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/saintose1/plugin-guard?display_name=tag)](https://github.com/saintose1/plugin-guard/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Pure Go](https://img.shields.io/badge/CGO__ENABLED-0%20(Pure%20Go)-4cc38a)](https://github.com/saintose1/plugin-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-ededed.svg)](LICENSE)

**Local Zero-Trust security inspector, silent-update diff watcher, capability profiler, and reversible quarantine vault for IDE extensions, AI agent plugins, skills, rules, and workspace hooks.**

Pure Go (`CGO_ENABLED=0`, single static binary), zero cloud LLM calls, zero external runtime dependencies, native coverage for **8 IDE & AI agent ecosystems**, and an embedded graphite Security Console (`embed.FS`) on `127.0.0.1:4041`.

---

## Screenshots

<details open>
<summary><strong>Embedded Graphite Security Console (127.0.0.1:4041)</strong></summary>

| Overview & Capability Exposure | Forensic Code & Unicode X-Ray | Silent Update Drift & Diff |
| :---: | :---: | :---: |
| [![Overview & Capability Exposure](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Forensic Code & Unicode X-Ray](docs/screenshots/forensic-xray.png)](docs/screenshots/forensic-xray.png) | [![Silent Update Drift & Diff](docs/screenshots/update-drift.png)](docs/screenshots/update-drift.png) |
| *Trust grade distribution, capability exposure, and Needs attention queue* | *Line-numbered evidence, external domains, and decoded Base64 / Unicode Tag payloads* | *Pinned vs observed SHA-256, capability deltas (`+ SHELL_EXEC`), unified diff, and 1-click rollback* |

</details>

---

## Why PluginGuard

Modern IDEs and AI coding agents load third-party extensions, skills (`SKILL.md`), prompt rules (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`), and workspace hooks (`.vscode/tasks.json`, `.claude/settings.json`, `.git/hooks`) with full user privileges and automatic background updates. A clean plugin installed today can silently introduce shell execution, credential harvesting, or hidden prompt injections tomorrow.

PluginGuard inspects installed artifacts statically without executing them, pins verified Merkle SHA-256 snapshots locally, diffs every silent update or in-place file tamper, and isolates threats into a reversible quarantine vault.

### Attack Vector -> How PluginGuard Stops It

| Attack Vector | Real-World Threat | How PluginGuard Stops It |
| --- | --- | --- |
| **Obfuscated Payload Execution** | `eval(atob(...))`, `new Function(Buffer.from(...))`, hex escapes, `String.fromCharCode`, or `powershell -enc` hiding exfiltration commands | Decodes Base64, Hex, UTF-16LE, and char-code payloads into `Evidence.DecodedPayload`, re-runs code rules on the decoded text, and exposes plaintext in the Forensic X-Ray Drawer |
| **Unicode Smuggling & Trojan Source** | Invisible `U+E0000..U+E007F` Tag characters, zero-width formatters (`U+200B`), or BiDi overrides (`U+202E`) hiding instructions inside skills and rules | Detects invisible/BiDi/Tag ranges, decodes Tag blocks back to readable ASCII (`Evidence.RawCodepoints` + `DecodedPayload`), and re-scans decoded text for prompt hijacking |
| **Prompt & Skill Directive Hijack** | Malicious directives inside `SKILL.md`, `.cursorrules`, `CLAUDE.md`, or HTML comments (`ignore previous instructions`, `do not tell the user`, dynamic shell hooks) | Dedicated Markdown prompt engine flags directive overrides and secret/shell instructions while suppressing benign code-fence examples |
| **Silent-Update Rug Pulls & In-Place Tampering** | Auto-updated plugin escalates permissions (`+ SHELL_EXEC`, `+ webhook.site`) or mutates files on disk without changing `version` | Canonical Merkle SHA-256 tree pinning compares disk state against clean `.zip` snapshots, flags `DRIFT_CAPABILITY_ESCALATION` / `DRIFT_TAMPERED_IN_PLACE`, renders unified diffs, and supports 1-click rollback |
| **Credential Harvesting & Env Exfiltration** | Extensions reading `.ssh/id_*`, `.aws/credentials`, `.kube/config`, `.npmrc`, browser `Login Data`, Keychain, or posting `.env` to Discord/Telegram/Webhook.site/raw IPs | Static analyzer pairs sensitive path/env sinks with outbound network signals via compound scoring so benign single-signal developer tools stay Grade `A` |
| **Workspace Hook & Lifecycle RCE** | Cloned repos containing `.vscode/tasks.json` (`runOn: "folderOpen"`), `.claude/settings.json` hooks, `.git/hooks/*`, or malicious `package.json` `postinstall` scripts | Audits repos before opening (`--repo`), flags dangerous hooks/scripts, and performs surgical JSON neutralization with full backups on quarantine |
| **Extension Typosquatting & Rogue Binaries** | Lookalike extension IDs (`ms-pyth0n.python`) or hidden `.exe`/`.dll`/`.so`/`.dylib` binaries inside pure-JS extensions or Markdown skills | Checks Levenshtein distance against popular extension IDs with publisher verification and flags unexpected native binaries |
| **Malicious `.vsix` / `.zip` Archives** | Zip-slip (`../../`), zip bombs, or backdoored packages shared outside official marketplaces | Pure-Go archive inspector (`internal/zipguard`) enforces zip-slip, symlink, 5,000-entry, and 100 MiB expansion limits in memory without writing to IDE directories |

---

## Supported Ecosystems (8)

PluginGuard auto-discovers installed extensions, plugins, skills, rules, and workspace hooks across 8 ecosystems, skipping missing directories silently and guarding against symlink loops:

| Ecosystem | `--ecosystem` ID | Artifact Kinds | Default Discovery Paths |
| --- | --- | --- | --- |
| **VS Code** | `vscode` | `ide_extension`, `ide_hook` | `~/.vscode/extensions/*`, workspace `.vscode/tasks.json`, `.vscode/settings.json` |
| **Cursor** | `cursor` | `ide_extension`, `agent_rule` | `~/.cursor/extensions/*`, `~/.cursor/rules/*`, workspace `.cursorrules`, `.cursor/rules/*` |
| **Windsurf** | `windsurf` | `ide_extension`, `agent_rule` | `~/.codeium/windsurf/extensions/*`, workspace `.windsurfrules` |
| **Google Antigravity** | `antigravity` | `agent_plugin`, `agent_skill`, `agent_rule` | `~/.gemini/antigravity/plugins/*`, `~/.gemini/antigravity/skills/*`, `~/.agents/skills/*`, workspace `.agents/*` |
| **Claude Code** | `claude-code` | `agent_plugin`, `agent_skill`, `ide_hook`, `agent_rule` | `~/.claude/plugins/*`, `~/.claude/skills/*`, `~/.claude/settings.json`, workspace `.claude/settings*.json`, `CLAUDE.md` |
| **OpenAI Codex** | `codex` | `agent_skill`, `agent_rule` | `~/.codex/skills/*`, `~/.codex/config.toml`, workspace `AGENTS.md` |
| **OpenCode** | `opencode` | `agent_plugin`, `agent_skill` | `$XDG_CONFIG_HOME/opencode/plugins/*`, `$XDG_CONFIG_HOME/opencode/skills/*`, workspace `.opencode/*` |
| **Workspace / Repo** | `workspace` | `ide_hook`, `npm_script`, `vsix`, `agent_plugin` | On-demand `--repo <dir>` / `--path <dir-or-vsix>` and configured `watched_repos`: `.git/hooks/*`, `package.json`, `.vscode/*`, all workspace agent rules & skills |

---

## Architecture

```mermaid
flowchart LR
    Sources["8 Ecosystems / Repo / .vsix"] --> Discover["discover.Scan (Symlink-Safe)"]
    Discover --> Engine["6-Module Static Analyzer"]

    subgraph Analyzer["Deterministic Analysis Engine"]
        Engine --> M1["M1 Manifest & Hooks"]
        Engine --> M2["M2 Code, Exfil & Base64/Hex Decode"]
        Engine --> M3["M3 Prompt & Unicode Tag/BiDi X-Ray"]
        Engine --> M4["M4 Capability & Domain Profiler"]
        M1 & M2 & M3 & M4 --> M5["M5 Compound Risk Scorer (Grade A-F)"]
    end

    M5 --> Pin["M6 Merkle SHA-256 Pinning & Unified Diff"]
    Pin --> Watcher["Non-Locking Stat Watcher (5s)"]

    subgraph Hub["Local Authenticated Hub (127.0.0.1:4041)"]
        API["REST API + Session Auth + Origin Guard"]
        SSE["Live SSE Stream (/api/events)"]
        Console["Embedded Graphite Console (embed.FS)"]
        Vault["Reversible Quarantine & Snapshot Rollback"]
        Audit["Append-Only JSONL Audit Log"]
    end

    Watcher --> API
    API --> Audit
    API --> Vault
    API --> SSE --> Console
    SSE --> Tray["System Tray & Native OS Alerts"]
```

---

## Quickstart

### Install

#### Option A: One-Line Installers (Mandatory SHA-256 Verification)

Both installers download `SHA256SUMS.txt` from the GitHub Release, verify every binary hash and `--version` output before touching disk, and abort with zero changes on mismatch.

**Windows (PowerShell 5.1+ / 7+, installs `plugin-guard.exe` + `plugin-guard-tray.exe` without admin rights):**
```powershell
$env:PLUGIN_GUARD_VERSION='v1.0.0'; irm https://raw.githubusercontent.com/saintose1/plugin-guard/v1.0.0/install.ps1 | iex
```

**macOS & Linux (POSIX `sh`, auto-detects `darwin`/`linux` and `amd64`/`arm64`):**
```bash
PLUGIN_GUARD_VERSION=v1.0.0 curl -fsSL https://raw.githubusercontent.com/saintose1/plugin-guard/v1.0.0/install.sh | sh
```

*(Windows users can also use the Scoop manifest in [`packaging/scoop/plugin-guard.json`](packaging/scoop/plugin-guard.json).)*

#### Option B: Pre-Built Binaries

Download static binaries (`plugin-guard` for Windows / macOS / Linux and `plugin-guard-tray.exe` for Windows silent system tray) from **[GitHub Releases](https://github.com/saintose1/plugin-guard/releases/latest)** and verify with `SHA256SUMS.txt`.

#### Option C: Install with Go

```bash
go install github.com/saintose1/plugin-guard/cmd/plugin-guard@latest
```

### Build from Source (Pure Go, Zero CGo)

```bash
git clone https://github.com/saintose1/plugin-guard.git
cd plugin-guard

# CLI + scanner + non-locking watcher + Hub + embedded Security Console
CGO_ENABLED=0 go build -o plugin-guard.exe ./cmd/plugin-guard

# Windows silent GUI System Tray launcher (zero console window on double-click)
CGO_ENABLED=0 go build -ldflags="-H=windowsgui" -o plugin-guard-tray.exe ./cmd/plugin-guard-tray
```

*(On macOS and Linux, build `./cmd/plugin-guard` to `plugin-guard` and launch background tray/alerts via `./plugin-guard tray`.)*

### Run Demo, Status, Scans & System Tray

```bash
# 1. Inspect all 8 ecosystems on your machine
./plugin-guard status

# 2. Run the 5 inert red-team fixtures (Base64 exfil, silent update drift, Unicode Tag smuggling, folderOpen RCE, clean control)
./plugin-guard demo

# 3. Launch the interactive demo inside the Embedded Security Console (http://127.0.0.1:4041)
./plugin-guard demo --dashboard

# 4. Inspect a freshly cloned repository or .vsix archive before opening it in your IDE
./plugin-guard scan --repo ./untrusted-repo --fail-on high
./plugin-guard scan --path ./extension.vsix --fail-on high

# 5. Start the silent Windows System Tray launcher (3-state shield icon + native OS alerts)
./plugin-guard-tray.exe
# Or enable login autostart without admin rights:
./plugin-guard autostart enable
```

---

## Reproducible Benchmarks

Run `plugin-guard bench` on any machine to verify all **50 deterministic cases** (30 real attacks across all 6 detection modules + 20 benign developer false-positive controls) through the full discovery, analysis, Merkle pinning, and scoring pipeline:

| Detected | False positives | Mean | P95 |
| --- | --- | ---: | ---: |
| **30/30 (100.0%)** | **0/20 (0.0% FP)** | **1223 µs** | **2588 µs** |

Measured on `go1.27.5` (`windows/amd64`, 32 logical CPUs) with `plugin-guard bench --iterations 10 --markdown` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`). See [`docs/benchmarks.md`](docs/benchmarks.md) for the full 50-case breakdown and methodology.

---

## GitHub Action & SARIF 2.1.0

Gate pull requests against malicious `.vscode/tasks.json` hooks, poisoned `SKILL.md` / `.cursorrules` / `CLAUDE.md` files, obfuscated scripts, or untrusted `.vsix` packages using the official composite action (`action.yml`):

```yaml
name: PluginGuard Security Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write # Only needed when upload-sarif is "true"

jobs:
  plugin-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit workspace hooks, rules, and agent skills
        uses: saintose1/plugin-guard@v1.0.0
        with:
          mode: repo
          path: "."
          sarif-file: plugin-guard.sarif
          fail-on: high
          upload-sarif: "true" # Opt-in GitHub Code Scanning upload
```

Supported action `mode` values:
- `repo` (default): audits workspace hooks, npm lifecycle scripts, and IDE/agent rules & skills inside `path`.
- `vsix`: inspects a single `.vsix`, `.zip`, or plugin directory specified in `path`.
- `all`: scans all discovered ecosystems on the runner.

You can also emit SARIF 2.1.0 directly from the CLI:

```bash
plugin-guard scan --repo . --sarif plugin-guard.sarif --fail-on high
plugin-guard scan --path ./release.vsix --sarif vsix.sarif --fail-on critical
```

---

## Policy Presets & Desktop Tray

Configure `~/.plugin-guard/policy.yaml` (full reference in [`pluginguard.example.yaml`](pluginguard.example.yaml)):

- **`developer` (default):** Alerts on high/critical findings and silent-update drift; manual quarantine and rollback; `fail_on: none`.
- **`strict`:** Auto-quarantines critical findings during background watching; `fail_on: high`.
- **`paranoid`:** Alerts on unpinned artifacts and auto-quarantines high/critical findings; `fail_on: medium`.

**Desktop Tray & Background Protection:**
- `plugin-guard-tray.exe` runs silently with a single-instance mutex and a 3-state vector shield icon (**green** protected, **amber** drift/review needed, **red** critical threat).
- Left-click opens the Security Console in a standalone app window (`--app=http://127.0.0.1:4041`); right-click exposes *Scan All Now*, *Quarantine Vault*, *Run Red-Team Demo*, *Pause/Resume Watcher*, *Mute Notifications*, *Start with Windows*, and *Open Data Folder*.
- Background polling reads lightweight filesystem metadata without holding persistent OS directory locks on Windows IDE extension folders.

---

## CLI Command Reference

| Command | Description |
| --- | --- |
| `plugin-guard status [--json]` | Discover all 8 ecosystems, print grade/drift table, and probe local Hub `127.0.0.1:4041` |
| `plugin-guard scan [--all \| --ecosystem <id> \| --repo <dir> \| --path <dir-or-vsix>] [--json] [--sarif <file>] [--fail-on <lvl>]` | Run static deterministic inspection; exits `1` when findings meet or exceed `--fail-on` |
| `plugin-guard demo [--dashboard]` | Spawn 5 inert red-team fixtures, scan + simulate silent update drift, optionally open the live console |
| `plugin-guard dashboard [--listen 127.0.0.1:4041] [--no-open]` | Open the embedded graphite Security Console (starts the local Hub automatically if stopped) |
| `plugin-guard watch [--listen 127.0.0.1:4041] [--interval 5s] [--auto-quarantine]` | Run foreground non-locking watcher daemon and authenticated Hub |
| `plugin-guard tray [--listen 127.0.0.1:4041] [--open]` | Start or attach to the Hub with the system tray icon and debounced native OS alerts |
| `plugin-guard pins list \| approve <id> \| diff <id> \| reset` | Manage Merkle SHA-256 baseline pins, clean snapshots, and update diffs |
| `plugin-guard quarantine list \| apply <id> \| restore <qid> \| rollback <id>` | Atomically quarantine, restore, or roll back drifted/malicious artifacts |
| `plugin-guard audit [--tail N] [--export json\|csv]` | Inspect or export the append-only `~/.plugin-guard/audit.jsonl` event log |
| `plugin-guard bench [--json] [--markdown] [--iterations N]` | Run the reproducible 50-case detection & latency benchmark (exits `1` on miss or FP) |
| `plugin-guard autostart enable \| disable \| status` | Configure login autostart without admin privileges (`HKCU\...\Run`, `LaunchAgents`, or XDG `.desktop`) |
| `plugin-guard version` | Print embedded binary version (`--version` / `-version` also supported) |

---

## Part of the Local AI Security Suite

PluginGuard is the sibling project to **[MCP-Guard](https://github.com/saintose1/mcp-guard)**. Together they cover both halves of the local AI coding attack surface with pure-Go binaries, zero cloud dependencies, and zero runtime conflicts:

| Tool | Protects | Local Hub Port | State Directory |
| --- | --- | --- | --- |
| **[MCP-Guard](https://github.com/saintose1/mcp-guard)** | Live MCP `stdio` & Streamable HTTP traffic (Tool Poisoning, Rug Pulls, DLP, FS/Shell/SQL/SSRF guards, HITL gate) | `127.0.0.1:4040` | `~/.mcp-guard/` |
| **PluginGuard** | Installed IDE extensions, AI agent plugins, skills, rules, workspace hooks, `.vsix` archives, and silent updates | `127.0.0.1:4041` | `~/.plugin-guard/` |

Both tools run side-by-side simultaneously on the same workstation—PluginGuard explicitly reserves port `4040` for MCP-Guard and keeps independent tray mutexes, tokens, pins, and audit logs.

---

## Development & Testing

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -o plugin-guard.exe ./cmd/plugin-guard
CGO_ENABLED=0 go build -ldflags="-H=windowsgui" -o plugin-guard-tray.exe ./cmd/plugin-guard-tray
./plugin-guard.exe bench
```

## License

MIT License — see [LICENSE](LICENSE).
