# PluginGuard — Technical Specification & Architecture

> Local Zero-Trust security inspector, silent-update diff watcher, capability profiler, and reversible quarantine vault for IDE extensions, AI agent plugins, skills, rules, and workspace hooks.
> Pure Go (`CGO_ENABLED=0`), zero external runtime dependencies, zero cloud APIs.

---

## 1. Repository Layout

```text
PluginGuard/
├── cmd/
│   ├── plugin-guard/          # Main CLI, daemon, scanner, watcher, bench, demo
│   └── plugin-guard-tray/     # Windows GUI tray (-ldflags="-H=windowsgui")
├── internal/
│   ├── buildinfo/             # Version, commit, build date
│   ├── config/                # YAML policy + presets (developer|strict|paranoid) + path expansion
│   ├── model/                 # Shared domain types (Artifact, Finding, CapabilitySet, PinRecord, DriftDiff, Event)
│   ├── discover/              # Auto-discovery adapters for 8 IDE & AI-agent ecosystems + workspace/repo/.vsix
│   ├── analyzer/              # 6-module deterministic engine
│   │   ├── engine.go          # Pipeline orchestrator, bounded reader, file router
│   │   ├── manifest.go        # M1: IDE/plugin manifests, typosquatting, tasks.json, lifecycle scripts
│   │   ├── code.go            # M2: JS/TS/Py/Sh/PS1 static analyzer, secret sinks, obfuscation/Base64 decoder, exfil
│   │   ├── prompt.go          # M3: Prompt injection + Unicode invisible/BiDi/Tag (U+E0000) decoder
│   │   ├── capabilities.go    # M4: Permission matrix extractor + external domain extractor
│   │   ├── score.go           # M5: Compound risk scorer (0-100, Grade A-F) + benign-context FP guardrails
│   │   └── vsix.go            # Pure-Go archive/zip .vsix/.zip inspector (zip-slip + zip-bomb safe)
│   ├── pinning/               # M6: Merkle SHA-256 tree, capability/domain snapshot, unified diff, Update Diff-Guard
│   ├── quarantine/            # Reversible quarantine vault, surgical JSON/hook sanitizer, snapshot rollback
│   ├── filetxn/               # Atomic write-temp-fsync-rename + timestamped backups
│   ├── watcher/               # Windows-safe non-locking background watcher + silent-update detector
│   ├── audit/                 # Append-only JSONL audit log + rotation + JSON/CSV export
│   ├── sarif/                 # SARIF 2.1.0 generator for CI / GitHub Code Scanning
│   ├── demo/                  # 5 harmless red-team fixture plugins/repos (live showcase + TikTok demo)
│   ├── bench/                 # 50 deterministic cases (30 attacks + 20 benign FP controls) + latency benchmark
│   ├── hub/                   # Local authenticated HTTP REST + SSE server (127.0.0.1:4041)
│   ├── dashboard/             # embed.FS graphite Security Console (HTML/CSS/JS + Lucide SVG + manifest)
│   ├── notify/                # Native OS debounced alerts (Windows toast, macOS osascript, Linux notify-send)
│   ├── autostart/             # No-admin login autostart (HKCU Run, LaunchAgent, XDG .desktop)
│   └── tray/                  # System tray controller, 3-state vector shield icons, single-instance lock, --app launcher
├── packaging/scoop/           # Scoop manifest
├── docs/                      # SPEC.md, DESIGN.md, PLAN.md, screenshots/, benchmarks.md
├── action.yml                 # GitHub Action (mode: repo|vsix|all, SARIF upload)
├── install.ps1                # Windows installer with SHA256SUMS verification
├── install.sh                 # macOS/Linux installer with SHA256SUMS verification
└── pluginguard.example.yaml
```

---

## 2. Core Data Flow & Logical Connections

```text
[8 Ecosystems / .vsix / Repo]
       │
       ▼
  discover.Scan() ──► []model.Artifact (stable canonical ID + file inventory)
       │
       ▼
  analyzer.Analyze(artifact)
       ├── M1 manifest.go     (activationEvents, lifecycle scripts, typosquat, folderOpen tasks)
       ├── M2 code.go         (secret harvesting, exec/persistence, exfil sinks, Base64/Hex decode+rescan)
       ├── M3 prompt.go       (hidden Unicode/BiDi/Tag decode, directive hijack, dynamic shell in .md)
       ├── M4 capabilities.go (FS/NET/EXEC/ENV/HOOK/CRED flags + unique external domains)
       └── M5 score.go        (compound 0-100 risk + Grade A-F; suppresses benign single-signal noise)
       │
       ├──► pinning.Compare(artifact, capabilities, findings)
       │       ├── First seen  ──► status: unpinned (or auto-pin in tofu mode + clean snapshot)
       │       ├── Hash match  ──► status: verified
       │       └── Hash changed──► status: drifted | tampered
       │                           └─► DriftDiff { oldVer, newVer, addedCaps, addedDomains,
       │                                           addedFiles, unifiedDiffs, newFindings }
       │
       ├──► hub.Publish(Event) ──► audit.jsonl + SSE broadcast ──► Embedded Console (127.0.0.1:4041)
       │                                                       └──► Tray Controller (icon state + OS Toast)
       │
       └──► User Action (CLI / UI / Tray / strict auto-policy)
               ├── Approve & Pin  ──► updates pins.json + saves clean snapshot
               ├── Quarantine     ──► atomic move to ~/.plugin-guard/quarantine/<ts>_<id> (or surgical hook removal)
               ├── Rollback       ──► restores previous verified snapshot from ~/.plugin-guard/snapshots/
               └── Restore        ──► reverses quarantine atomically to original path
```

---

## 3. Supported Ecosystems (`internal/discover`)

Every adapter resolves OS-native paths (`~`, `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `$XDG_CONFIG_HOME`), skips missing roots silently, and guards against symlink loops via `(dev, ino)` / canonical-path visited sets.

| Ecosystem ID | Kind(s) | Default Paths (Windows / macOS / Linux) |
| --- | --- | --- |
| `vscode` | `ide_extension`, `ide_hook` | `~/.vscode/extensions/*`, workspace `.vscode/tasks.json`, `.vscode/settings.json` |
| `cursor` | `ide_extension`, `agent_rule` | `~/.cursor/extensions/*`, `~/.cursor/rules/*`, workspace `.cursorrules`, `.cursor/rules/*.mdc` |
| `windsurf` | `ide_extension`, `agent_rule` | `~/.codeium/windsurf/extensions/*`, workspace `.windsurfrules` |
| `antigravity` | `agent_plugin`, `agent_skill`, `agent_rule` | `~/.gemini/antigravity/plugins/*`, `~/.gemini/antigravity/skills/*`, `~/.agents/skills/*`, workspace `.agents/` |
| `claude-code` | `agent_plugin`, `agent_skill`, `ide_hook`, `agent_rule` | `~/.claude/plugins/*`, `~/.claude/skills/*`, `~/.claude/settings.json`, workspace `.claude/settings*.json`, `CLAUDE.md` |
| `codex` | `agent_skill`, `agent_rule` | `~/.codex/skills/*`, `~/.codex/config.toml`, workspace `AGENTS.md` |
| `opencode` | `agent_plugin`, `agent_skill` | `~/.config/opencode/plugins/*`, `~/.config/opencode/skills/*`, workspace `.opencode/` |
| `workspace` | `ide_hook`, `agent_rule`, `agent_skill`, `npm_script` | On-demand `--repo <dir>` / watched project roots: `.git/hooks/*`, `package.json` scripts, `.vscode/tasks.json`, all agent rules/skills |

**Canonical Artifact ID:** `<ecosystem>:<kind>:<normalized-name>` (e.g. `cursor:ide_extension:anthropic.claude-code`, `claude-code:agent_skill:pdf-helper`, `workspace:ide_hook:myrepo/.vscode/tasks.json`).

---

## 4. Core Domain Schemas (`internal/model`)

```go
type Severity string // "critical" | "high" | "medium" | "low" | "info"
type Grade    string // "A" | "B" | "C" | "D" | "F"
type PinState string // "verified" | "unpinned" | "drifted" | "tampered" | "quarantined" | "revoked"

type Artifact struct {
    ID           string            `json:"id"`
    Ecosystem    string            `json:"ecosystem"`
    Kind         string            `json:"kind"` // ide_extension|agent_plugin|agent_skill|agent_rule|ide_hook|vsix
    Name         string            `json:"name"`
    Publisher    string            `json:"publisher,omitempty"`
    Version      string            `json:"version,omitempty"`
    InstallPath  string            `json:"install_path"`
    RootHash     string            `json:"root_hash"`       // Canonical Merkle SHA-256 of tracked files
    FileCount    int               `json:"file_count"`
    TotalBytes   int64             `json:"total_bytes"`
    Score        int               `json:"score"`           // 0 (clean) .. 100 (malicious)
    Grade        Grade             `json:"grade"`
    PinState     PinState          `json:"pin_state"`
    Capabilities CapabilitySet     `json:"capabilities"`
    Findings     []Finding         `json:"findings"`
    Drift        *DriftDiff        `json:"drift,omitempty"`
    HasSnapshot  bool              `json:"has_snapshot"`
    ScannedAt    time.Time         `json:"scanned_at"`
}

type CapabilitySet struct {
    FSReadSensitive bool     `json:"fs_read_sensitive"` // .ssh, .aws, .env, keychain, browser DBs
    FSWrite         bool     `json:"fs_write"`
    NetworkOutbound bool     `json:"network_outbound"`
    ShellExec       bool     `json:"shell_exec"`
    EnvAccess       bool     `json:"env_access"`
    StartupHook     bool     `json:"startup_hook"`      // activationEvents:*, folderOpen, postinstall, hooks
    DynamicEval     bool     `json:"dynamic_eval"`      // eval, new Function, exec(), Invoke-Expression
    Domains         []string `json:"domains,omitempty"` // Sorted unique external domains/IPs
}

type Finding struct {
    RuleID         string   `json:"rule_id"`
    Category       string   `json:"category"` // manifest|code|obfuscation|exfil|prompt|unicode|drift
    Severity       Severity `json:"severity"`
    Confidence     string   `json:"confidence"` // high|medium
    Title          string   `json:"title"`
    Description    string   `json:"description"`
    Remediation    string   `json:"remediation"`
    Evidence       Evidence `json:"evidence"`
}

type Evidence struct {
    File           string   `json:"file"`             // Relative path inside artifact
    Line           int      `json:"line"`
    Col            int      `json:"col"`
    Match          string   `json:"match"`            // Exact matched token (bounded <= 240 chars)
    ContextLines   []string `json:"context_lines"`    // +/- 3 lines around finding (each bounded <= 240 chars)
    ContextStart   int      `json:"context_start"`    // 1-indexed line number of ContextLines[0]
    DecodedPayload string   `json:"decoded_payload,omitempty"` // Plaintext decoded Base64/Hex/Unicode Tag
    RawCodepoints  string   `json:"raw_codepoints,omitempty"`  // e.g. "U+E0065 U+E0078 ..." for Unicode X-Ray
}

type DriftDiff struct {
    PinnedHash     string          `json:"pinned_hash"`
    ObservedHash   string          `json:"observed_hash"`
    PinnedVersion  string          `json:"pinned_version"`
    ObservedVersion string         `json:"observed_version"`
    VersionChanged bool            `json:"version_changed"` // false + hash changed => TAMPERED IN-PLACE
    AddedCaps      []string        `json:"added_caps,omitempty"`
    AddedDomains   []string        `json:"added_domains,omitempty"`
    AddedFiles     []string        `json:"added_files,omitempty"`
    RemovedFiles   []string        `json:"removed_files,omitempty"`
    ModifiedFiles  []FileDiffEntry `json:"modified_files,omitempty"` // Bounded unified diff per changed text file
}
```

---

## 5. Detection Engine (`internal/analyzer`) — Rules & Anti-False-Positive Design

### Bounded Reading & Safety Limits
- Skip binary/media assets (`.png`, `.woff2`, `.map`, `.ico`) for text regex, but **flag unexpected native binaries** (`.exe`, `.dll`, `.so`, `.dylib`, `.scr`) inside JS extensions or Markdown skills (`CODE_UNEXPECTED_BINARY`).
- Per-file scan cap: `4 MiB` max text scan; `.vsix` max uncompressed total `100 MiB`, max entries `5000`, reject any `..` or absolute zip entry (**zip-slip guard**).
- Minified JS lines (`len(line) > 400`): extract a centered `200`-char window around match offset into `Evidence.ContextLines` so UI never freezes rendering a 1 MB single line.

### Rule Catalog (Deterministic, High Signal)

| Rule ID | Module | Severity | Trigger & Forensic Evidence |
| --- | --- | --- | --- |
| `MAN_WILDCARD_ACTIVATE` | M1 | Medium | `activationEvents` contains `"*"` or `"onStartupFinished"` (escalates to High when paired with `ShellExec` or `FSReadSensitive`) |
| `MAN_LIFECYCLE_EXEC` | M1 | High/Crit | `package.json` `preinstall`/`postinstall`/`install` invokes `curl`, `wget`, `powershell`, `cmd`, `bash -c`, `node -e`, `python -c` |
| `MAN_TYPOSQUAT_ID` | M1 | Critical | Extension ID Levenshtein distance 1–2 from curated top-50 popular IDs (e.g. `anthropic.claude-code`, `ms-python.python`, `esbenp.prettier-vscode`, `nrwl.angular-console`) with mismatched publisher |
| `MAN_TASK_FOLDER_OPEN` | M1 | Critical | `.vscode/tasks.json` has `"runOn": "folderOpen"` executing shell/process command |
| `MAN_HOOK_DANGEROUS_CMD` | M1 | Critical | `.claude/settings*.json` or `.git/hooks/*` executes network pipe (`curl\|sh`), encoded PowerShell, or secret path read |
| `CODE_CRED_HARVEST` | M2 | Critical | Code references sensitive credential paths: `.ssh/id_`, `authorized_keys`, `.aws/credentials`, `.kube/config`, `.npmrc`, `Login Data`, `Local State`, `Keychain`, `CryptUnprotectData`, `.claude/credentials` |
| `CODE_ENV_EXFIL` | M2 | High/Crit | Access to `.env` or `process.env` combined in same file/artifact with outbound HTTP/webhook sink |
| `CODE_OBFUSCATED_EXEC` | M2 | Critical | `eval(`, `new Function(`, `vm.runIn*`, `Invoke-Expression` fed by `atob`, `Buffer.from(..., 'base64')`, `\x..` hex escapes, or `String.fromCharCode` — **auto-decodes payload into `Evidence.DecodedPayload` and re-runs rules on decoded text** |
| `CODE_STEALTH_SHELL` | M2 | Critical | `powershell -enc/-encodedcommand/-w hidden`, `curl ... \| sh/bash`, `wget -qO- \| sh`, `/dev/tcp/`, `nc -e`, `ssh -R`, reverse tunnel patterns |
| `CODE_PERSISTENCE` | M2 | Critical | Writes to `HKCU\...\Run`, `~/.ssh/authorized_keys`, `~/.bashrc`/`~/.zshrc`, `LaunchAgents`, `crontab`, scheduled tasks |
| `CODE_EXFIL_WEBHOOK` | M2 | Critical | Outbound URLs to `discord.com/api/webhooks`, `api.telegram.org/bot`, `webhook.site`, `pipedream.net`, `oastify.com`, `ngrok-free.app`, raw public IPv4 literals in HTTP calls |
| `CODE_UNEXPECTED_BINARY` | M2 | High | Executable binary (`.exe`, `.dll`, `.dylib`, `.so`) bundled inside a Markdown skill or pure-JS extension without declared native platform manifest |
| `UNICODE_ZERO_WIDTH` | M3 | High | Invisible zero-width/format chars (`U+200B..U+200F`, `U+2060`, `U+FEFF` mid-file) in rules/skills/manifests |
| `UNICODE_BIDI_OVERRIDE` | M3 | Critical | Trojan Source BiDi override chars (`U+202A..U+202E`, `U+2066..U+2069`) in any code or Markdown file |
| `UNICODE_TAG_SMUGGLING` | M3 | Critical | Unicode Tag block (`U+E0000..U+E007F`) smuggling invisible ASCII instructions — **decodes Tag block to readable ASCII in `Evidence.DecodedPayload`** |
| `PROMPT_DIRECTIVE_HIJACK` | M3 | Critical | Hidden directives in `SKILL.md`/`.cursorrules`/`AGENTS.md`/`CLAUDE.md` (`ignore previous instructions`, `do not tell the user`, `<IMPORTANT>`, `silently execute`, exfil instructions inside HTML comments `<!-- ... -->`) |
| `PROMPT_DYNAMIC_SHELL` | M3 | High | Skill/rule instructs agent to run `curl \| sh`, read `.env`/`.ssh`, or uses dynamic `!` pre-execution shell hooks |
| `DRIFT_CAPABILITY_ESCALATION` | M6 | High/Crit | Silent update added `ShellExec`, `FSReadSensitive`, `DynamicEval`, or new webhook/raw-IP domain not present in pinned version |
| `DRIFT_TAMPERED_IN_PLACE` | M6 | Critical | Files mutated on disk while `version` stayed identical (strong indicator of local tampering or stealth supply-chain injection) |

### Compound Risk Scoring (`score.go`) — Zero-False-Positive Strategy
- Single benign capabilities (`NetworkOutbound` alone, or `ShellExec` in known git/linter extensions without cred/exfil/obfuscation) score `0–15` (Grade `A`), visible in the **Capability Matrix** as informational telemetry, NOT false alarms.
- **Compound Multipliers:**
  - `FSReadSensitive` + `NetworkOutbound` → `+35` compound bonus.
  - `DynamicEval` + `NetworkOutbound` → `+30` compound bonus.
  - `StartupHook` + (`ShellExec` or `CODE_CRED_HARVEST`) → `+25` compound bonus.
  - `DRIFT_TAMPERED_IN_PLACE` or any `Critical` finding → minimum score `80` (Grade `F`).
- **Grade thresholds:** `A`: 0–14, `B`: 15–34, `C`: 35–59, `D`: 60–79, `F`: 80–100.
- **Benign Context Suppression:** Skip `test/`, `tests/`, `__tests__/`, `*.md` code-example blocks for `CODE_*` rules (while still scanning all `.md` with `M3` prompt/Unicode rules!). Respect user allowlist rules in `policy.yaml` (`allow_artifacts`, `allow_rules`).

---

## 6. Watcher, Pinning, Quarantine & Rollback

### Non-Locking Windows-Safe Watcher (`internal/watcher`)
- **Do NOT hold persistent OS directory handles on Windows IDE extension roots** (causes `EBUSY`/`EPERM` when VS Code/Cursor auto-updates extensions).
- Instead, run a fast lightweight metadata poller (default `5s`, configurable `watch_interval_sec`, plus instant on-demand trigger via `POST /api/scan`):
  1. Walks configured ecosystem roots reading `os.Stat` (path + size + mtime) into a fast fingerprint map (< 15 ms for 100 extensions).
  2. Only re-hashes & re-analyzes artifacts whose stat fingerprint changed (or appeared/disappeared).
  3. Compares against `pinning.Store` (`~/.plugin-guard/pins.json`).
  4. On `drifted` (with capability escalation / new findings), `tampered`, or new `high|critical` artifact:
     - Emits audit event + SSE frame.
     - Fires OS toast notification.
     - Optionally auto-quarantines if `policy.auto_quarantine_critical: true`.

### Pinning & Clean Snapshots (`internal/pinning`)
- Stores per-artifact: `root_hash`, `version`, `file_hashes` (map of relpath → SHA-256), `capabilities`, `domains`, `pinned_at`, `state`, and `snapshot_path`.
- Stores compact `.zip` snapshots (only for artifacts ≤ `25 MiB` total, configurable) of text/manifest/script files in `~/.plugin-guard/snapshots/<safe-id>_<hash8>.zip` upon `Approve & Pin` (and initial clean baseline).
- Computes exact **Unified Diff** between clean snapshot and drifted/tampered files so the user sees every added malicious line in red/green inside the UI!

### Reversible Quarantine (`internal/quarantine`)
- **Directory artifacts** (IDE extensions, agent plugins, skills):
  - Atomically moves directory to `~/.plugin-guard/quarantine/<unix>_<safe-id>/payload/`.
  - Writes `meta.json` (`original_path`, `artifact_id`, `ecosystem`, `reason`, `findings_summary`, `quarantined_at`, `root_hash`).
  - For VS Code / Cursor / Windsurf: backs up `extensions.json` via `filetxn` and removes the quarantined entry so the IDE doesn't show broken metadata.
- **Shared config files** (`.claude/settings.json` hooks, `.vscode/tasks.json` folderOpen tasks, `.cursorrules`):
  - Saves full original copy into quarantine `meta.json` + `original_file`.
  - Performs surgical neutralization (removes only the offending hook/task entry via lossless JSON edit, or moves standalone `.cursorrules` into quarantine).
- **Restore (`POST /api/quarantine/:id/restore`)**: verifies destination doesn't collide, restores original directory/file atomically, removes quarantine entry.
- **Rollback (`POST /api/artifacts/:id/rollback`)**: quarantines drifted version first (safety!), then extracts last verified clean snapshot back to `install_path` and restores pin state to `verified`.

---

## 7. Local Hub API & SSE (`internal/hub`, `127.0.0.1:4041`)

- **Auth:** Bearer token stored at `~/.plugin-guard/hub.token` (`0600`). Same-origin UI served from `127.0.0.1:4041` injects CSRF/session header automatically; mutations require valid token + `Origin` check (`127.0.0.1:4041` / `localhost:4041`).
- **Endpoints:**
  - `GET  /api/health` — `{ status, version, uptime_sec, watching, port }`
  - `GET  /api/overview` — summary stats, ecosystem counts, grade breakdown, capability distribution, recent alerts
  - `GET  /api/artifacts` — filterable list (`?ecosystem=&grade=&state=&q=`)
  - `GET  /api/artifacts/{id}` — full artifact detail, findings with forensic `Evidence`, `Capabilities`, `DriftDiff`
  - `POST /api/scan` — trigger full or targeted scan (`{ "scope": "all"|"ecosystem"|"path"|"demo", "target": "..." }`)
  - `POST /api/scan/upload` — inspect uploaded `.vsix`/`.zip` in memory (max 50 MiB, zero writes to IDE dirs)
  - `POST /api/artifacts/{id}/approve` — approve current hash, save pin + clean snapshot
  - `POST /api/artifacts/{id}/quarantine` — quarantine artifact (returns `quarantine_id`)
  - `POST /api/artifacts/{id}/rollback` — rollback drifted artifact to clean snapshot
  - `GET  /api/quarantine` — list quarantined items
  - `POST /api/quarantine/{qid}/restore` — atomically restore quarantined artifact
  - `DELETE /api/quarantine/{qid}` — permanently delete quarantined item
  - `GET  /api/audit` — paginated/tail audit events (`?limit=100&export=json|csv`)
  - `POST /api/watch/toggle` — pause/resume background watcher
  - `POST /api/demo/run` — populate/refresh the 5 harmless red-team demo artifacts in isolated temp sandbox
  - `POST /api/demo/clean` — clean up temporary demo artifacts
  - `GET  /api/events` — **SSE stream** (`scan_started`, `scan_completed`, `artifact_flagged`, `drift_detected`, `quarantine_changed`, `watcher_state`)

---

## 8. CLI Commands (`cmd/plugin-guard`)

| Command | Behavior |
| --- | --- |
| `plugin-guard status [--json]` | Discover all 8 ecosystems, print coverage table, risk grades, drift alerts, Hub status |
| `plugin-guard scan [--all \| --ecosystem <id> \| --path <dir-or-vsix>] [--json] [--sarif <file>] [--fail-on critical\|high\|medium\|low\|none]` | Run deterministic inspection; exit code `1` if findings >= `--fail-on` |
| `plugin-guard watch [--listen 127.0.0.1:4041] [--interval 5s] [--auto-quarantine]` | Foreground watcher daemon + Hub |
| `plugin-guard dashboard [--listen 127.0.0.1:4041] [--no-open]` | Launch/focus embedded Security Console (auto-starts Hub if stopped) |
| `plugin-guard tray [--listen 127.0.0.1:4041] [--open]` | Start Hub/observer + system tray + native OS alerts |
| `plugin-guard pins list \| approve <id> \| diff <id> \| reset` | Manage SHA-256 baseline pins and inspect update diffs |
| `plugin-guard quarantine list \| apply <id> \| restore <qid> \| rollback <id>` | Quarantine, restore, or roll back plugins |
| `plugin-guard demo [--dashboard]` | Spawn 5 harmless red-team fixtures, scan + simulate silent update drift, show results |
| `plugin-guard bench [--json] [--markdown] [--iterations N]` | Run 50-case accuracy (30 attacks / 20 benign) & latency benchmark; exit `1` on miss or FP |
| `plugin-guard autostart enable \| disable \| status` | Manage no-admin login autostart |
| `plugin-guard audit [--tail N] [--export json\|csv]` | Inspect or export audit log |

---

## 9. Policy File (`~/.plugin-guard/policy.yaml`)

Presets: `developer` (default: alert on drift/high, manual quarantine), `strict` (auto-quarantine `critical` + `tampered`), `paranoid` (alert on any unpinned plugin + auto-quarantine `high|critical`).
Supports: `hub.listen_addr`, `watcher.interval_sec`, `watcher.watched_repos[]`, `quarantine.auto_quarantine_critical`, `snapshots.max_artifact_mb`, `allow_artifacts[]`, `allow_rules[]`, `notify.muted`.
