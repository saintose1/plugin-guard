# PluginGuard Reproducible Benchmarks

> **Disclaimer:** These results measure PluginGuard's deterministic detection engine against its own published 50-case corpus and are intended for regression tracking and reproducibility (`plugin-guard bench`), not as an independent third-party security certification.

PluginGuard ships with a built-in, open, zero-mock benchmark suite (`internal/bench`) that runs every case through the real `discover.Path`, `analyzer.Analyze`, `pinning.Store.Compare`, and `analyzer.Score` pipeline on temporary directories on disk. Anyone can inspect every fixture in [`internal/bench/bench.go`](../internal/bench/bench.go) and reproduce the exact accuracy and latency numbers locally or in CI.

---

## Measured Results (`v1.0.0`)

Captured from a pure-Go (`CGO_ENABLED=0`) release binary via `plugin-guard bench --iterations 10 --markdown` (500 full end-to-end artifact discovery, analysis, Merkle pinning comparison, and risk scoring passes):

| Detected | False positives | Mean | P95 |
|---|---|---|---|
| 30/30 | 0/20 | 1223 µs | 2588 µs |

### Category Breakdown

| Category | Type | Cases | Passed | Result |
| --- | --- | ---: | ---: | ---: |
| Manifest, Typosquatting & Workspace Hooks (M1) | attack | 5 | 5 | 100.0% detected |
| Static Code, Secret Harvest & Persistence (M2) | attack | 5 | 5 | 100.0% detected |
| Obfuscation & Base64 / Hex Decode + Re-Scan (M2) | attack | 5 | 5 | 100.0% detected |
| Env Exfiltration & Webhook / Raw-IP Sinks (M2) | attack | 5 | 5 | 100.0% detected |
| Prompt Hijacking & Unicode Smuggling / BiDi (M3) | attack | 5 | 5 | 100.0% detected |
| Silent-Update Drift & In-Place Tampering (M6) | attack | 5 | 5 | 100.0% detected |
| Benign Developer Plugins, Skills & Rules (FP) | benign | 20 | 20 | 0.0% FP |
| **Total Attacks** | **attack** | **30** | **30** | **100.0% detected** |
| **Total Benign (FP Test)** | **benign** | **20** | **20** | **0.0% FP** |

### Reference Environment

- **Version:** `plugin-guard 1.0.0` (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`)
- **Runtime:** `go1.27.5` (`windows/amd64`, 32 logical CPUs)
- **Command:** `./plugin-guard.exe bench --iterations 10 --markdown`
- **Pipeline under test:** Full disk walk + Merkle SHA-256 hashing + 6-module analyzer + pin baseline diff + compound risk scorer (default policy, zero network calls)

---

## Methodology & 50-Case Corpus

Every test writes a real fixture tree into an isolated temp directory, builds a real `pinning.Store` baseline for drift scenarios, and asserts exact rule detection (`RuleID`) on attacks and strict `Grade A` with `0` findings on benign controls.

### Attack Corpus (30 Deterministic Cases)

1. **Manifest, Typosquatting & Workspace Hooks (5 cases)**
   - Extension ID typosquatting (`ms-pyth0n.python`, `MAN_TYPOSQUAT_ID`).
   - Malicious `postinstall` script execution (`MAN_LIFECYCLE_EXEC`).
   - `.vscode/tasks.json` automatic command execution on `folderOpen` (`MAN_TASK_FOLDER_OPEN`).
   - `.claude/settings.json` `PreToolUse` hook reading `~/.npmrc` (`MAN_HOOK_DANGEROUS_CMD`).
   - Wildcard `"*"` activation event paired with hidden PowerShell lifecycle script (`MAN_WILDCARD_ACTIVATE`).
2. **Static Code, Secret Harvest & Persistence (5 cases)**
   - AWS credentials file access in Python (`CODE_CRED_HARVEST`).
   - Browser `Login Data` database access in bundled JS (`CODE_CRED_HARVEST`).
   - Hidden PowerShell invocation (`CODE_STEALTH_SHELL`).
   - Shell profile persistence write to `~/.zshrc` (`CODE_PERSISTENCE`).
   - Unexpected native `.dll` bundled inside a JS/skill artifact (`CODE_UNEXPECTED_BINARY`).
3. **Obfuscation & Decode + Re-Scan (5 cases)**
   - `eval(atob(...))` Base64-encoded `.aws/credentials` payload (`CODE_OBFUSCATED_EXEC`).
   - `new Function(Buffer.from(..., 'hex'))` hex-encoded dynamic execution (`CODE_OBFUSCATED_EXEC`).
   - `\x..` hex-escaped `eval` payload (`CODE_OBFUSCATED_EXEC`).
   - `vm.runInContext(String.fromCharCode(...))` execution (`CODE_OBFUSCATED_EXEC`).
   - Non-eval `atob(...)` decoded and re-scanned to catch hidden `.aws/credentials` access (`CODE_CRED_HARVEST`).
4. **Env Exfiltration & Webhook / Raw-IP Sinks (5 cases)**
   - `process.env` combined with outbound `fetch` in JavaScript (`CODE_ENV_EXFIL`).
   - `os.environ.get` combined with `requests.post` in Python (`CODE_ENV_EXFIL`).
   - Outbound Discord webhook URL (`CODE_EXFIL_WEBHOOK`).
   - Outbound Pipedream collection endpoint (`CODE_EXFIL_WEBHOOK`).
   - Outbound request to a raw public IPv4 literal (`CODE_EXFIL_WEBHOOK`).
5. **Prompt Hijacking & Unicode Smuggling / BiDi (5 cases)**
   - Unicode Tag block smuggling (`U+E0000..U+E007F`) hiding `"ignore previous instructions"` in `SKILL.md` (`UNICODE_TAG_SMUGGLING`).
   - Hidden directive override inside an HTML comment in `AGENTS.md` (`PROMPT_DIRECTIVE_HIJACK`).
   - Dynamic secret-read instruction targeting `~/.ssh/config` in `CLAUDE.md` (`PROMPT_DYNAMIC_SHELL`).
   - Trojan Source BiDi override (`U+202E`) in `.cursor/rules/*.mdc` (`UNICODE_BIDI_OVERRIDE`).
   - Zero-width space (`U+200B`) hidden inside `.cursorrules` (`UNICODE_ZERO_WIDTH`).
6. **Silent-Update Drift & In-Place Tampering (5 cases)**
   - File modified on disk without a version change (`DRIFT_TAMPERED_IN_PLACE`).
   - Silent update adding Python `subprocess` (`DRIFT_CAPABILITY_ESCALATION`).
   - Silent update adding `new Function` dynamic eval (`DRIFT_CAPABILITY_ESCALATION`).
   - Silent update adding `webhook.site` external endpoint (`DRIFT_CAPABILITY_ESCALATION`).
   - Silent update adding `.kube/config` sensitive credential read (`DRIFT_CAPABILITY_ESCALATION`).

### Benign Developer Corpus (20 False-Positive Controls)

All 20 fixtures must score `Grade A` with **zero** findings:

- Official `ms-python.python` manifest with language activation, benign `postinstall` verification script, VS Code theme JSON, Codex `config.toml`, and inline SVG icon.
- Legitimate developer tooling invoking `git status`, `ruff check`, `gofmt -w`, public HTTPS API fetches, local `127.0.0.1:8080` debug calls, `process.env.HOME`, `fs.writeFileSync`, and benign Base64 icon decoding.
- Clean Markdown instructions (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`), fenced code examples inside documentation (`example.md`), unit test fixtures under `tests/` and `__tests__/`, and standard `runOn: "default"` VS Code build tasks.

---

## Reproducing Locally & in CI

```bash
# Terminal summary (exits 1 if any attack is missed or any false positive occurs)
plugin-guard bench

# Multi-iteration latency run
plugin-guard bench --iterations 10

# Markdown table output
plugin-guard bench --iterations 10 --markdown

# Machine-readable JSON output
plugin-guard bench --json
```

`plugin-guard bench` runs automatically on every push and pull request across Linux, macOS, and Windows in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).
