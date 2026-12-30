# PluginGuard — Agent Working Rules

## Project Identity
- **Repo:** `github.com/saintose1/plugin-guard` (sibling to `MCP-Guard`; runs side-by-side with zero conflicts).
- **Stack:** Pure Go (`Go 1.22+`, `CGO_ENABLED=0`), minimal deps (`gopkg.in/yaml.v3` only unless justified), embedded vanilla HTML/CSS/JS console (`embed.FS`).
- **Binaries:**
  - `plugin-guard` (`cmd/plugin-guard`) — CLI, scanner, watcher daemon, Hub, quarantine, bench, demo.
  - `plugin-guard-tray.exe` (`cmd/plugin-guard-tray`, `-ldflags="-H=windowsgui"`) — silent Windows GUI tray launcher.
- **Runtime Boundaries:**
  - Hub address: `127.0.0.1:4041` (never `4040` — reserved for MCP-Guard).
  - State dir: `~/.plugin-guard/` (`policy.yaml`, `pins.json`, `audit.jsonl`, `hub.token`, `quarantine/`, `snapshots/`).
  - Zero cloud LLM calls; 100% local, deterministic, offline-first.

## Read Only What Your Phase Needs (Save Tokens)
- `docs/SPEC.md` — full architecture, schemas, detection rules, watcher/quarantine logic, Hub REST/SSE API, CLI spec.
- `docs/DESIGN.md` — `unslop` visual direction, tokens, layouts, forensic X-Ray UX (read in Phase 3 & Phase 5).
- `docs/PLAN.md` — 5-phase roadmap, model assignments, per-phase DoD and handoff checks.

## Non-Negotiable Quality Gates
Before finishing any phase:
1. `go vet ./...` — 0 warnings.
2. `go test -race ./...` — 100% pass, zero data races.
3. `CGO_ENABLED=0 go build ./cmd/plugin-guard` (and `cmd/plugin-guard-tray` from Phase 4+) — builds cleanly.
4. Security invariants enforced: zip-slip guard on `.vsix`/`.zip`, symlink loop guard, bounded line/file reads on minified bundles, atomic file writes (`filetxn`), never hold persistent OS directory locks on Windows IDE folders.
5. UI strictly follows `docs/DESIGN.md` (`unslop` rules — zero AI slop).
