# Contributing to PluginGuard

Thank you for helping secure IDE extensions, AI agent plugins, skills, and workspace hooks. Contributions of bug fixes, new ecosystem adapters, detection rules, and regression tests are welcome.

## Development Prerequisites

- **Go 1.22+**
- **Pure Go invariant (`CGO_ENABLED=0`)**: Production binaries MUST compile cleanly with `CGO_ENABLED=0` across Windows, macOS, and Linux. Do not introduce CGo dependencies or unnecessary third-party modules.
- **Zero cloud or telemetry dependencies**: All analysis rules, Unicode/obfuscation decoders, and embedded console assets (`embed.FS`) must run 100% locally and deterministically.

## Running Tests & Builds

```bash
# Static analysis
go vet ./...
CGO_ENABLED=0 go vet -unsafeptr ./...

# Full unit + integration test suite with race detector
go test -v -count=1 -race ./...

# Build CLI binary (pure Go)
CGO_ENABLED=0 go build -o plugin-guard ./cmd/plugin-guard

# Build Windows silent GUI tray launcher (pure Go)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o plugin-guard-tray.exe ./cmd/plugin-guard-tray

# Run the reproducible 50-case accuracy & latency benchmark
./plugin-guard bench

# Run the 5-fixture inert Red-Team smoke test
./plugin-guard demo
```

## Adding a Detection Rule or Ecosystem Adapter

- **Ecosystem discovery** lives in [`internal/discover/discover.go`](internal/discover/discover.go):
  - Resolve OS-native paths cleanly, skip missing roots silently, and never follow symlinks outside a repository.
  - Add discovery tests in [`internal/discover/discover_test.go`](internal/discover/discover_test.go).
- **Detection modules** live in [`internal/analyzer/`](internal/analyzer/):
  - `manifest.go` (M1), `code.go` (M2), `prompt.go` (M3), `capabilities.go` (M4), `score.go` (M5), and `vsix.go` (archive inspection backed by `internal/zipguard`).
  - Keep reads bounded (`4 MiB` per file) and snippet windows bounded so minified bundles never degrade performance or freeze the UI.
  - Every new rule should include both a positive attack test and a benign false-positive control in `internal/analyzer/analyzer_test.go` (and `internal/bench/bench.go` when expanding the benchmark corpus).
- **Embedded Security Console** lives in [`internal/dashboard/static/`](internal/dashboard/static/):
  - Pure vanilla HTML/CSS/JS (zero build step, zero npm), strictly following [`docs/DESIGN.md`](docs/DESIGN.md) and CSP (`script-src 'self'`, `style-src 'self'`, no inline scripts/handlers).

## Pull Request Guidelines

- Keep PRs focused on a single feature or bug fix.
- Never commit real credentials or live malware samples—use inert synthetic fixtures.
- Confirm `go vet ./...`, `go test -count=1 -race ./...`, `CGO_ENABLED=0 go build`, and `./plugin-guard bench` (30/30 detected, 0/20 FP) pass locally before opening a PR.
- Report security vulnerabilities privately via [SECURITY.md](SECURITY.md), never in public issues or PRs.
