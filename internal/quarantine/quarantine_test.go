package quarantine

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
	"github.com/saintose1/plugin-guard/internal/scanner"
)

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDirectory(t *testing.T) {
	for _, eco := range []string{"vscode", "cursor", "windsurf"} {
		v := Vault{Dir: t.TempDir()}
		dir := t.TempDir()
		path := filepath.Join(dir, "abc.test-1")
		reg := filepath.Join(dir, "extensions.json")
		original := `[{"identifier":{"id":"abc.other"}}, {"relativeLocation":"abc.test-1"},{"relativeLocation":"abc.test-2"}]`
		put(t, reg, original)
		put(t, filepath.Join(path, "index.js"), "\x00exact")
		a := model.Artifact{ID: eco + ":ide_extension:abc.test", InstallPath: path, Kind: "ide_extension", Ecosystem: eco}
		m, err := v.Apply(a, "test")
		if err != nil {
			t.Fatal(err)
		}
		if err = absent(path); err != nil || strings.Contains(get(t, reg), "test-1") || !strings.Contains(get(t, reg), "test-2") {
			t.Fatal(err)
		}
		matches, _ := filepath.Glob(reg + ".*.bak")
		if len(matches) != 1 || get(t, matches[0]) != original {
			t.Fatal(matches)
		}
		put(t, path, "collision")
		if v.Restore(m.ID) == nil || get(t, path) != "collision" {
			t.Fatal("overwritten")
		}
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err = v.Restore(m.ID); err != nil {
			t.Fatal(err)
		}
		if get(t, reg) != original || get(t, filepath.Join(path, "index.js")) != "\x00exact" {
			t.Fatal("not restored")
		}
		if err = v.Delete(".."); err == nil {
			t.Fatal("unsafe ID")
		}
	}
}

func TestSurgery(t *testing.T) {
	for name, data := range map[string]string{
		".vscode/tasks.json":          "{ // keep\n" + `"other": 1.2300, "tasks":[{"command":"drop","runOptions":{"runOn":"folderOpen"}}, {"command":"safe"},],}`,
		".claude/settings.local.json": `{"other": 1.2300,"hooks":{"PreToolUse":[{"matcher":"a","hooks":[{"command":"safe"},{"command":"cat ~/.npmrc # drop"}]}]}}`,
	} {
		path := filepath.Join(t.TempDir(), name)
		put(t, path, data)
		v := Vault{Dir: t.TempDir()}
		m, err := v.Apply(model.Artifact{ID: "test", InstallPath: path}, "test")
		if err != nil {
			t.Fatal(err)
		}
		b := get(t, path)
		if strings.Contains(b, "drop") || !strings.Contains(b, "safe") || !strings.Contains(b, "1.2300") {
			t.Fatal(b)
		}
		put(t, path, b+" ")
		if v.Restore(m.ID) == nil {
			t.Fatal("clobbered concurrent edit")
		}
		put(t, path, b)
		if err = v.Restore(m.ID); err != nil || get(t, path) != data {
			t.Fatal(err)
		}
	}
}

func TestRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "extension")
	v := Vault{Dir: filepath.Join(dir, "state")}
	store, err := pinning.Open(v.Dir)
	if err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(path, "package.json")
	original := `{"name":"test","version":"1"}`
	put(t, pkg, original)
	put(t, filepath.Join(path, "main.js"), "hello\r\n")
	put(t, filepath.Join(path, "img.png"), "asset")
	scan := func() model.Artifact {
		a, err := discover.Path(path, "cursor", "ide_extension")
		if err != nil {
			t.Fatal(err)
		}
		if err = scanner.Inspect(&a, store, config.Policy{}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := scan()
	if err = store.Approve(a, 25<<20); err != nil {
		t.Fatal(err)
	}
	put(t, pkg, `{"name":"test","version":"2"}`)
	put(t, filepath.Join(path, "new.js"), "untrusted")
	if scan().PinState != "drifted" {
		t.Fatal("expected drift")
	}
	m, err := v.Rollback(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if scan().PinState != "verified" || get(t, pkg) != original || get(t, filepath.Join(path, "main.js")) != "hello\r\n" {
		t.Fatal("bad recovery")
	}
	if get(t, filepath.Join(v.base(), m.ID, "payload", "new.js")) != "untrusted" {
		t.Fatal("missing quarantine")
	}
	put(t, filepath.Join(path, "img.png"), "different")
	if _, err = v.Rollback(a.ID); err == nil || get(t, filepath.Join(path, "img.png")) != "different" {
		t.Fatal("corrupt asset accepted or data lost")
	}
}

func TestArrayEdits(t *testing.T) {
	for _, in := range []string{`[{"relativeLocation":"bad"}]`, `[{"relativeLocation":"bad"}, {"relativeLocation":"bad"},]`, `[{},{"relativeLocation":"bad"},{}]`} {
		b, n, err := edit([]byte(in), "registry", model.Artifact{InstallPath: "bad"})
		if err != nil || n == 0 || bytes.Contains(b, []byte("bad")) {
			t.Fatal(string(b), err)
		}
	}
}

func TestVaultIntegrityAndConcurrentRestore(t *testing.T) {
	dir, path := t.TempDir(), filepath.Join(t.TempDir(), "plugin")
	file := filepath.Join(path, "app.js")
	put(t, file, "reviewed")
	v := Vault{Dir: dir}
	a, err := discover.Path(path, "workspace", "ide_extension")
	if err != nil {
		t.Fatal(err)
	}
	s, err := pinning.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = scanner.Inspect(&a, s, config.Policy{}); err != nil {
		t.Fatal(err)
	}
	put(t, file, "replaced")
	if _, err = v.Apply(a, "test"); err == nil {
		t.Fatal("stale target accepted")
	}
	put(t, file, "reviewed")
	m, err := v.Apply(a, "test")
	if err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(v.base(), m.ID, "payload", "app.js")
	put(t, stored, "modified")
	if v.Restore(m.ID) == nil || absent(path) != nil {
		t.Fatal("tampered backup restored")
	}
	put(t, stored, "reviewed")
	out := make(chan error, 2)
	for range 2 {
		go func() { out <- (&Vault{Dir: dir}).Restore(m.ID) }()
	}
	if (<-out == nil) == (<-out == nil) || get(t, file) != "reviewed" {
		t.Fatal("expected exactly one restore")
	}
}
