package quarantine

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/saintose1/plugin-guard/internal/analyzer"
	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/filetxn"
	"github.com/saintose1/plugin-guard/internal/model"
)

type Vault struct {
	Dir string
}

type Meta struct {
	Kind         string    `json:"kind"`
	ID           string    `json:"quarantine_id"`
	ArtifactID   string    `json:"artifact_id"`
	Ecosystem    string    `json:"ecosystem"`
	OriginalPath string    `json:"original_path"`
	Reason       string    `json:"reason"`
	Findings     []string  `json:"findings_summary"`
	Time         time.Time `json:"quarantined_at"`
	RootHash     string    `json:"root_hash"`
	EditedHash   string    `json:"edited_hash,omitempty"`
	RegistryHash string    `json:"registry_hash,omitempty"`
	BackupHash   string    `json:"backup_hash,omitempty"`
}

var invalid = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func write(path string, b []byte) error {
	return filetxn.Write(path, func(w io.Writer) error { _, err := w.Write(b); return err })
}

func read(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return nil, fmt.Errorf("unsafe configuration file: %s", path)
	}
	return os.ReadFile(path)
}

func replace(path string, old, next []byte) error {
	current, err := read(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, old) {
		return fmt.Errorf("concurrent edit: %s", path)
	}
	return write(path, next)
}

func absent(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("destination occupied: %s", path)
}

func (v *Vault) base() string { return filepath.Join(v.Dir, "quarantine") }
func (v *Vault) lock() (func(), error) {
	unlock, err := filetxn.Lock(v.Dir)
	if err != nil {
		return nil, err
	}
	if st, e := os.Lstat(v.base()); e != nil && !errors.Is(e, os.ErrNotExist) || e == nil && !st.IsDir() {
		unlock()
		return nil, errors.New("invalid quarantine directory")
	}
	return unlock, nil
}

func (v *Vault) load(id string) (Meta, string, error) {
	var m Meta
	if id == "" || id == "." || id == ".." || invalid.MatchString(id) || !filepath.IsLocal(id) {
		return m, "", errors.New("invalid quarantine ID")
	}
	dir := filepath.Join(v.base(), id)
	info, err := os.Lstat(dir)
	if err != nil {
		return m, "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return m, "", errors.New("invalid quarantine entry")
	}
	b, err := read(filepath.Join(dir, "meta.json"))
	if err != nil {
		return m, "", err
	}
	if err = json.Unmarshal(b, &m); err != nil {
		return m, "", err
	}
	if m.ID != id || !filepath.IsAbs(m.OriginalPath) {
		return m, "", errors.New("invalid quarantine metadata")
	}
	return m, dir, nil
}

func (v *Vault) List() ([]Meta, error) {
	unlock, err := v.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	out := []Meta{}
	entries, err := os.ReadDir(v.base())
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, d := range entries {
		if !d.IsDir() {
			continue
		}
		m, _, err := v.load(d.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func (v *Vault) Delete(id string) error {
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	_, dir, err := v.load(id)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func (v *Vault) Apply(a model.Artifact, reason string) (Meta, error) {
	unlock, err := v.lock()
	if err != nil {
		return Meta{}, err
	}
	defer unlock()
	return v.apply(a, reason, false)
}

// Validate both the reviewed target and the isolated copy before restoring it.
func verify(path string, m *Meta) error {
	if err := filetxn.CheckCanonical(path); err != nil {
		return err
	}
	a, err := discover.Path(path, m.Ecosystem, m.Kind)
	if err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		a.Files = []string{filepath.Base(m.OriginalPath)}
	} else {
		if err = filepath.WalkDir(path, func(_ string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.IsDir() && !d.Type().IsRegular() {
				return errors.New("unsafe link or special file in quarantine target")
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err = analyzer.Analyze(&a, config.Policy{}); err != nil {
		return err
	}
	if m.RootHash != "" && a.RootHash != m.RootHash {
		return errors.New("quarantine content changed")
	}
	m.RootHash = a.RootHash
	return nil
}

func (v *Vault) apply(a model.Artifact, reason string, rollback bool) (Meta, error) {
	now := time.Now().UTC()
	safe := invalid.ReplaceAllString(a.ID, "_")
	id := fmt.Sprintf("%d_%s", now.UnixNano(), safe[:min(110, len(safe))])
	m := Meta{Kind: a.Kind, ID: id, Time: now, Reason: reason, ArtifactID: a.ID, Ecosystem: a.Ecosystem, OriginalPath: a.InstallPath, RootHash: a.RootHash}
	for _, f := range a.Findings {
		m.Findings = append(m.Findings, f.RuleID)
	}
	path := a.InstallPath
	info, err := os.Lstat(path)
	if err != nil {
		return m, err
	}
	if !filepath.IsAbs(path) || (!info.IsDir() && !info.Mode().IsRegular()) || filepath.Dir(path) == path {
		return m, errors.New("unsafe quarantine target")
	}
	if rel, err := filepath.Rel(path, v.Dir); err == nil && filepath.IsLocal(rel) {
		return m, errors.New("target contains state directory")
	}
	if rel, err := filepath.Rel(v.Dir, path); err == nil && filepath.IsLocal(rel) {
		return m, errors.New("cannot quarantine state")
	}
	if err = verify(path, &m); err != nil {
		return m, err
	}
	if err = os.MkdirAll(v.base(), 0700); err != nil {
		return m, err
	}
	dir := filepath.Join(v.base(), id)
	if err = os.Mkdir(dir, 0700); err != nil {
		return m, err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	var old, next []byte
	var registry string
	base := strings.ToLower(info.Name())
	kind := ""
	if !info.IsDir() && !rollback {
		switch {
		case base == "tasks.json":
			kind = "tasks"
		case strings.HasPrefix(base, "settings") && strings.HasSuffix(base, ".json"):
			kind = "hooks"
		case a.Kind == "npm_script" || base == "config.toml" || base == "package.json":
			return m, errors.New("unsupported shared configuration")
		}
	}
	if kind != "" {
		old, err = read(path)
		if err != nil {
			return m, err
		}
		var n int
		next, n, err = edit(old, kind, a)
		if err != nil {
			return m, err
		}
		if n == 0 {
			return m, errors.New("no dangerous entries to remove")
		}
		if err = write(filepath.Join(dir, "original_file"), old); err != nil {
			return m, err
		}
		m.EditedHash = hash(next)
		m.BackupHash = hash(old)
	} else if info.IsDir() && !rollback && a.Kind == "ide_extension" && (a.Ecosystem == "vscode" || a.Ecosystem == "cursor" || a.Ecosystem == "windsurf") {
		registry = filepath.Join(filepath.Dir(path), "extensions.json")
		old, err = read(registry)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return m, err
		}
		if err == nil {
			var n int
			next, n, err = edit(old, "registry", a)
			if err != nil {
				return m, err
			}
			if n > 0 {
				if _, err = filetxn.Backup(registry); err != nil {
					return m, err
				}
				if err = write(filepath.Join(dir, "extensions.json"), old); err != nil {
					return m, err
				}
				m.RegistryHash = hash(next)
				m.BackupHash = hash(old)
			}
		}
	}
	if err = filetxn.Write(filepath.Join(dir, "meta.json"), func(w io.Writer) error { return json.NewEncoder(w).Encode(m) }); err != nil {
		return m, err
	}
	if kind != "" {
		if err = replace(path, old, next); err != nil {
			return m, err
		}
		keep = true
		return m, nil
	}
	payload := filepath.Join(dir, "payload")
	if err = os.Rename(path, payload); err != nil {
		return m, err
	}
	keep = true
	if m.RegistryHash != "" {
		if err = replace(registry, old, next); err != nil {
			undo := absent(path)
			if undo == nil {
				undo = os.Rename(payload, path)
			}
			keep = undo != nil
			return m, errors.Join(err, undo)
		}
	}
	return m, nil
}

func (v *Vault) Restore(id string) error {
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return v.restore(id)
}

func (v *Vault) restore(id string) error {
	m, dir, err := v.load(id)
	if err != nil {
		return err
	}
	path := m.OriginalPath
	if err = filetxn.CheckCanonical(filepath.Dir(path)); err != nil {
		return err
	}
	if filepath.Clean(path) != path || filepath.Dir(path) == path || m.RootHash == "" && m.EditedHash == "" {
		return errors.New("unsafe restore destination or missing digest")
	}
	if rel, e := filepath.Rel(v.Dir, path); e == nil && filepath.IsLocal(rel) {
		return errors.New("cannot restore into state directory")
	}
	var old, backup []byte
	target, src, expected := path, "original_file", m.EditedHash
	if m.RegistryHash != "" {
		target, src, expected = filepath.Join(filepath.Dir(path), "extensions.json"), "extensions.json", m.RegistryHash
	}
	if expected != "" {
		old, err = read(target)
		if err != nil {
			return err
		}
		backup, err = read(filepath.Join(dir, src))
		if err != nil {
			return err
		}
		if hash(old) != expected || hash(backup) != m.BackupHash {
			return errors.New("configuration changed since quarantine, refusing to overwrite")
		}
	}
	if m.EditedHash != "" {
		if err = replace(path, old, backup); err != nil {
			return err
		}
	} else {
		if err = absent(path); err != nil {
			return err
		}
		payload := filepath.Join(dir, "payload")
		if err = verify(payload, &m); err != nil {
			return err
		}
		if err = absent(path); err != nil {
			return err
		}
		if err = os.Rename(payload, path); err != nil {
			return err
		}
		if expected != "" {
			if err = replace(target, old, backup); err != nil {
				return errors.Join(err, os.Rename(path, payload))
			}
		}
	}
	return os.RemoveAll(dir)
}
