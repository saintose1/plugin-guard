package quarantine

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
	"github.com/saintose1/plugin-guard/internal/scanner"
	"github.com/saintose1/plugin-guard/internal/zipguard"
)

func (v *Vault) Rollback(id string) (Meta, error) {
	return v.RollbackAt(id, "")
}

func (v *Vault) RollbackAt(id, current string) (Meta, error) {
	unlock, err := v.lock()
	if err != nil {
		return Meta{}, err
	}
	defer unlock()
	var m Meta
	store, err := pinning.Open(v.Dir)
	if err != nil {
		return m, err
	}
	p, ok := store.Pins[id]
	parts := strings.SplitN(id, ":", 3)
	if !ok || len(parts) != 3 || p.SnapshotPath == "" || parts[1] == "vsix" {
		return m, errors.New("no restorable pin")
	}
	if current == "" {
		current = p.InstallPath
	}
	a, err := discover.Path(current, parts[0], parts[1])
	if err != nil {
		return m, err
	}
	if a.InstallPath != current || (current != p.InstallPath && a.ID != id) {
		return m, errors.New("rollback target changed")
	}
	a.ID = id
	if err = scanner.Inspect(&a, store, config.Policy{}); err != nil {
		return m, err
	}
	if a.PinState == "verified" {
		return m, errors.New("already verified")
	}
	info, err := os.Stat(current)
	if err != nil {
		return m, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(current), ".rollback-*")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(stage)
	m, err = v.apply(a, "rollback", true)
	if err != nil {
		return m, err
	}
	payload := filepath.Join(v.base(), m.ID, "payload")
	err = extract(stage, payload, p, info.IsDir())
	from := stage
	if !info.IsDir() {
		from = filepath.Join(stage, filepath.Base(current))
	}
	if err == nil {
		err = absent(current)
	}
	if err == nil {
		err = os.Rename(from, current)
	}
	if err != nil {
		return m, errors.Join(err, v.restore(m.ID))
	}
	return m, nil
}

func extract(stage, payload string, p model.PinRecord, directory bool) error {
	z, handle, err := zipguard.Open(p.SnapshotPath)
	if err != nil {
		return err
	}
	defer handle.Close()
	if len(z.File) > 5000 || len(p.FileHashes) > 5000 || pinning.Root(p.FileHashes) != p.RootHash {
		return errors.New("invalid snapshot baseline")
	}
	entries := map[string]*zip.File{}
	for _, f := range z.File {
		if entries[f.Name] != nil || p.FileHashes[f.Name] == "" || !f.Mode().IsRegular() {
			return fmt.Errorf("invalid snapshot entry %q", f.Name)
		}
		entries[f.Name] = f
	}
	if !directory && (len(p.FileHashes) != 1 || p.FileHashes[filepath.Base(p.InstallPath)] == "") {
		return errors.New("invalid standalone snapshot")
	}
	left := int64(zipguard.MaxExpanded)
	for name, digest := range p.FileHashes {
		if !zipguard.SafeName(name) {
			return errors.New("unsafe snapshot path")
		}
		dst := filepath.Join(stage, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return err
		}
		var r io.ReadCloser
		mode := os.FileMode(0600)
		if entry := entries[name]; entry != nil {
			if entry.UncompressedSize64 > uint64(left) {
				return errors.New("snapshot too large")
			}
			mode |= entry.Mode().Perm() & 0111
			r, err = entry.Open()
		} else {
			// Text-only snapshots may reuse an unchanged asset, never an unverified replacement.
			if pinning.Text(name) || !directory {
				return fmt.Errorf("incomplete snapshot: %s", name)
			}
			src := filepath.Join(payload, filepath.FromSlash(name))
			resolved, e := filepath.EvalSymlinks(src)
			if e != nil {
				return e
			}
			rel, e := filepath.Rel(payload, resolved)
			if e != nil || !filepath.IsLocal(rel) {
				return errors.New("unsafe asset")
			}
			st, e := os.Lstat(src)
			if e != nil || !st.Mode().IsRegular() {
				return errors.New("missing asset")
			}
			mode |= st.Mode().Perm() & 0111
			r, err = os.Open(src)
		}
		if err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			r.Close()
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, left+1))
		err = errors.Join(err, f.Close(), r.Close())
		if err != nil {
			return err
		}
		left -= n
		if left < 0 || hex.EncodeToString(h.Sum(nil)) != digest {
			return fmt.Errorf("snapshot integrity failure: %s", name)
		}
	}
	return nil
}
