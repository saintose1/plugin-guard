package filetxn

import (
	"io"
	"os"
	"path/filepath"
	"time"
)

func Write(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pg-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func Backup(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	dst := path + "." + time.Now().UTC().Format("20060102T150405.000000000Z") + ".bak"
	return dst, Write(dst, func(w io.Writer) error { _, err := io.Copy(w, f); return err })
}

// Lock serializes short state transactions across the CLI, tray and Hub.
func Lock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return lock(filepath.Join(dir, "state.lock"))
}

// CheckCanonical rejects redirected paths after discovery, including changed parents.
func CheckCanonical(path string) error {
	actual, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(path, actual); err != nil || rel != "." {
		return &os.PathError{Op: "redirected path", Path: path, Err: os.ErrInvalid}
	}
	return nil
}

func OpenRegular(path string, info os.FileInfo) (*os.File, error) {
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	if err := CheckCanonical(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, &os.PathError{Op: "file changed", Path: path, Err: os.ErrInvalid}
	}
	return f, nil
}
