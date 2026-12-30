//go:build !windows

package autostart

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/saintose1/plugin-guard/internal/filetxn"
)

func entryPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", "io.pluginguard.tray.plist"), nil
	case "linux":
		dir := os.Getenv("XDG_CONFIG_HOME")
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(home, ".config")
		}
		return filepath.Join(dir, "autostart", "plugin-guard.desktop"), nil
	}
	return "", errors.New("unsupported login platform")
}

func read(path string) (string, error) { b, err := os.ReadFile(path); return string(b), err }

func write(path, content string) error {
	return filetxn.Write(path, func(w io.Writer) error { _, err := io.WriteString(w, content); return err })
}

func remove(path string) error { return os.Remove(path) }
