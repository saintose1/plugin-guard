// Package autostart manages only PluginGuard's per-user login entry.
package autostart

import (
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
)

const Name = "PluginGuard"

type Status struct {
	Enabled    bool
	Registered bool
	Location   string
}

func target() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		exe = filepath.Join(filepath.Dir(exe), "plugin-guard-tray.exe")
	}
	return exe, nil
}

func render(platform, exe string) (string, error) {
	if strings.ContainsAny(exe, "\r\n\x00") || exe == "" {
		return "", errors.New("invalid login executable path")
	}
	if platform == "windows" {
		if strings.ContainsRune(exe, '"') || len(utf16.Encode([]rune(exe)))+2 > 260 {
			return "", errors.New("invalid Windows Run command")
		}
		return `"` + exe + `"`, nil
	}
	tray := filepath.Base(exe) == "plugin-guard-tray"
	switch platform {
	case "darwin":
		arg := "<string>tray</string>"
		if tray {
			arg = ""
		}
		return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>io.pluginguard.tray</string>
<key>ProgramArguments</key><array><string>%s</string>%s</array>
<key>RunAtLoad</key><true/>
</dict></plist>
`, html.EscapeString(exe), arg), nil
	case "linux":
		// Desktop Exec quoting is applied after desktop-entry string unescaping.
		text := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "\\$", "\x60", "\\\x60", "%", "%%").Replace(exe)
		text = strings.ReplaceAll(text, `\`, `\\`)
		arg := " tray"
		if tray {
			arg = ""
		}
		return fmt.Sprintf("[Desktop Entry]\nType=Application\nName=PluginGuard\nExec=\"%s\"%s\nTerminal=false\n", text, arg), nil
	}
	return "", errors.New("unsupported login platform")
}

func GetStatus() (Status, error) {
	location, err := entryPath()
	if err != nil {
		return Status{}, err
	}
	st := Status{Location: location}
	data, err := read(location)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Registered = true
	exe, err := target()
	if err != nil {
		return st, err
	}
	expected, err := render(runtime.GOOS, exe)
	if err != nil {
		return st, err
	}
	info, err := os.Stat(exe)
	st.Enabled = err == nil && info.Mode().IsRegular() && data == expected
	return st, nil
}

func Set(enable bool) error {
	location, err := entryPath()
	if err != nil {
		return err
	}
	if !enable {
		err = remove(location)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	exe, err := target()
	if err != nil {
		return err
	}
	st, err := os.Stat(exe)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || !filepath.IsAbs(exe) {
		return fmt.Errorf("invalid login executable %q", exe)
	}
	content, err := render(runtime.GOOS, exe)
	if err != nil {
		return err
	}
	return write(location, content)
}
