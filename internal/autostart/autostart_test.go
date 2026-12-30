package autostart

import (
	"strings"
	"testing"
)

func TestLoginCommands(t *testing.T) {
	for _, c := range []struct{ platform, exe, want string }{
		{"windows", `C:\Программы и данные\plugin-guard-tray.exe`, `"C:\Программы и данные\plugin-guard-tray.exe"`},
		{"linux", "/opt/100% Test/plugin-guard", `Exec="/opt/100%% Test/plugin-guard" tray`},
		{"darwin", "/opt/a&b/plugin-guard", "<string>/opt/a&amp;b/plugin-guard</string><string>tray</string>"},
	} {
		got, err := render(c.platform, c.exe)
		if err != nil || !strings.Contains(got, c.want) || strings.Contains(strings.ToLower(got), "mcp") {
			t.Fatal(got, err)
		}
		if _, err = render(c.platform, "a\nb"); err == nil {
			t.Fatal("accepted newline")
		}
	}
	if _, err := render("windows", strings.Repeat("x", 259)); err == nil {
		t.Fatal("long command")
	}
}
