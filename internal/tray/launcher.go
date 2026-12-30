package tray

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func launch(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

func appArgs(url string) []string { return []string{"--app=" + url, "--window-size=1320,860"} }

func openConsole(url string) error {
	var apps []string
	switch runtime.GOOS {
	case "windows":
		for _, path := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
			for _, name := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
				if dir := os.Getenv(name); filepath.IsAbs(dir) {
					apps = append(apps, filepath.Join(dir, path))
				}
			}
		}
	case "darwin":
		apps = []string{"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
	default:
		apps = []string{"microsoft-edge", "google-chrome", "chromium", "chromium-browser"}
	}
	for _, app := range apps {
		if err := launch(app, appArgs(url)...); err == nil {
			return nil
		}
	}
	if runtime.GOOS == "windows" {
		return launch(filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", url)
	}
	return openDefault(url)
}

func openDefault(target string) error {
	if runtime.GOOS == "darwin" {
		return launch("/usr/bin/open", target)
	}
	if runtime.GOOS == "windows" {
		return launch(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), target)
	}
	return launch("xdg-open", target)
}

func openFolder(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return openDefault(path)
}
