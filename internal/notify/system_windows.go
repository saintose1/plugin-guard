package notify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Standalone watcher fallback. The GUI sends balloons on its existing Shell_NotifyIcon.
func System(m Message) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	const script = `Add-Type -AssemblyName System.Windows.Forms
 $n = New-Object System.Windows.Forms.NotifyIcon
 try {
 $n.Icon = [System.Drawing.SystemIcons]::Shield
 $n.Visible = $true
 $n.ShowBalloonTip(5000,$env:PLUGIN_GUARD_TITLE,$env:PLUGIN_GUARD_BODY,[System.Windows.Forms.ToolTipIcon]::Warning)
 Start-Sleep -Seconds 4
 } finally { $n.Dispose() }`
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	cmd.Env = append(os.Environ(), "PLUGIN_GUARD_TITLE="+m.Title, "PLUGIN_GUARD_BODY="+m.Body)
	_ = cmd.Run()
}
