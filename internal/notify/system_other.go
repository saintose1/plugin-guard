//go:build !windows

package notify

import (
	"context"
	"os/exec"
	"runtime"
	"time"
)

func System(m Message) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if runtime.GOOS == "darwin" {
		_ = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", m.Title, m.Body).Run()
		return
	}
	_ = exec.CommandContext(ctx, "notify-send", "--", m.Title, m.Body).Run()
}
