package tray

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/saintose1/plugin-guard/internal/notify"
)

func TestNativeResources(t *testing.T) {
	if mutexName != `Local\PluginGuardTrayMutex` {
		t.Fatal(mutexName)
	}
	if unsafe.Sizeof(uintptr(0)) == 8 && unsafe.Sizeof(iconData{}) != 976 {
		t.Fatal(unsafe.Sizeof(iconData{}))
	}
	n := native{}
	defer n.releaseIcons()
	if err := n.loadIcons(); err != nil {
		t.Fatal(err)
	}
	var text [4]uint16
	copyText(text[:], "ab😀")
	if syscall.UTF16ToString(text[:]) != "ab" {
		t.Fatal(text)
	}
}

// Opt in on a desktop so ordinary test runs do not register a shell icon.
func TestNativeLoop(t *testing.T) {
	if os.Getenv("PLUGIN_GUARD_NATIVE_TEST") != "1" {
		t.Skip("requires an interactive Windows shell")
	}
	home, p := testSetup(t)
	h, exists, err := acquire()
	if err != nil || exists {
		t.Fatal("mutex", err, exists)
	}
	defer syscall.CloseHandle(h)
	c, err := connect(context.Background(), home, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	opened := make(chan string, 4)
	c.open = func(url string) error { opened <- url; return nil }
	n := native{c: c, queue: make(chan notify.Message, 4)}
	done := make(chan error, 1)
	go func() { done <- n.loop(true, false) }()
	await(t, func() bool { return c.snapshot().Online })
	if err = platformRun(context.Background(), home, p, false); err != nil {
		t.Fatal(err)
	}
	select {
	case url := <-opened:
		if url != c.base {
			t.Fatal(url)
		}
	case <-time.After(time.Second):
		t.Fatal("missing second-launch action")
	}
	post.Call(n.hwnd, wmCallback, 1, 0x202)
	select {
	case <-opened:
	case <-time.After(time.Second):
		t.Fatal("left click")
	}
	post.Call(n.hwnd, wmClose, 0, 0)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tray failed to exit")
	}
}
