package tray

import (
	"debug/pe"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Optional installed-binary test. Use isolated state and close only windows owned by our children.
func TestSideBySide(t *testing.T) {
	sibling := os.Getenv("PLUGIN_GUARD_TEST_MCP_TRAY")
	if sibling == "" {
		t.Skip("requires built Windows tray binaries")
	}
	pg, err := filepath.Abs("../../plugin-guard-tray.exe")
	if err != nil {
		t.Fatal(err)
	}
	file, err := pe.Open(pg)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	optional, ok := file.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || optional.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_GUI {
		t.Fatal("expected GUI subsystem")
	}
	home := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(key, home)
	}
	mutexExists := func(name string) bool {
		h, _, _ := kernel.NewProc("OpenMutexW").Call(0x100000, 0, uintptr(unsafe.Pointer(wide(name))))
		if h == 0 {
			return false
		}
		syscall.CloseHandle(syscall.Handle(h))
		return true
	}
	getPID := user.NewProc("GetWindowThreadProcessId")
	type app struct {
		exe, class, mutex string
		port              int
		pid               int
	}
	apps := []app{{sibling, "MCPGuardTrayWindowClass", `Local\MCPGuardTraySingleInstance`, 4040, 0}, {pg, windowClass, mutexName, 4041, 0}}
	for _, a := range apps {
		if mutexExists(a.mutex) {
			t.Fatalf("%s is already running", a.exe)
		}
	}
	for i := range apps {
		a := &apps[i]
		cmd := exec.Command(a.exe)
		cmd.Dir = home
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		a.pid = cmd.Process.Pid
		ch := make(chan error, 1)
		go func() { ch <- cmd.Wait() }()
		class := wide(a.class)
		var window uintptr
		t.Cleanup(func() {
			if window != 0 {
				var pid uint32
				getPID.Call(window, uintptr(unsafe.Pointer(&pid)))
				if int(pid) == a.pid {
					post.Call(window, wmClose, 0, 0)
				}
			}
			select {
			case err := <-ch:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(8 * time.Second):
				t.Errorf("timeout closing test PID %d", a.pid)
			}
			if mutexExists(a.mutex) {
				t.Errorf("mutex still held: %s", a.mutex)
			}
		})
		await(t, func() bool {
			h, _, _ := findWindow.Call(uintptr(unsafe.Pointer(class)), 0)
			var pid uint32
			getPID.Call(h, uintptr(unsafe.Pointer(&pid)))
			if int(pid) != a.pid {
				return false
			}
			window = h
			return mutexExists(a.mutex)
		})
	}
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "netstat.exe"), "-ano", "-p", "tcp")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		found := false
		for _, line := range strings.Split(string(b), "\n") {
			cols := strings.Fields(line)
			if len(cols) == 5 && cols[1] == fmt.Sprintf("127.0.0.1:%d", a.port) && cols[2] == "0.0.0.0:0" && cols[4] == fmt.Sprint(a.pid) {
				t.Logf("%s %s %s", filepath.Base(a.exe), a.mutex, strings.TrimSpace(line))
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing listener for %s", a.exe)
		}
	}
	for _, name := range []string{".plugin-guard", ".mcp-guard"} {
		if _, err = os.Stat(filepath.Join(home, name, "hub.token")); err != nil {
			t.Error(err)
		}
	}
}
