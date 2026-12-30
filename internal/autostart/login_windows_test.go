package autostart

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestIsolatedRegistry(t *testing.T) {
	if Name != "PluginGuard" {
		t.Fatal(Name)
	}
	path := fmt.Sprintf(`Software\PluginGuardTest-%d-%d`, os.Getpid(), time.Now().UnixNano())
	value := `"C:\Temporary Test\plugin-guard-tray.exe"`
	if err := register(path, value); err != nil {
		t.Fatal(err)
	}
	defer func() {
		name, _ := syscall.UTF16PtrFromString(path)
		rc, _, _ := registry.NewProc("RegDeleteKeyW").Call(syscall.HKEY_CURRENT_USER, uintptr(unsafe.Pointer(name)))
		if rc != 0 {
			t.Error(syscall.Errno(rc))
		}
	}()
	if got, err := query(path); err != nil || got != value {
		t.Fatal(got, err)
	}
	if err := unregister(path); err != nil {
		t.Fatal(err)
	}
	if _, err := query(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
