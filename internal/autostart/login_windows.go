package autostart

import (
	"fmt"
	"syscall"
	"unsafe"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

var (
	registry    = syscall.NewLazyDLL("advapi32.dll")
	createKey   = registry.NewProc("RegCreateKeyExW")
	setValue    = registry.NewProc("RegSetValueExW")
	deleteValue = registry.NewProc("RegDeleteValueW")
)

func entryPath() (string, error) { return `HKCU\` + runKey + `\` + Name, nil }

func open(path string, access uint32) (syscall.Handle, error) {
	key, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	err = syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, key, 0, access, &h)
	return h, err
}

func read(_ string) (string, error) { return query(runKey) }

func write(_, command string) error { return register(runKey, command) }

func remove(_ string) error { return unregister(runKey) }

func query(path string) (string, error) {
	h, err := open(path, syscall.KEY_QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)
	name, _ := syscall.UTF16PtrFromString(Name)
	var data [261]uint16
	var kind uint32
	size := uint32(unsafe.Sizeof(data))
	err = syscall.RegQueryValueEx(h, name, nil, &kind, (*byte)(unsafe.Pointer(&data[0])), &size)
	if err != nil {
		return "", err
	}
	if kind != syscall.REG_SZ || size%2 != 0 || size < 2 || data[size/2-1] != 0 {
		return "", fmt.Errorf("invalid %s Run value", Name)
	}
	value := syscall.UTF16ToString(data[:])
	units, _ := syscall.UTF16FromString(value)
	if len(units)*2 != int(size) {
		return "", fmt.Errorf("invalid %s Run command length", Name)
	}
	return value, nil
}

func register(path, command string) error {
	key, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	value, err := syscall.UTF16FromString(command)
	if err != nil {
		return err
	}
	name, _ := syscall.UTF16PtrFromString(Name)
	var h syscall.Handle
	rc, _, _ := createKey.Call(syscall.HKEY_CURRENT_USER, uintptr(unsafe.Pointer(key)), 0, 0, 0, syscall.KEY_SET_VALUE, 0, uintptr(unsafe.Pointer(&h)), 0)
	if rc != 0 {
		return syscall.Errno(rc)
	}
	defer syscall.RegCloseKey(h)
	rc, _, _ = setValue.Call(uintptr(h), uintptr(unsafe.Pointer(name)), 0, syscall.REG_SZ, uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)*2))
	if rc != 0 {
		return syscall.Errno(rc)
	}
	return nil
}

func unregister(path string) error {
	h, err := open(path, syscall.KEY_SET_VALUE)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)
	name, _ := syscall.UTF16PtrFromString(Name)
	rc, _, _ := deleteValue.Call(uintptr(h), uintptr(unsafe.Pointer(name)))
	if rc != 0 {
		return syscall.Errno(rc)
	}
	return nil
}
