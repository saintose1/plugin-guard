package tray

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/saintose1/plugin-guard/internal/autostart"
	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/notify"
)

const (
	mutexName   = `Local\PluginGuardTrayMutex`
	windowClass = "PluginGuardTrayWindow"
	wmDestroy   = 2
	wmClose     = 16
	wmCallback  = 0x8001
	wmRefresh   = 0x8002
	wmAlert     = 0x8003
	wmOpen      = 0x8004
	nimAdd      = 0
	nimModify   = 1
	nimDelete   = 2
	nifMessage  = 1
	nifIcon     = 2
	nifTip      = 4
	nifInfo     = 16
)

var (
	kernel          = syscall.NewLazyDLL("kernel32.dll")
	user            = syscall.NewLazyDLL("user32.dll")
	shell           = syscall.NewLazyDLL("shell32.dll")
	createMutex     = kernel.NewProc("CreateMutexW")
	module          = kernel.NewProc("GetModuleHandleW")
	registerClass   = user.NewProc("RegisterClassExW")
	unregisterClass = user.NewProc("UnregisterClassW")
	createWindow    = user.NewProc("CreateWindowExW")
	findWindow      = user.NewProc("FindWindowW")
	destroyWindow   = user.NewProc("DestroyWindow")
	registerMsg     = user.NewProc("RegisterWindowMessageW")
	defaultProc     = user.NewProc("DefWindowProcW")
	post            = user.NewProc("PostMessageW")
	getMessage      = user.NewProc("GetMessageW")
	dispatch        = user.NewProc("DispatchMessageW")
	postQuit        = user.NewProc("PostQuitMessage")
	createMenu      = user.NewProc("CreatePopupMenu")
	appendMenu      = user.NewProc("AppendMenuW")
	destroyMenu     = user.NewProc("DestroyMenu")
	cursor          = user.NewProc("GetCursorPos")
	foreground      = user.NewProc("SetForegroundWindow")
	popup           = user.NewProc("TrackPopupMenu")
	metrics         = user.NewProc("GetSystemMetrics")
	createIcon      = user.NewProc("CreateIconFromResourceEx")
	destroyIcon     = user.NewProc("DestroyIcon")
	notifyIcon      = shell.NewProc("Shell_NotifyIconW")
	active          atomic.Pointer[native]
	callback        = syscall.NewCallback(windowProc)
)

type winClass struct {
	size, style                        uint32
	proc                               uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
	smallIcon                          uintptr
}

type point struct{ x, y int32 }

type message struct {
	window  uintptr
	id      uint32
	wp, lp  uintptr
	stamp   uint32
	pt      point
	private uint32
}

type iconData struct {
	size               uint32
	window             uintptr
	id, flags, message uint32
	icon               uintptr
	tip                [128]uint16
	state, stateMask   uint32
	text               [256]uint16
	timeout            uint32
	title              [64]uint16
	infoFlags          uint32
	guid               [16]byte
	balloonIcon        uintptr
}

type native struct {
	c             *controller
	hwnd, taskbar uintptr
	icons         [3]uintptr
	queue         chan notify.Message
	workers       sync.WaitGroup
}

func wide(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func copyText(dst []uint16, s string) {
	u := utf16.Encode([]rune(strings.ReplaceAll(s, "\x00", "")))
	n := copy(dst[:len(dst)-1], u)
	if n > 0 && u[n-1] >= 0xd800 && u[n-1] <= 0xdbff {
		n--
	}
	dst[n] = 0
}

func acquire() (syscall.Handle, bool, error) {
	name := wide(mutexName)
	handle, _, err := createMutex.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if handle == 0 {
		return 0, false, err
	}
	if err == syscall.ERROR_ALREADY_EXISTS {
		syscall.CloseHandle(syscall.Handle(handle))
		return 0, true, nil
	}
	return syscall.Handle(handle), false, nil
}

func platformRun(ctx context.Context, home string, p config.Policy, show bool) error {
	handle, duplicate, err := acquire()
	if err != nil {
		return err
	}
	if duplicate {
		// The first instance knows its actual listen address, including any --listen override.
		class := wide(windowClass)
		for i := 0; i < 30; i++ {
			hwnd, _, _ := findWindow.Call(uintptr(unsafe.Pointer(class)), 0)
			if hwnd != 0 {
				ok, _, _ := post.Call(hwnd, wmOpen, 0, 0)
				if ok != 0 {
					return nil
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		return openConsole("http://" + p.Listen)
	}
	defer syscall.CloseHandle(handle)
	c, err := connect(ctx, home, p)
	if err != nil {
		return err
	}
	defer c.close()
	n := &native{c: c, queue: make(chan notify.Message, 4)}
	return n.loop(p.Muted, show)
}

func (n *native) loadIcons() error {
	pixels, _, _ := metrics.Call(49) // SM_CXSMICON
	size := min(64, max(16, int(pixels)))
	for i := range n.icons {
		dib := shield(level(i), size)
		h, _, err := createIcon.Call(uintptr(unsafe.Pointer(&dib[0])), uintptr(len(dib)), 1, 0x30000, uintptr(size), uintptr(size), 0)
		if h == 0 {
			return fmt.Errorf("create shield: %w", err)
		}
		n.icons[i] = h
	}
	return nil
}

func (n *native) releaseIcons() {
	for i, h := range n.icons {
		if h != 0 {
			destroyIcon.Call(h)
			n.icons[i] = 0
		}
	}
}

func (n *native) loop(muted, show bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer n.releaseIcons()
	if err := n.loadIcons(); err != nil {
		return err
	}
	instance, _, _ := module.Call(0)
	class := wide(windowClass)
	wc := winClass{proc: callback, instance: instance, name: class}
	wc.size = uint32(unsafe.Sizeof(wc))
	atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		return fmt.Errorf("register tray class: %w", err)
	}
	defer func() { unregisterClass.Call(uintptr(unsafe.Pointer(class)), instance) }()
	n.taskbar, _, _ = registerMsg.Call(uintptr(unsafe.Pointer(wide("TaskbarCreated"))))
	title := wide("PluginGuard")
	hwnd, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)), 0, 0, 0, 0, 0, 0, 0, instance, 0)
	if hwnd == 0 {
		return fmt.Errorf("create tray window: %w", err)
	}
	n.hwnd = hwnd
	active.Store(n)
	defer func() { active.Store(nil); destroyWindow.Call(hwnd) }()
	if err = n.add(); err != nil {
		return err
	}
	defer n.icon(nimDelete)
	n.c.start(muted, n.enqueue, func() { post.Call(hwnd, wmRefresh, 0, 0) })
	done := make(chan struct{})
	go func() { <-n.c.ctx.Done(); post.Call(hwnd, wmClose, 0, 0); close(done) }()
	defer func() { n.c.cancel(); <-done; n.workers.Wait() }()
	if show {
		n.action(console)
	}
	var msg message
	for {
		ret, _, err := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) < 0 {
			return err
		}
		if ret == 0 {
			return nil
		}
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (n *native) add() error {
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		if err = n.icon(nimAdd); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt) * 150 * time.Millisecond)
	}
	return fmt.Errorf("add tray icon: %w", err)
}

func (n *native) icon(op uintptr) error {
	data := iconData{window: n.hwnd, id: 1}
	if op != nimDelete {
		s := n.c.snapshot()
		data.flags = nifMessage | nifTip | nifIcon
		data.message = wmCallback
		data.icon = n.icons[s.icon()]
		copyText(data.tip[:], s.tip())
	}
	return shellNotify(op, &data)
}

func shellNotify(op uintptr, d *iconData) error {
	d.size = uint32(unsafe.Sizeof(*d))
	ok, _, err := notifyIcon.Call(op, uintptr(unsafe.Pointer(d)))
	if ok == 0 {
		return err
	}
	return nil
}

func (n *native) enqueue(m notify.Message) {
	if n.c.ctx.Err() != nil {
		return
	}
	select {
	case n.queue <- m:
		post.Call(n.hwnd, wmAlert, 0, 0)
	default:
	}
}

func (n *native) balloon() {
	select {
	case m := <-n.queue:
		if n.c.alerts.Muted() {
			return
		}
		data := iconData{window: n.hwnd, id: 1, flags: nifInfo, infoFlags: 2}
		if m.Critical {
			data.infoFlags = 3
		}
		copyText(data.title[:], m.Title)
		copyText(data.text[:], m.Body)
		if shellNotify(nimModify, &data) != nil {
			go notify.System(m)
		}
	default:
	}
}

func (n *native) action(a action) {
	if a == quit {
		n.c.cancel()
		return
	}
	n.workers.Add(1)
	go func() {
		defer n.workers.Done()
		if err := n.c.act(a); err != nil && !errors.Is(err, context.Canceled) {
			log.Print("tray: ", err)
		}
	}()
}

func (n *native) menu() {
	h, _, _ := createMenu.Call()
	if h == 0 {
		return
	}
	defer destroyMenu.Call(h)
	st, err := autostart.GetStatus()
	if err != nil {
		log.Print("autostart: ", err)
	}
	for _, item := range menu(n.c.snapshot(), n.c.alerts.Muted(), st.Enabled) {
		if item.id == pause || item.id == quit {
			appendMenu.Call(h, 0x800, 0, 0)
		}
		flags := uintptr(0)
		if item.checked {
			flags |= 8
		}
		if item.id == startup && err != nil {
			flags |= 1
		}
		label := wide(item.label)
		appendMenu.Call(h, flags, uintptr(item.id), uintptr(unsafe.Pointer(label)))
	}
	var pt point
	cursor.Call(uintptr(unsafe.Pointer(&pt)))
	foreground.Call(n.hwnd)
	id, _, _ := popup.Call(h, 0x100|0x2|0x20, uintptr(pt.x), uintptr(pt.y), 0, n.hwnd, 0)
	post.Call(n.hwnd, 0, 0, 0)
	if id != 0 {
		n.action(action(id))
	}
}

func windowProc(hwnd, msg, wp, lp uintptr) uintptr {
	if n := active.Load(); n != nil && n.hwnd == hwnd {
		switch msg {
		case wmCallback:
			switch lp {
			case 0x202, 0x405:
				n.action(console) // WM_LBUTTONUP, NIN_BALLOONUSERCLICK
			case 0x205, 0x7b:
				n.menu()
			}
		case wmOpen:
			n.action(console)
		case wmAlert:
			n.balloon()
		case wmRefresh:
			_ = n.icon(nimModify)
		case wmClose:
			n.c.cancel()
			postQuit.Call(0)
		case wmDestroy:
			postQuit.Call(0)
		default:
			if n.taskbar != 0 && msg == n.taskbar {
				_ = n.add()
				return 0
			}
			r, _, _ := defaultProc.Call(hwnd, msg, wp, lp)
			return r
		}
		return 0
	}
	r, _, _ := defaultProc.Call(hwnd, msg, wp, lp)
	return r
}
