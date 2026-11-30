package main

import (
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

// openBrowser hands the URL to the default browser without a shell.
func openBrowser(url string) error {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	if err := cmd.Start(); err != nil {
		return errors.New("rundll32: " + err.Error())
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

var (
	user32                  = syscall.NewLazyDLL("user32.dll")
	procEnumWindows         = user32.NewProc("EnumWindows")
	procGetWindowTextW      = user32.NewProc("GetWindowTextW")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
	procIsIconic            = user32.NewProc("IsIconic")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
)

// raiseWindow brings forward the browser window whose title starts with the
// page title ("VPN Check 5.1 - Google Chrome", "VPN Check 5.1 ... — Microsoft
// Edge"). The title shows the active tab only: if the program's tab is behind
// another tab, no window matches and the tab itself flashes its title.
// This process was just started by the user, so Windows lets it move the
// foreground window.
func raiseWindow(prefix string) bool {
	var found uintptr
	cb := syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		if v, _, _ := procIsWindowVisible.Call(hwnd); v == 0 {
			return 1
		}
		buf := make([]uint16, 512)
		n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 && strings.HasPrefix(syscall.UTF16ToString(buf[:n]), prefix) {
			found = hwnd
			return 0 // stop
		}
		return 1
	})
	procEnumWindows.Call(cb, 0)
	if found == 0 {
		return false
	}
	if min, _, _ := procIsIconic.Call(found); min != 0 {
		procShowWindow.Call(found, 9) // SW_RESTORE
	}
	ok, _, _ := procSetForegroundWindow.Call(found)
	return ok != 0
}
