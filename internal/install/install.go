// Package install puts the program in a permanent per-user place and creates
// shortcuts, so a file downloaded to "Downloads" can be started from the
// Start menu, the desktop, the application menu or ~/Applications. No admin
// or root rights are needed; nothing outside the user's own folders is
// touched. The data folder is not changed.
package install

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Info describes the install state for the UI.
type Info struct {
	Supported bool     `json:"supported"`
	Platform  string   `json:"platform"`  // runtime.GOOS: windows, linux, darwin
	Installed bool     `json:"installed"` // the running file is the installed copy
	Dest      string   `json:"dest"`      // where the program is (or would be) installed
	Shortcuts []string `json:"shortcuts"` // shortcuts that are (or would be) created
}

// Paths are the places used on this system; tests point them to a temp dir.
type Paths struct {
	Home string // user's home directory
	Dest string // installed program file
	// Shortcuts to create (Start menu and desktop links, .desktop file, .app).
	Shortcuts []string
}

// State compares the running executable with the install location.
func State(exe string) Info {
	p, err := defaultPaths()
	if err != nil {
		return Info{Platform: runtime.GOOS}
	}
	return Info{Supported: true, Platform: runtime.GOOS, Installed: samePath(exe, p.Dest), Dest: p.Dest, Shortcuts: p.Shortcuts}
}

// Install copies exe to the install location (unless it already runs from
// there) and creates the shortcuts. It returns the installed file.
func Install(exe string) (string, error) {
	p, err := defaultPaths()
	if err != nil {
		return "", err
	}
	return installTo(exe, p)
}

func installTo(exe string, p Paths) (string, error) {
	if exe == "" {
		return "", errors.New("unknown executable path")
	}
	if !samePath(exe, p.Dest) {
		if err := copyFile(exe, p.Dest); err != nil {
			return "", err
		}
	}
	if err := createShortcuts(p); err != nil {
		return p.Dest, err
	}
	return p.Dest, nil
}

func samePath(a, b string) bool {
	ca, err1 := filepath.Abs(a)
	cb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	if ra, err := filepath.EvalSymlinks(ca); err == nil {
		ca = ra
	}
	if rb, err := filepath.EvalSymlinks(cb); err == nil {
		cb = rb
	}
	return strings.EqualFold(filepath.Clean(ca), filepath.Clean(cb))
}

// copyFile writes dst atomically: a temporary file next to it, then rename.
func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	// Windows cannot replace a running program; an older copy that is not
	// running is replaced by renaming it away first.
	if _, err := os.Stat(dst); err == nil {
		old := dst + ".old"
		os.Remove(old)
		if err := os.Rename(dst, old); err != nil {
			os.Remove(tmp)
			return err
		}
		defer os.Remove(old)
	}
	return os.Rename(tmp, dst)
}
