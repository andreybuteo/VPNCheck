package install

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Installs a stand-in program into a temporary home and checks the copy and
// the shortcuts; a second install over the first must work too.
func TestInstallToTempHome(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "Downloads", "vpncheck-download")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	var p Paths
	switch runtime.GOOS {
	case "windows":
		p = Paths{Home: tmp, Dest: filepath.Join(tmp, "Programs", "VPNCheck", "VPNCheck.exe"),
			Shortcuts: []string{filepath.Join(tmp, "Start Menu", "VPN Check.lnk"), filepath.Join(tmp, "Desktop", "VPN Check.lnk")}}
	case "linux":
		p = Paths{Home: tmp, Dest: filepath.Join(tmp, ".local", "bin", "vpncheck"),
			Shortcuts: []string{filepath.Join(tmp, ".local", "share", "applications", "vpncheck.desktop")}}
	case "darwin":
		app := filepath.Join(tmp, "Applications", "VPN Check.app")
		p = Paths{Home: tmp, Dest: filepath.Join(app, "Contents", "Resources", "vpncheck"), Shortcuts: []string{app}}
	default:
		t.Skip("no installer for " + runtime.GOOS)
	}
	for round := 1; round <= 2; round++ {
		dest, err := installTo(src, p)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if b, err := os.ReadFile(dest); err != nil || string(b) != "program" {
			t.Fatalf("round %d: copy: %q %v", round, b, err)
		}
		for _, s := range p.Shortcuts {
			if _, err := os.Stat(s); err != nil {
				t.Fatalf("round %d: shortcut %s: %v", round, s, err)
			}
		}
	}
	if !samePath(p.Dest, filepath.Join(filepath.Dir(p.Dest), ".", filepath.Base(p.Dest))) {
		t.Fatal("samePath")
	}
	// Running from the installed copy: nothing is copied over itself.
	if _, err := installTo(p.Dest, p); err != nil {
		t.Fatalf("reinstall from dest: %v", err)
	}
}
