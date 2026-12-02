package install

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// macOS: the program goes to ~/Applications/VPN Check.app, a small launcher
// application built on this Mac with osacompile (a locally made app carries
// no quarantine mark, so it opens without the "unidentified developer"
// prompt). The program itself lives inside the app bundle's Resources.
func defaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return Paths{}, errors.New("no home directory")
	}
	app := filepath.Join(home, "Applications", "VPN Check.app")
	return Paths{
		Home:      home,
		Dest:      filepath.Join(app, "Contents", "Resources", "vpncheck"),
		Shortcuts: []string{app},
	}, nil
}

func createShortcuts(p Paths) error {
	app := p.Shortcuts[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Keep the copied program while the launcher around it is rebuilt.
	keep := filepath.Join(os.TempDir(), "vpncheck-install-"+time.Now().Format("150405"))
	if err := copyFile(p.Dest, keep); err != nil {
		return err
	}
	defer os.Remove(keep)
	os.RemoveAll(app)
	if err := os.MkdirAll(filepath.Dir(app), 0o755); err != nil {
		return err
	}
	// AppleScript: start the program in the background; it opens the browser itself.
	script := `do shell script quoted form of (POSIX path of (path to resource "vpncheck")) & " > /dev/null 2>&1 &"`
	if out, err := exec.CommandContext(ctx, "osacompile", "-o", app, "-e", script).CombinedOutput(); err != nil {
		return errors.New("osacompile: " + strings.TrimSpace(string(out)) + " " + err.Error())
	}
	if err := copyFile(keep, p.Dest); err != nil {
		return err
	}
	// The downloaded program may carry the quarantine mark; the copy inside the
	// local app should not ask again. Errors are ignored: the mark may be absent.
	_ = exec.CommandContext(ctx, "xattr", "-d", "com.apple.quarantine", p.Dest).Run()
	return nil
}
