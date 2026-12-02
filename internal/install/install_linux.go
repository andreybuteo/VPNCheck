package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"vpncheck/web"
)

// Linux: ~/.local/bin/vpncheck and a menu entry
// ~/.local/share/applications/vpncheck.desktop with the program's icon
// (XDG directories are honoured).
func defaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return Paths{}, errors.New("no home directory")
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(home, ".local", "share")
	}
	return Paths{
		Home:      home,
		Dest:      filepath.Join(home, ".local", "bin", "vpncheck"),
		Shortcuts: []string{filepath.Join(data, "applications", "vpncheck.desktop")},
	}, nil
}

func createShortcuts(p Paths) error {
	desktop := p.Shortcuts[0]
	icon := filepath.Join(filepath.Dir(filepath.Dir(desktop)), "icons", "hicolor", "scalable", "apps", "vpncheck.svg")
	if svg, err := web.FS().Open("favicon.svg"); err == nil {
		defer svg.Close()
		if err := os.MkdirAll(filepath.Dir(icon), 0o755); err == nil {
			if f, err := os.Create(icon); err == nil {
				buf := make([]byte, 64<<10)
				n, _ := svg.Read(buf)
				f.Write(buf[:n])
				f.Close()
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(desktop), 0o755); err != nil {
		return err
	}
	entry := strings.Join([]string{
		"[Desktop Entry]",
		"Type=Application",
		"Name=VPN Check",
		"Comment=Is it the VPN, the route or the service?",
		"Exec=" + desktopQuote(p.Dest),
		"Icon=" + icon,
		"Terminal=false",
		"Categories=Network;Utility;",
		"",
	}, "\n")
	return os.WriteFile(desktop, []byte(entry), 0o644)
}

// desktopQuote quotes a path for the Exec key of a .desktop file.
func desktopQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", "$", `\$`)
	return `"` + r.Replace(s) + `"`
}
