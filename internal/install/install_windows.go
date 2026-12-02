package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Windows: %LOCALAPPDATA%\Programs\VPNCheck\VPNCheck.exe (the usual per-user
// program folder), shortcuts "VPN Check" in the Start menu and on the desktop.
func defaultPaths() (Paths, error) {
	local, appdata := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
	home, _ := os.UserHomeDir()
	if local == "" || appdata == "" || home == "" {
		return Paths{}, errors.New("LOCALAPPDATA/APPDATA not set")
	}
	desktop := filepath.Join(os.Getenv("USERPROFILE"), "Desktop")
	return Paths{
		Home: home,
		Dest: filepath.Join(local, "Programs", "VPNCheck", "VPNCheck.exe"),
		Shortcuts: []string{
			filepath.Join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "VPN Check.lnk"),
			filepath.Join(desktop, "VPN Check.lnk"),
		},
	}, nil
}

// createShortcuts writes .lnk files through the WScript.Shell COM object of
// Windows PowerShell (no external tools are installed). Paths are passed as
// environment variables, never pasted into the script text.
func createShortcuts(p Paths) error {
	const script = `$ws = New-Object -ComObject WScript.Shell
foreach ($l in ($env:VPNCHECK_LINKS -split [char]10)) {
  if ($l -eq '') { continue }
  New-Item -ItemType Directory -Force -Path (Split-Path $l) | Out-Null
  $s = $ws.CreateShortcut($l)
  $s.TargetPath = $env:VPNCHECK_TARGET
  $s.WorkingDirectory = Split-Path $env:VPNCHECK_TARGET
  $s.IconLocation = $env:VPNCHECK_TARGET + ',0'
  $s.Description = 'VPN Check'
  $s.Save()
}`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "VPNCHECK_TARGET="+p.Dest, "VPNCHECK_LINKS="+strings.Join(p.Shortcuts, "\n"))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New("shortcut: " + strings.TrimSpace(string(out)) + " " + err.Error())
	}
	for _, l := range p.Shortcuts {
		if _, err := os.Stat(l); err != nil {
			return errors.New("shortcut not created: " + filepath.Base(l))
		}
	}
	return nil
}
