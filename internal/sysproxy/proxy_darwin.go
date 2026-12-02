//go:build darwin

package sysproxy

import (
	"context"
	"os"
	"os/exec"
	"time"

	"vpncheck/internal/i18n"
)

// readSystemProxy reads the proxy settings of the primary network service
// (System Settings > Network > Details > Proxies) through `scutil --proxy`,
// without a shell and without root rights. Nothing is changed.
func readSystemProxy() (systemProxy, error) {
	path := "/usr/sbin/scutil"
	if _, err := os.Stat(path); err != nil {
		if path, err = exec.LookPath("scutil"); err != nil {
			return systemProxy{}, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--proxy")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return systemProxy{}, err
	}
	sp := scutilProxy(string(out))
	sp.Source = i18n.T("Настройки прокси macOS (scutil)")
	return sp, nil
}
