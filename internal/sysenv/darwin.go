//go:build darwin

package sysenv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vpncheck/internal/i18n"
)

// On macOS there is no /proc: the data comes from net.Interfaces and from
// the standard tools (sw_vers, ps, lsof, route, networksetup), run without a
// shell and without root rights. Without root lsof sees only this user's
// sockets, which is where VPN clients' local proxies usually are.

const toolTimeout = 3 * time.Second

// toolPath prefers the system directories to $PATH, so that a program of the
// same name elsewhere is not picked up.
func toolPath(name string) (string, error) {
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return exec.LookPath(name)
}

// runTool runs a system tool with a timeout and returns stdout and stderr.
func runTool(name string, args ...string) (stdout, stderr string, err error) {
	path, err := toolPath(name)
	if err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), errOut.String(), fmt.Errorf("%s: timed out after %s", name, toolTimeout)
	}
	if err != nil {
		if msg := firstLine(errOut.String()); msg != "" {
			return out.String(), errOut.String(), fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return out.String(), errOut.String(), fmt.Errorf("%s: %w", name, err)
	}
	return out.String(), errOut.String(), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

func osVersion() string {
	out, _, err := runTool("sw_vers")
	if err != nil {
		return "macOS"
	}
	return parseSwVers(out)
}

func adapters() ([]Adapter, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	ports := map[string]string{}
	if out, _, err := runTool("networksetup", "-listallhardwareports"); err == nil {
		ports = parseHardwarePorts(out)
	}
	// The main table's default route; a VPN may override it with more specific
	// or scoped routes, which defaultRoute sees through kernelRouteSource.
	gateway, gwIface := "", ""
	if out, _, err := runTool("route", "-n", "get", "default"); err == nil {
		gateway, gwIface = parseRouteGet(out)
	}
	var dns []string
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		dns = parseResolvConf(string(b))
	}
	var out []Adapter
	for _, in := range ifs {
		if in.Flags&net.FlagLoopback != 0 {
			continue
		}
		a := Adapter{Index: in.Index, Name: in.Name, Description: darwinDescription(in.Name, ports),
			Up: in.Flags&net.FlagUp != 0, TunLike: IsDarwinTunnel(in.Name),
			IPv4: []string{}, IPv6: []string{}, DNS: []string{}, Gateway: []string{}}
		if addrs, err := in.Addrs(); err == nil {
			for _, ad := range addrs {
				ipn, ok := ad.(*net.IPNet)
				if !ok {
					continue
				}
				if ipn.IP.To4() != nil {
					a.IPv4 = append(a.IPv4, ipn.IP.String())
				} else if !ipn.IP.IsLinkLocalUnicast() {
					a.IPv6 = append(a.IPv6, ipn.IP.String())
				}
			}
		}
		if in.Name == gwIface {
			if gateway != "" {
				a.Gateway = append(a.Gateway, gateway)
			}
			// resolv.conf is generated for the primary service, which owns the default route.
			if len(dns) > 0 {
				a.DNS = dns
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// defaultRoute asks the kernel which interface a packet to the internet would
// leave through (see kernelRouteSource): VPN clients on macOS usually add
// 0/1 and 128/1 or scoped routes rather than replace the default route.
func defaultRoute(ads []Adapter) Route {
	if rt, ok := routeFromSource(ads, kernelRouteSource()); ok {
		return rt
	}
	if rt, ok := routeByGateway(ads); ok {
		return rt
	}
	return Route{Note: i18n.T("маршрут по умолчанию не найден")}
}

func tcpListeners() ([]Listener, error) {
	out, stderr, err := runTool("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn")
	if err != nil {
		var ee *exec.ExitError
		switch {
		case strings.TrimSpace(out) != "":
			// Partial output (for example some processes were not readable) is still useful.
		case errors.As(err, &ee) && ee.ExitCode() == 1 && strings.TrimSpace(stderr) == "":
			return []Listener{}, nil // lsof exits 1 when nothing matches
		default:
			return nil, err
		}
	}
	return parseLsofListen(out), nil
}

func processes() (map[int]string, error) {
	// Separate -o options: in POSIX ps the text after "=" is the header up to
	// the end of the argument, so "pid=,comm=" would be one column.
	out, _, err := runTool("ps", "-ax", "-o", "pid=", "-o", "comm=")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, err
	}
	return parsePS(out), nil
}
