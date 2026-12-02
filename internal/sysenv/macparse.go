package sysenv

// Parsers for the output of the macOS tools (sw_vers, ps, lsof, route,
// networksetup). They have no build tag so the tests run on every system;
// darwin.go runs the tools and feeds them the output.

import (
	"net"
	"strconv"
	"strings"
)

// colonValues reads "Key: value" lines (sw_vers, route get).
func colonValues(text string) map[string]string {
	vals := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			vals[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return vals
}

// parseSwVers turns `sw_vers` output into "macOS 14.5 (23F79)".
func parseSwVers(text string) string {
	vals := colonValues(text)
	v := vals["ProductVersion"]
	if v == "" {
		// `sw_vers -productVersion` prints the bare version.
		if s := strings.TrimSpace(text); s != "" && !strings.Contains(s, ":") && !strings.Contains(s, "\n") {
			v = s
		}
	}
	if v == "" {
		return "macOS"
	}
	s := "macOS " + v
	if b := vals["BuildVersion"]; b != "" {
		s += " (" + b + ")"
	}
	return s
}

// parsePS reads `ps -ax -o pid= -o comm=` output. comm is usually the full path
// of the executable and may contain spaces ("/Applications/Mullvad
// VPN.app/Contents/MacOS/Mullvad VPN"); the basename is the process name.
func parsePS(text string) map[int]string {
	out := map[int]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil || pid <= 0 {
			continue
		}
		name := strings.TrimSpace(line[len(f[0]):])
		if i := strings.LastIndex(name, "/"); i >= 0 {
			name = name[i+1:]
		}
		if name != "" {
			out[pid] = name
		}
	}
	return out
}

// parseLsofListen reads `lsof -nP -iTCP -sTCP:LISTEN -Fpcn` output: one
// field per line, "p<pid>" starts a process, "c<command>" names it, "f<fd>"
// starts a file and "n<addr>:<port>" is its address. The wildcard "*" is
// reported as 0.0.0.0. Duplicate address:port pairs are dropped.
func parseLsofListen(text string) []Listener {
	var out []Listener
	seen := map[string]bool{}
	pid, cmd := 0, ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(v)
			cmd = ""
		case 'c':
			cmd = v
		case 'n':
			addr, port, ok := splitLsofName(v)
			if !ok {
				continue
			}
			key := addr + ":" + strconv.Itoa(port)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Listener{Addr: addr, Port: port, PID: pid, Process: cmd})
		}
	}
	return out
}

// splitLsofName parses "127.0.0.1:10808", "*:7890" or "[::1]:631".
func splitLsofName(s string) (string, int, bool) {
	if strings.Contains(s, "->") { // a connection, not a listener
		return "", 0, false
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]")
	switch {
	case host == "*":
		host = "0.0.0.0"
	case host == "":
		return "", 0, false
	default:
		if ip := net.ParseIP(host); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				host = v4.String() // ::ffff:127.0.0.1
			} else {
				host = ip.String()
			}
		}
	}
	return host, port, true
}

// parseRouteGet reads `route -n get default`: the gateway (empty for an
// interface route such as "link#15") and the interface name.
func parseRouteGet(text string) (gateway, iface string) {
	vals := colonValues(text)
	gateway = vals["gateway"]
	if net.ParseIP(gateway) == nil {
		gateway = ""
	}
	return gateway, vals["interface"]
}

// parseHardwarePorts maps device names to hardware port names from
// `networksetup -listallhardwareports` ("Hardware Port: Wi-Fi" followed by
// "Device: en0").
func parseHardwarePorts(text string) map[string]string {
	out := map[string]string{}
	port := ""
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Hardware Port":
			port = strings.TrimSpace(v)
		case "Device":
			if dev := strings.TrimSpace(v); dev != "" && port != "" {
				out[dev] = port
			}
			port = ""
		}
	}
	return out
}

// darwinTunnelPrefixes are interface names of tunnels on macOS: utun (the
// Network Extension tunnels of WireGuard, OpenVPN Connect, Outline, sing-box,
// Clash and others), ipsec (IKEv2), ppp (L2TP, PPTP), tun/tap (legacy kexts,
// Tunnelblick) and wg. gif and stf exist on every Mac and are not VPNs.
var darwinTunnelPrefixes = []string{"utun", "ipsec", "ppp", "tun", "tap", "wg", "awg"}

// IsDarwinTunnel classifies a macOS interface by its name.
func IsDarwinTunnel(name string) bool {
	n := strings.ToLower(name)
	for _, p := range darwinTunnelPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// darwinDescription names an interface: the hardware port from networksetup
// ("Wi-Fi", "Thunderbolt Ethernet") or a description from the name prefix.
func darwinDescription(name string, ports map[string]string) string {
	if p := ports[name]; p != "" {
		return p
	}
	n := strings.ToLower(name)
	for _, d := range []struct{ prefix, desc string }{
		{"utun", "utun tunnel"}, {"ipsec", "IPsec tunnel"}, {"ppp", "PPP"},
		{"wg", "WireGuard"}, {"awg", "AmneziaWG"}, {"tun", "tun"}, {"tap", "tap"},
		{"bridge", "bridge"}, {"awdl", "AWDL (AirDrop)"}, {"llw", "low-latency WLAN"},
		{"anpi", "Apple internal"}, {"ap", "Wi-Fi hotspot"}, {"gif", "gif tunnel"}, {"stf", "6to4"},
		{"en", "Ethernet"},
	} {
		if strings.HasPrefix(n, d.prefix) {
			return d.desc
		}
	}
	return name
}
