package sysproxy

// Parser for the macOS proxy settings printed by `scutil --proxy`. No build
// tag, so the tests run everywhere; proxy_darwin.go runs the tool.

import (
	"strconv"
	"strings"
)

// scutilProxy reads the top-level keys of the `scutil --proxy` dictionary:
// <Proto>Enable, <Proto>Proxy and <Proto>Port for HTTP, HTTPS and SOCKS, and
// ProxyAutoConfigEnable with ProxyAutoConfigURLString. Server lists the
// enabled protocols in the WinINET form; if none is enabled it lists the
// configured ones and Enabled stays false, so Detect reports a proxy that is
// set but switched off.
func scutilProxy(text string) systemProxy {
	sp := systemProxy{System: "macOS"}
	vals := map[string]string{}
	depth := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, " : "); ok && depth == 1 {
			vals[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		switch {
		case strings.HasSuffix(line, "{"):
			depth++
		case line == "}":
			depth--
		}
	}
	var on, all []string
	for _, p := range []struct{ kind, key string }{{"http", "HTTP"}, {"https", "HTTPS"}, {"socks", "SOCKS"}} {
		host := vals[p.key+"Proxy"]
		port, _ := strconv.Atoi(vals[p.key+"Port"])
		if host == "" || port < 1 || port > 65535 {
			continue
		}
		entry := p.kind + "=" + host + ":" + strconv.Itoa(port)
		all = append(all, entry)
		if vals[p.key+"Enable"] == "1" {
			on = append(on, entry)
		}
	}
	if vals["ProxyAutoConfigEnable"] == "1" {
		sp.PAC = vals["ProxyAutoConfigURLString"]
	}
	switch {
	case len(on) > 0:
		sp.Enabled, sp.Server = true, strings.Join(on, ";")
	case sp.PAC != "":
		sp.Enabled = true
	default:
		sp.Server = strings.Join(all, ";")
	}
	return sp
}
