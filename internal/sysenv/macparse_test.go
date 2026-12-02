package sysenv

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestParseSwVers(t *testing.T) {
	if s := parseSwVers("ProductName:\t\tmacOS\nProductVersion:\t\t14.5\nBuildVersion:\t\t23F79\n"); s != "macOS 14.5 (23F79)" {
		t.Fatal(s)
	}
	if s := parseSwVers("15.1\n"); s != "macOS 15.1" {
		t.Fatal(s)
	}
	if s := parseSwVers(""); s != "macOS" {
		t.Fatal(s)
	}
}

func TestParsePS(t *testing.T) {
	text := "    1 /sbin/launchd\n" +
		"  312 /usr/libexec/logd\n" +
		" 1501 /Applications/ClashX Pro.app/Contents/MacOS/ClashX Pro\n" +
		" 1502 /Applications/Mullvad VPN.app/Contents/MacOS/Mullvad VPN  \n" +
		" 1503 /Applications/V2rayU.app/Contents/Resources/v2ray-core/xray\n" +
		" 1504 sing-box\n" +
		"bogus line\n\n"
	p := parsePS(text)
	want := map[int]string{1: "launchd", 312: "logd", 1501: "ClashX Pro", 1502: "Mullvad VPN", 1503: "xray", 1504: "sing-box"}
	if len(p) != len(want) {
		t.Fatalf("%v", p)
	}
	for pid, name := range want {
		if p[pid] != name {
			t.Errorf("pid %d: %q, want %q", pid, p[pid], name)
		}
	}
	for _, name := range []string{"ClashX Pro", "Mullvad VPN", "xray"} {
		if kc, ok := knownClients[strings.ToLower(name)]; !ok || kc.name == "" {
			t.Errorf("%q is not a known client", name)
		}
	}
}

func TestParseLsofListen(t *testing.T) {
	text := "p501\ncClashX\nf9\nn127.0.0.1:7890\nf10\nn127.0.0.1:7891\nf11\nn[::1]:7890\n" +
		"p502\ncrapportd\nf4\nn*:49152\nf5\nn*:49152\n" +
		"p503\ncsing-box\nf7\nn[::ffff:127.0.0.1]:2080\nf8\nn10.0.0.2:5000->10.0.0.3:443\n"
	l := parseLsofListen(text)
	want := []Listener{
		{Addr: "127.0.0.1", Port: 7890, PID: 501, Process: "ClashX"},
		{Addr: "127.0.0.1", Port: 7891, PID: 501, Process: "ClashX"},
		{Addr: "::1", Port: 7890, PID: 501, Process: "ClashX"},
		{Addr: "0.0.0.0", Port: 49152, PID: 502, Process: "rapportd"},
		{Addr: "127.0.0.1", Port: 2080, PID: 503, Process: "sing-box"},
	}
	if len(l) != len(want) {
		t.Fatalf("%+v", l)
	}
	for i := range want {
		if l[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, l[i], want[i])
		}
	}
	// The listeners feed classify like on the other systems.
	clients, proxies := classify(map[int]string{501: "ClashX", 502: "rapportd", 503: "sing-box"}, l)
	if len(clients) != 2 || clients[0].Name != "ClashX" || len(clients[0].Listening) != 3 {
		t.Fatalf("clients: %+v", clients)
	}
	if len(proxies) != 4 { // 7890 twice (v4, v6), 7891, 2080
		t.Fatalf("proxies: %+v", proxies)
	}
}

func TestParseRouteGetAndHardwarePorts(t *testing.T) {
	gw, ifc := parseRouteGet("   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n")
	if gw != "192.168.1.1" || ifc != "en0" {
		t.Fatalf("%q %q", gw, ifc)
	}
	gw, ifc = parseRouteGet("   route to: default\n    gateway: link#21\n  interface: utun4\n")
	if gw != "" || ifc != "utun4" {
		t.Fatalf("%q %q", gw, ifc)
	}
	ports := parseHardwarePorts("\nHardware Port: Ethernet\nDevice: en0\nEthernet Address: N/A\n\nHardware Port: Wi-Fi\nDevice: en1\nEthernet Address: N/A\n\nVLAN Configurations\n===================\n")
	if ports["en0"] != "Ethernet" || ports["en1"] != "Wi-Fi" || len(ports) != 2 {
		t.Fatalf("%v", ports)
	}
	if d := darwinDescription("en1", ports); d != "Wi-Fi" {
		t.Fatal(d)
	}
	if d := darwinDescription("utun3", ports); d != "utun tunnel" {
		t.Fatal(d)
	}
}

func TestIsDarwinTunnel(t *testing.T) {
	for _, n := range []string{"utun0", "utun4", "ipsec0", "ppp0", "tun0", "tap0", "wg0"} {
		if !IsDarwinTunnel(n) {
			t.Errorf("%s should be a tunnel", n)
		}
	}
	for _, n := range []string{"en0", "en1", "bridge0", "awdl0", "llw0", "anpi0", "ap1", "gif0", "stf0"} {
		if IsDarwinTunnel(n) {
			t.Errorf("%s should not be a tunnel", n)
		}
	}
}

func TestRouteFromSource(t *testing.T) {
	ads := []Adapter{
		{Index: 4, Name: "en0", Description: "Wi-Fi", Up: true, IPv4: []string{"192.168.1.20"}, Gateway: []string{"192.168.1.1"}},
		{Index: 21, Name: "utun4", Description: "utun tunnel", Up: true, TunLike: true, IPv4: []string{"10.8.0.2"}},
	}
	if rt, ok := routeFromSource(ads, nil); ok {
		t.Fatalf("nil source: %+v", rt)
	}
	ip := []byte{10, 8, 0, 2}
	if rt, ok := routeFromSource(ads, ip); !ok || rt.IfName != "utun4" || !rt.ViaTunnel || rt.NextHop != "" {
		t.Fatalf("tunnel: %+v", rt)
	}
	if rt, ok := routeByGateway(ads); !ok || rt.IfName != "en0" || rt.NextHop != "192.168.1.1" || rt.ViaTunnel {
		t.Fatalf("gateway: %+v", rt)
	}
}

func TestCollectOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	p := Collect()
	if len(p.Adapters) == 0 {
		t.Fatalf("no adapters: errors=%v", p.Errors)
	}
	if !p.DefaultRoute.Known {
		t.Errorf("default route unknown: %+v", p.DefaultRoute)
	}
	if !strings.HasPrefix(p.OS, "macOS") {
		t.Errorf("OS: %q", p.OS)
	}
	if _, err := json.Marshal(p); err != nil {
		t.Fatal(err)
	}
	t.Logf("os: %s; verdict: %s (%s); route via %s (%s); adapters=%d; clients=%d; proxies=%d; errors=%v", p.OS, p.Verdict.Title, p.Verdict.Mode, p.DefaultRoute.IfName, p.DefaultRoute.IfDesc, len(p.Adapters), len(p.Clients), len(p.LocalProxies), p.Errors)
}
