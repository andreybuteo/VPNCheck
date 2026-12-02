package sysproxy

import (
	"testing"

	"vpncheck/internal/model"
)

const scutilSample = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
`

func TestScutilProxy(t *testing.T) {
	sp := scutilProxy(scutilSample)
	if !sp.Enabled || sp.System != "macOS" || sp.PAC != "" || sp.Server != "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891" {
		t.Fatalf("%+v", sp)
	}
	if rc := parseWinINET(sp.Server); rc == nil || rc.ProxyKind != model.ProxyHTTP || rc.ProxyAddr != "127.0.0.1:7890" {
		t.Fatalf("route: %+v", rc)
	}

	// Only SOCKS enabled; the switched-off HTTP host is not offered.
	sp = scutilProxy("<dictionary> {\n  HTTPEnable : 0\n  HTTPPort : 3128\n  HTTPProxy : proxy.example\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : 127.0.0.1\n}\n")
	if !sp.Enabled || sp.Server != "socks=127.0.0.1:1080" {
		t.Fatalf("socks: %+v", sp)
	}
	if rc := parseWinINET(sp.Server); rc == nil || rc.ProxyKind != model.ProxySOCKS5 {
		t.Fatalf("socks route: %+v", rc)
	}

	// Set but switched off.
	sp = scutilProxy("<dictionary> {\n  HTTPEnable : 0\n  HTTPPort : 10809\n  HTTPProxy : 127.0.0.1\n}\n")
	if sp.Enabled || sp.Server != "http=127.0.0.1:10809" {
		t.Fatalf("disabled: %+v", sp)
	}

	// PAC only.
	sp = scutilProxy("<dictionary> {\n  HTTPEnable : 0\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://127.0.0.1:33210/proxy.pac\n}\n")
	if !sp.Enabled || sp.Server != "" || sp.PAC != "http://127.0.0.1:33210/proxy.pac" {
		t.Fatalf("pac: %+v", sp)
	}

	// Nothing configured (the default on a fresh Mac).
	sp = scutilProxy("<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  FTPPassive : 1\n}\n")
	if sp.Enabled || sp.Server != "" || sp.PAC != "" {
		t.Fatalf("empty: %+v", sp)
	}
}
