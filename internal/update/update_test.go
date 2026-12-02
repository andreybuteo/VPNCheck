package update

import (
	"context"
	"errors"
	"testing"
	"time"

	"vpncheck/internal/model"
	"vpncheck/internal/store"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"6.0", "5.2", true}, {"5.10", "5.9", true}, {"5.2", "5.2", false}, {"5.2.1", "5.2", true},
		{"5.1", "5.2", false}, {"", "5.2", false}, {"x", "5.2", false}, {"6.0", "dev", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q,%q)=%v", c.a, c.b, got)
		}
	}
}

func TestParseRelease(t *testing.T) {
	v, u := ParseRelease([]byte(`{"tag_name":"v6.0","html_url":"https://github.com/andreybuteo/VPNCheck/releases/tag/v6.0","draft":false,"prerelease":false}`))
	if v != "6.0" || u != "https://github.com/andreybuteo/VPNCheck/releases/tag/v6.0" {
		t.Fatalf("%q %q", v, u)
	}
	if v, _ := ParseRelease([]byte(`{"tag_name":"v7.0","prerelease":true}`)); v != "" {
		t.Fatal("prerelease must be ignored")
	}
	if _, u := ParseRelease([]byte(`{"tag_name":"v6.1","html_url":"https://evil.example/x"}`)); u != "https://github.com/andreybuteo/VPNCheck/releases/latest" {
		t.Fatalf("foreign url kept: %q", u)
	}
}

func TestCheckOncePerDay(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	var events []string
	c := New(st, func(ev string, _ any) { events = append(events, ev) })
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	if !c.Due() {
		t.Fatal("first check must be due")
	}
	calls := 0
	ok := func(context.Context, string, int64) (model.HTTPResult, []byte, error) {
		calls++
		return model.HTTPResult{Status: 200}, []byte(`{"tag_name":"v6.0","html_url":"https://github.com/andreybuteo/VPNCheck/releases/tag/v6.0"}`), nil
	}
	c.Check(context.Background(), ok)
	if v := c.View("5.2"); v["latest"] != "6.0" || v["newer"] != true || calls != 1 || len(events) != 1 {
		t.Fatalf("%v calls=%d events=%v", v, calls, events)
	}
	if c.Due() {
		t.Fatal("not due again within a day")
	}
	// A failed request keeps the known version.
	now = now.Add(25 * time.Hour)
	c.Check(context.Background(), func(context.Context, string, int64) (model.HTTPResult, []byte, error) {
		return model.HTTPResult{}, nil, errors.New("timeout")
	})
	if v := c.View("5.2"); v["latest"] != "6.0" {
		t.Fatalf("lost the known version: %v", v)
	}
	// The state survives a restart.
	c2 := New(st, nil)
	if v := c2.View("6.0"); v["latest"] != "6.0" || v["newer"] != false {
		t.Fatalf("reload: %v", v)
	}
}
