// Package update tells the user that a newer version is published. It asks
// the GitHub releases API for the latest release at most once a day, only
// after a check run the user started (never on opening the page), through
// the same route as the probes. Nothing is downloaded or installed: the UI
// shows a link to the release page.
package update

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpncheck/internal/model"
	"vpncheck/internal/store"
)

// LatestURL is the GitHub API endpoint of the latest release.
const LatestURL = "https://api.github.com/repos/andreybuteo/VPNCheck/releases/latest"

// Interval is the minimum time between two requests.
const Interval = 24 * time.Hour

const fileName = "update.json"

// State is what the last request found; it is kept in update.json.
type State struct {
	CheckedAt time.Time `json:"checkedAt"`
	Latest    string    `json:"latest,omitempty"` // "6.0"
	URL       string    `json:"url,omitempty"`    // release page
	Error     string    `json:"error,omitempty"`
}

// Fetch performs one small GET through the selected route (probe.Prober.FetchSmall).
type Fetch func(ctx context.Context, url string, limit int64) (model.HTTPResult, []byte, error)

// Checker remembers the last answer and decides when to ask again.
type Checker struct {
	mu      sync.Mutex
	st      *store.Store
	state   State
	running bool
	now     func() time.Time
	publish func(string, any)
}

// New loads the saved state. publish may be nil.
func New(st *store.Store, publish func(string, any)) *Checker {
	c := &Checker{st: st, now: time.Now, publish: publish}
	if st != nil {
		_, _ = st.LoadJSON(fileName, &c.state)
	}
	return c
}

// Due reports whether a day has passed since the last request.
func (c *Checker) Due() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.running && c.now().Sub(c.state.CheckedAt) >= Interval
}

// Check asks for the latest release once. Errors are remembered, not retried
// before the next interval.
func (c *Checker) Check(ctx context.Context, fetch Fetch) {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return
	}
	c.running = true
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	next := State{CheckedAt: c.now().UTC()}
	reply, body, err := fetch(ctx, LatestURL, 64<<10)
	switch {
	case err != nil:
		next.Error = err.Error()
	case reply.Status != 200:
		next.Error = "HTTP " + strconv.Itoa(reply.Status)
	default:
		next.Latest, next.URL = ParseRelease(body)
		if next.Latest == "" {
			next.Error = "no tag_name"
		}
	}
	c.mu.Lock()
	if next.Latest == "" { // keep what was known before a failed request
		next.Latest, next.URL = c.state.Latest, c.state.URL
	}
	c.state = next
	c.running = false
	st := c.state
	c.mu.Unlock()
	if c.st != nil {
		_ = c.st.SaveJSON(fileName, st)
	}
	if c.publish != nil {
		c.publish("update", st)
	}
}

// View is the state for the UI: the latest version and whether it is newer
// than the running one.
func (c *Checker) View(current string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{"latest": c.state.Latest, "url": c.state.URL, "checkedAt": c.state.CheckedAt, "newer": Newer(c.state.Latest, current)}
}

// ParseRelease reads tag_name ("v6.0" -> "6.0") and html_url of a release.
func ParseRelease(body []byte) (version, url string) {
	var r struct {
		Tag        string `json:"tag_name"`
		URL        string `json:"html_url"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(body, &r) != nil || r.Draft || r.Prerelease {
		return "", ""
	}
	v := strings.TrimPrefix(strings.TrimSpace(r.Tag), "v")
	if parts(v) == nil {
		return "", ""
	}
	if !strings.HasPrefix(r.URL, "https://github.com/") {
		r.URL = "https://github.com/andreybuteo/VPNCheck/releases/latest"
	}
	return v, r.URL
}

// Newer reports whether version a is greater than b ("6.0" > "5.2", "5.10" > "5.9").
func Newer(a, b string) bool {
	pa, pb := parts(a), parts(b)
	if pa == nil || pb == nil {
		return false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func parts(v string) []int {
	if v == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out = append(out, n)
	}
	return out
}
