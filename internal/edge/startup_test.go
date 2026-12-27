package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// startAdmin serves a policy, IP lists and bans, each ban on its own page.
type startAdmin struct {
	srv     *httptest.Server
	policy  atomic.Pointer[[]byte]
	bans    []SharedBan
	manual  *ManualBans  // sent until the edge names its tag
	down    atomic.Bool  // every path answers 503
	refuse  atomic.Int32 // list and ban requests left to answer 503
	hang    atomic.Bool  // list and ban requests never answer
	waiting atomic.Int32
}

func newStartAdmin(t *testing.T, bans ...SharedBan) *startAdmin {
	t.Helper()
	a := &startAdmin{bans: bans}
	a.publish(t, 1)
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.down.Load() {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/v1/snapshot" {
			_, _ = w.Write(*a.policy.Load())
			return
		}
		var in BanSync
		_ = json.NewDecoder(r.Body).Decode(&in)
		if a.hang.Load() {
			a.waiting.Add(1)
			<-r.Context().Done()
			return
		}
		if a.refuse.Add(-1) >= 0 {
			w.WriteHeader(503)
			return
		}
		// Slower than a first request, so an edge that doesn't wait shows it.
		time.Sleep(100 * time.Millisecond)
		switch r.URL.Path {
		case "/v1/ip-lists":
			_, _ = w.Write([]byte(awsBody))
		case "/v1/bans":
			if a.manual != nil && in.ManualTag != a.manual.Tag {
				_ = json.NewEncoder(w).Encode(BanSyncAnswer{Cursor: in.Cursor, More: len(a.bans) > 0, Manual: a.manual})
				return
			}
			i := int(in.Cursor)
			if i >= len(a.bans) {
				_, _ = w.Write([]byte(answer(in.Cursor, false)))
				return
			}
			_, _ = w.Write([]byte(answer(in.Cursor+1, i+1 < len(a.bans), a.bans[i])))
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

// publish serves a policy with a trap rule and a rule that blocks the aws list.
func (a *startAdmin) publish(t *testing.T, version int64) {
	t.Helper()
	c := trapConfig(version)
	c.ConfigRules = append(c.ConfigRules, denyConfig(version).ConfigRules[len(denyConfig(version).ConfigRules)-1])
	b, err := json.Marshal(envelope(c))
	if err != nil {
		t.Fatal(err)
	}
	a.policy.Store(&b)
}

func bannedIP(ip, rule string, d time.Duration) SharedBan {
	b := shared(rule, time.Now().Add(-time.Minute), d)
	b.IP = ip
	return b
}

// startEdge runs a whole replica. first waits until it is ready and returns
// the status of one client's request.
func startEdge(t *testing.T, a *startAdmin, set ...string) (h *harness, first func(ip string) int) {
	t.Helper()
	env := map[string]string{"ADMIN_URL": a.srv.URL, "EDGE_SERVICE_TOKEN": "t0k", "DRAIN_DELAY": "1ms", "POLL_INTERVAL": "1s"}
	for i := 0; i+1 < len(set); i += 2 {
		env[set[i]] = set[i+1]
	}
	h = newHarness(t, env)
	pub, in := listen(t), listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- h.srv.Run(ctx, pub, in) }()
	t.Cleanup(func() { cancel(); <-done })
	return h, func(ip string) int {
		waitFor(t, h.srv.ready)
		req, _ := http.NewRequest("GET", "http://"+pub.Addr().String()+"/", nil)
		req.Host = "api.example.com"
		req.Header.Set("CloudFront-Viewer-Address", ip+":1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
}

func setStartupLimit(t *testing.T, d time.Duration) {
	t.Helper()
	old := startupLoadTimeout
	startupLoadTimeout = d
	t.Cleanup(func() { startupLoadTimeout = old })
}

// A replica that replaces another refuses banned and listed clients from its
// first request, also when admin fails for a moment, and when a longer ban of
// the same client belongs to a rule the policy no longer has.
func TestNewEdgeRefusesBannedAndListedClientsFromTheFirstRequest(t *testing.T) {
	for name, failures := range map[string]int32{"admin healthy": 0, "admin restarting": 4} {
		t.Run(name, func(t *testing.T) {
			a := newStartAdmin(t, bannedIP("203.0.113.5", "trap", time.Hour), bannedIP("203.0.113.5", "removed", 2*time.Hour), bannedIP("203.0.113.6", "trap", time.Hour))
			a.refuse.Store(failures)
			_, first := startEdge(t, a)
			for ip, want := range map[string]int{"203.0.113.5": 403, "203.0.113.6": 403, "198.51.100.9": 403, "203.0.113.7": 200} {
				if got := first(ip); got != want {
					t.Errorf("first request from %s answered %d, want %d", ip, got, want)
				}
			}
		})
	}
}

// An edge with no policy to start from isn't ready until admin is back, and
// then has the lists and bans before it takes traffic.
func TestEdgeStartedWithoutAdminLoadsBansWithItsFirstPolicy(t *testing.T) {
	a := newStartAdmin(t, bannedIP("203.0.113.5", "trap", time.Hour))
	a.down.Store(true)
	h, first := startEdge(t, a)
	waitFor(t, func() bool { return len(h.logs.lines("no snapshot source succeeded; staying not ready")) == 1 })
	a.down.Store(false)
	if got := first("203.0.113.5"); got != 403 {
		t.Fatalf("first request from a banned client answered %d", got)
	}
	if got := first("198.51.100.9"); got != 403 {
		t.Fatalf("first request from a listed client answered %d", got)
	}
}

// Admin that serves the policy but never answers for lists and bans delays a
// new edge only up to the limit. It says so, serves, and catches up later.
func TestStartupWaitIsBounded(t *testing.T) {
	setStartupLimit(t, 200*time.Millisecond)
	a := newStartAdmin(t, bannedIP("203.0.113.5", "trap", time.Hour))
	a.hang.Store(true)
	h, first := startEdge(t, a)
	if got := first("203.0.113.5"); got != 200 {
		t.Fatalf("answered %d, want 200: nothing is known about this client", got)
	}
	for _, what := range []string{"IP lists", "bans"} {
		if n := len(h.logs.lines("taking traffic before " + what + " loaded")); n != 1 {
			t.Errorf("%d warnings for %s, want 1", n, what)
		}
	}
}

// Only the first policy waits: a later one is active at once although admin
// no longer answers for lists and bans.
func TestLaterPoliciesDoNotWait(t *testing.T) {
	setStartupLimit(t, time.Hour)
	a := newStartAdmin(t)
	h, first := startEdge(t, a)
	first("203.0.113.5")
	a.hang.Store(true)
	waitFor(t, func() bool { return a.waiting.Load() > 0 })
	a.publish(t, 2)
	waitFor(t, func() bool { return activeVersion(h) == 2 })
}

// With admin down, an edge that has a bootstrap file is ready at once.
func TestBootstrapDoesNotWaitForAdmin(t *testing.T) {
	setStartupLimit(t, time.Hour)
	path := filepath.Join(t.TempDir(), "bootstrap.json")
	e := envelope(testConfig(7))
	e.ExportedAt = time.Now()
	writeEnvelope(t, path, e)
	a := newStartAdmin(t)
	a.down.Store(true)
	h, first := startEdge(t, a, "BOOTSTRAP_PATH", path)
	if got := first("203.0.113.5"); got != 200 || h.srv.store.load().source != "bootstrap" {
		t.Fatalf("answered %d from %s", got, h.srv.store.load().source)
	}
}
