package edge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// fakeBans serves POST /v1/bans like admin: it keeps what edges send and
// answers with the next queued answer, or an empty one.
type fakeBans struct {
	srv    *httptest.Server
	mu     sync.Mutex
	got    []BanSync
	status int
	answer string
}

func newFakeBans(t *testing.T) *fakeBans {
	t.Helper()
	a := &fakeBans{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/bans" || r.Header.Get("Authorization") != "Bearer t0k" {
			http.NotFound(w, r)
			return
		}
		var in BanSync
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.mu.Lock()
		defer a.mu.Unlock()
		a.got = append(a.got, in)
		if a.status != 0 {
			w.WriteHeader(a.status)
			return
		}
		if a.answer == "" {
			_ = json.NewEncoder(w).Encode(BanSyncAnswer{Cursor: in.Cursor})
			return
		}
		_, _ = w.Write([]byte(a.answer))
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeBans) set(status int, answer string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status, a.answer = status, answer
}

func (a *fakeBans) syncs() []BanSync {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]BanSync(nil), a.got...)
}

func banHarness(t *testing.T, a *fakeBans) *harness {
	t.Helper()
	return newHarness(t, map[string]string{"ADMIN_URL": a.srv.URL, "EDGE_SERVICE_TOKEN": "t0k", "INSTANCE": "edge-b", "LOG_SAMPLE_RATE": "1"})
}

func answer(cursor int64, more bool, bans ...SharedBan) string {
	b, _ := json.Marshal(BanSyncAnswer{Cursor: cursor, More: more, Bans: bans})
	return string(b)
}

func shared(rule string, start time.Time, d time.Duration) SharedBan {
	return SharedBan{IP: "198.51.100.7", Rule: rule, Host: "a.example.com", Path: "/wp-login.php", Start: start.UnixMilli(), End: start.Add(d).UnixMilli()}
}

func (h *harness) syncBans() (bool, error) {
	h.t.Helper()
	return h.srv.bans.sync(h.t.Context(), h.srv.store.load().active.banRules)
}

// A client another edge banned is refused here without tripping the trap, the
// access line names what tripped it there, and the ban is not reported back.
func TestBanSetOnAnotherEdgeIsEnforcedHere(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	a.set(0, answer(7, false, shared("trap", time.Now(), time.Hour)))
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	edgeError(t, h.do("GET", "/", nil), 403, "forbidden")
	if l := accessLine(t, h, 0); l["edge.action"] != "banned" || l["edge.ban.rule"] != "trap" || l["edge.ban.host"] != "a.example.com" || l["edge.ban.path"] != "/wp-login.php" {
		t.Fatalf("access line: %v", l)
	}
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if got := a.syncs(); got[1].Cursor != 7 || len(got[1].Bans) != 0 {
		t.Fatalf("second sync %+v, want cursor 7 and no bans", got[1])
	}
}

// Allow rules, the allowlist and the kill switch win over an imported ban, and
// it follows its rule, as a ban set here does.
func TestImportedBanYieldsLikeALocalOne(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	c := trapConfig(1)
	c.Global.ClientAllowlist = []string{trustedRange}
	h.load(envelope(c))
	a.set(0, answer(1, false, shared("trap", time.Now(), time.Hour)))
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if got := h.served(); got != 200 {
		t.Fatalf("allowlisted client: %d", got)
	}
	k := trapConfig(2)
	k.KillSwitch.Block = true
	h.load(envelope(k))
	if got := h.served(); got != 200 {
		t.Fatalf("kill switch on: %d", got)
	}
	h.load(envelope(testConfig(3)))
	if got := h.served(); got != 200 {
		t.Fatalf("rule removed: %d", got)
	}
	h.load(envelope(trapConfig(4)))
	if got := h.served(); got != 403 {
		t.Fatalf("rule back: %d", got)
	}
}

// Bans stay offered until admin accepts them, through an outage, without the
// client tripping the trap again; then they are not sent again.
func TestBansAreResentUntilAdminAcceptsThem(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	a.set(500, "")
	trip(t, h, "a.example.com")
	trip(t, h, "b.example.com", "CloudFront-Viewer-Address", "[2001:db8:1:2::9]:1")
	for range 2 {
		if _, err := h.syncBans(); err == nil {
			t.Fatal("a 500 was taken as accepted")
		}
	}
	a.set(0, "")
	for range 2 {
		if _, err := h.syncBans(); err != nil {
			t.Fatal(err)
		}
	}
	got := a.syncs()
	if len(got[0].Bans) != 2 || len(got[1].Bans) != 2 || len(got[2].Bans) != 2 || len(got[3].Bans) != 0 || got[0].Instance != "edge-b" {
		t.Fatalf("syncs %+v", got)
	}
}

// More bans than one sync carries all reach admin, in batches.
func TestABurstOfBansIsReportedInBatches(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	for i := range MaxBanReports + 5 {
		trip(t, h, "a.example.com", "CloudFront-Viewer-Address", fmt.Sprintf("10.9.%d.%d:1", i/250, i%250))
	}
	if more, err := h.syncBans(); err != nil || !more {
		t.Fatalf("more=%v err=%v", more, err)
	}
	if more, err := h.syncBans(); err != nil || more {
		t.Fatalf("more=%v err=%v", more, err)
	}
	if got := a.syncs(); len(got[0].Bans) != MaxBanReports || len(got[1].Bans) != 5 {
		t.Fatalf("batches of %d and %d", len(got[0].Bans), len(got[1].Bans))
	}
}

// A batch an older admin refuses for good (this edge's clock is ahead) is not
// sent again, so it can't hold up later bans.
func TestARefusedBatchDoesNotBlockLaterBans(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	trip(t, h, "a.example.com")
	a.set(422, "")
	if _, err := h.syncBans(); err == nil {
		t.Fatal("refusal not reported")
	}
	a.set(0, "")
	trip(t, h, "a.example.com", "CloudFront-Viewer-Address", otherClient)
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if got := a.syncs(); len(got[1].Bans) != 1 || got[1].Bans[0].IP == got[0].Bans[0].IP {
		t.Fatalf("after the refusal: %+v", got[1].Bans)
	}
	edgeError(t, h.do("GET", "/", nil), 403, "forbidden")
}

// A lift ends the ban here, and an older copy of the ban sent with it stays
// lifted; a later trip bans again.
func TestLiftArrivesWithTheBans(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	now := time.Now()
	clock := h.fakeClock(now)
	h.load(envelope(trapConfig(1)))
	trip(t, h, "a.example.com")
	lifted := shared("trap", now, time.Hour)
	lifted.Lifted = now.Add(time.Second).UnixMilli()
	a.set(0, answer(2, false, lifted))
	clock.Store(now.Add(2 * time.Second).UnixMilli())
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if got := h.served(); got != 200 {
		t.Fatalf("after the lift: %d", got)
	}
	trip(t, h, "a.example.com")
	if _, err := h.syncBans(); err != nil { // the same lift, replayed
		t.Fatal(err)
	}
	if got := h.served(); got != 403 {
		t.Fatalf("banned again, lift replayed: %d", got)
	}
}

// A client that trips the trap again before this edge hears of the lift stays
// banned, and admin is told: it shows the ban and gives it to every edge.
func TestTripBeforeTheLiftArrivesIsReported(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	now := time.Now()
	clock := h.fakeClock(now)
	h.load(envelope(trapConfig(1)))
	trip(t, h, "a.example.com")
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	again := now.Add(2 * time.Second)
	clock.Store(again.UnixMilli())
	trip(t, h, "a.example.com")
	lifted := shared("trap", now, time.Hour)
	lifted.Lifted = now.Add(time.Second).UnixMilli()
	a.set(0, answer(2, false, lifted))
	for range 2 {
		if _, err := h.syncBans(); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.served(); got != 403 {
		t.Fatalf("banned again after the lift: %d", got)
	}
	if got := a.syncs()[2].Bans; len(got) != 1 || got[0].Start != again.UnixMilli() {
		t.Fatalf("the sync after the lift sent %+v, want the ban from %d", got, again.UnixMilli())
	}
}

// A client was lifted and then banned again, for less time, while this edge
// could not reach admin. The new ban replaces the lifted one, so the client is
// let in when the new one ends.
func TestABanAfterAMissedLiftReplacesTheLiftedOne(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	now := time.Now()
	clock := h.fakeClock(now)
	h.load(envelope(trapConfig(1)))
	a.set(0, answer(1, false, shared("trap", now.Add(-time.Hour), 30*24*time.Hour)))
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	again := shared("trap", now, time.Hour)
	again.Lifted = now.Add(-time.Minute).UnixMilli()
	a.set(0, answer(3, false, again))
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if got := h.served(); got != 403 {
		t.Fatalf("while the new ban runs: %d", got)
	}
	clock.Store(now.Add(2 * time.Hour).UnixMilli())
	if got := h.served(); got != 200 {
		t.Fatalf("after the new ban ended: %d", got)
	}
}

// An address keeps one ban, so one whose rule is gone is passed over. When a
// publish brings that rule back, every ban is read again, once.
func TestBansAreReadAgainWhenTheRulesThatBanChange(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	a.set(0, answer(7, false, shared("trap", time.Now(), time.Hour), shared("old-trap", time.Now(), time.Hour)))
	for _, c := range []*snapshot.Config{trapConfig(1), trapConfig(2), trapConfig(3), trapConfig(4)} {
		if c.Version >= 3 {
			c.ConfigRules[len(c.ConfigRules)-1].ID = "old-trap"
		}
		h.load(envelope(c))
		if _, err := h.syncBans(); err != nil {
			t.Fatal(err)
		}
		if got := h.served(); got != 403 {
			t.Fatalf("version %d: %d", c.Version, got)
		}
	}
	var cursors []int64
	for _, s := range a.syncs() {
		cursors = append(cursors, s.Cursor)
	}
	if !slices.Equal(cursors, []int64{0, 7, 0, 7}) {
		t.Fatalf("cursors sent %v, want a restart at version 3 only", cursors)
	}
}

// Bad answers keep the table and the cursor, and bans admin accepted are not
// sent again.
func TestBadBanAnswerChangesNothing(t *testing.T) {
	for name, body := range map[string]string{"not JSON": `{`, "a bad address": `{"cursor":9,"bans":[{"ip":"203.0.113.9","rule":"trap","start":1,"end":99999999999999},{"ip":"nope"}]}`} {
		t.Run(name, func(t *testing.T) {
			a := newFakeBans(t)
			h := banHarness(t, a)
			h.load(envelope(trapConfig(1)))
			a.set(0, body)
			if _, err := h.syncBans(); err == nil {
				t.Fatal("accepted")
			}
			if n := h.metrics()["edge_bans"]; n != 0 || h.srv.bans.cursor != 0 {
				t.Fatalf("bans %v cursor %d", n, h.srv.bans.cursor)
			}
		})
	}
}

// A connection cut mid-answer is a failed sync.
func TestTruncatedBanAnswerFails(t *testing.T) {
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte(`{"cursor":1`))
	}))
	defer admin.Close()
	h := newHarness(t, map[string]string{"ADMIN_URL": admin.URL, "EDGE_SERVICE_TOKEN": "t0k"})
	h.load(envelope(trapConfig(1)))
	if _, err := h.syncBans(); err == nil {
		t.Fatal("accepted")
	}
}

// An imported ban that finds its shard full is dropped and counted.
func TestImportIntoAFullTableIsCounted(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.srv.edge.bans = ratelimit.NewBans(1)
	h.srv.m.bans = h.srv.edge.bans
	for i := range 1000 {
		h.srv.edge.bans.Add(netip.AddrFrom4([4]byte{10, 1, byte(i / 250), byte(i % 250)}), ratelimit.Ban{Rule: "trap", End: time.Now().Add(time.Hour).UnixMilli()}, nil)
	}
	h.load(envelope(trapConfig(1)))
	a.set(0, answer(1, false, shared("trap", time.Now(), time.Hour)))
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if n := h.metrics()["edge_ban_dropped_total"]; n != 1 || h.served() != 200 {
		t.Fatalf("dropped %v", n)
	}
}

// The loop sends a new ban at once, not at its next tick, keeps going through
// an admin outage and counts it.
func TestBanSyncLoop(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	h.srv.bans.every = time.Minute
	done := make(chan struct{})
	ctx := t.Context()
	go func() { h.srv.bans.run(ctx); close(done) }()
	t.Cleanup(func() { <-done })
	waitFor(t, func() bool { return len(a.syncs()) == 1 })
	time.Sleep(2 * banSyncGap)
	trip(t, h, "a.example.com")
	waitFor(t, func() bool { s := a.syncs(); return len(s) == 2 && len(s[1].Bans) == 1 })
}

func TestBanSyncLoopBacksOffAndCatchesUp(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	h.srv.bans.every = time.Millisecond
	a.set(503, "")
	done := make(chan struct{})
	ctx := t.Context()
	go func() { h.srv.bans.run(ctx); close(done) }()
	t.Cleanup(func() { <-done })
	waitFor(t, func() bool { return h.metrics()["edge_ban_sync_failures_total"] >= 3 })
	a.set(0, answer(5, true, shared("trap", time.Now(), time.Hour)))
	waitFor(t, func() bool { return h.served() == 403 })
}

// A longer answer would be cut and fail every sync, so the largest one admin
// can send, each character escaped, must fit what the edge reads: a full page
// of 2,000 bans with the longest rule, host and path admin takes.
func TestTheLargestBanAnswerIsRead(t *testing.T) {
	esc := func(n int) string { return strings.Repeat("<", n) }
	at := time.Now().UnixMilli()
	const ip = "2001:db8:1111:2222::"
	out := BanSyncAnswer{Cursor: 1 << 50, More: true}
	for range 2000 {
		out.Bans = append(out.Bans, SharedBan{IP: ip, Rule: esc(200), Host: esc(255), Path: esc(128), Start: at, End: at, Lifted: at})
	}
	b, _ := json.Marshal(out)
	t.Logf("%d of %d bytes", len(b), maxBanSyncBytes)
	if len(b) >= maxBanSyncBytes {
		t.Fatalf("%d bytes, over the %d an edge reads", len(b), maxBanSyncBytes)
	}
}

// Anything admin sends is applied or refused, never a panic.
func FuzzApplyBans(f *testing.F) {
	for _, s := range []string{answer(3, true, shared("trap", time.Now(), time.Hour)), `{"bans":[{"ip":"::ffff:1.2.3.4","rule":"trap","start":-1,"end":9223372036854775807}]}`, `{"bans":[{"ip":"fe80::1%eth0","lifted":-5}]}`, `null`, `[]`, ``} {
		f.Add([]byte(s))
	}
	s, _ := inMemoryEdge(f, testConfig(1), "/")
	d := &banSyncer{p: s.poller, edge: s.edge}
	f.Fuzz(func(t *testing.T, b []byte) {
		n, c := s.edge.bans.Len(), d.cursor
		if _, err := d.apply(b, map[string]bool{"trap": true}); err != nil && (s.edge.bans.Len() != n || d.cursor != c) {
			t.Fatal("a refused answer changed the bans")
		}
	})
}
