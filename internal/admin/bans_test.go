package admin

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

func trapRule() snapshot.ConfigRule {
	return snapshot.ConfigRule{ID: "trap", Expression: mustParse(`starts_with(http.request.uri.path, "/wp-")`), Settings: snapshot.Settings{Block: new("block"), Ban: new(snapshot.Duration(time.Hour))}}
}

func syncBans(t *testing.T, e *client, instance string, cursor int64, bans ...edge.BanReport) edge.BanSyncAnswer {
	t.Helper()
	return decode[edge.BanSyncAnswer](t, e.do("POST", "/v1/bans", edge.BanSync{Instance: instance, Cursor: cursor, Bans: bans}))
}

// A ban one edge sends reaches another at its next sync, once; a restarted
// edge starts from 0 and gets every running ban; a lift reaches both.
func TestBansReachEveryEdgeAndSurviveARestart(t *testing.T) {
	h, pub, e, _ := listHarness(t)
	now := h.now()
	b := syncBans(t, e, "edge-b", 0)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", now.Add(-time.Minute), time.Hour), ban("203.0.113.6", now.Add(-2*time.Hour), time.Hour))
	got := syncBans(t, e, "edge-b", b.Cursor)
	if len(got.Bans) != 1 || got.Bans[0].IP != "203.0.113.5" || got.Bans[0].Rule != "trap" || got.Bans[0].Path != "/wp-login.php" ||
		got.Bans[0].Start != now.Add(-time.Minute).UnixMilli() || got.Bans[0].End != now.Add(59*time.Minute).UnixMilli() || got.Bans[0].Lifted != 0 {
		t.Fatalf("edge-b got %+v", got)
	}
	if again := syncBans(t, e, "edge-b", got.Cursor); len(again.Bans) != 0 || again.Cursor != got.Cursor {
		t.Fatalf("sent twice: %+v", again)
	}
	if fresh := syncBans(t, e, "edge-c", 0); len(fresh.Bans) != 1 {
		t.Fatalf("a new edge got %+v", fresh)
	}
	status(t, pub.do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.5"}), http.StatusNoContent)
	lift := syncBans(t, e, "edge-b", got.Cursor)
	if len(lift.Bans) != 1 || lift.Bans[0].Lifted <= lift.Bans[0].Start {
		t.Fatalf("lift %+v", lift)
	}
	// A late report of the lifted ban goes out as lifted, never as running.
	late := syncBans(t, e, "edge-d", lift.Cursor, ban("203.0.113.5", now.Add(-30*time.Second), time.Hour))
	if len(late.Bans) != 1 || late.Bans[0].Lifted == 0 {
		t.Fatalf("late report answered %+v", late)
	}
}

// A client is lifted, then trips the trap again before another edge syncs. That
// edge gets the new ban with the lift, so it can end the ban it still holds.
func TestABanAfterALiftCarriesTheLift(t *testing.T) {
	h, pub, e, _ := listHarness(t)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now().Add(-time.Hour), 30*24*time.Hour))
	held := syncBans(t, e, "edge-b", 0)
	status(t, pub.do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.5"}), http.StatusNoContent)
	lifted := h.now()
	h.advance(time.Minute)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	got := syncBans(t, e, "edge-b", held.Cursor)
	if len(got.Bans) != 1 || got.Bans[0].Start != h.now().UnixMilli() || got.Bans[0].Lifted < lifted.UnixMilli() || got.Bans[0].Lifted > got.Bans[0].Start {
		t.Fatalf("got %+v, want the new ban with the lift at %d", got.Bans, lifted.UnixMilli())
	}
	// An edge cut off until the new ban ended too still learns of the lift.
	h.advance(48 * time.Hour)
	if late := syncBans(t, e, "edge-c", held.Cursor); len(late.Bans) != 1 || late.Bans[0].Lifted != got.Bans[0].Lifted {
		t.Fatalf("two days later: %+v, want the lift", late.Bans)
	}
	// The cleanup keeps it as long as the lifted ban could still run.
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{20 * 24 * time.Hour, 1}, {9 * 24 * time.Hour, 0}} {
		h.advance(c.after)
		if err := h.s.dropOldStats(t.Context()); err != nil {
			t.Fatal(err)
		}
		if late := syncBans(t, e, "edge-c", held.Cursor); len(late.Bans) != c.want {
			t.Fatalf("%v later: %+v, want %d", c.after, late.Bans, c.want)
		}
	}
}

// The longest ban a rule can set is shared. A sync that names no edge, or holds
// more bans than one sends, is refused and stores nothing.
func TestBanSyncAcceptsOnlyWhatAnEdgeCanSend(t *testing.T) {
	h, pub, e, _ := listHarness(t)
	now := h.now()
	longest := ban("203.0.113.5", now, 30*24*time.Hour)
	for name, in := range map[string]edge.BanSync{
		"no instance":     {Bans: []edge.BanReport{longest}},
		"NUL in instance": {Instance: "edge\x00a", Bans: []edge.BanReport{longest}},
		"201 bans":        {Instance: "edge-a", Bans: slices.Repeat([]edge.BanReport{longest}, edge.MaxBanReports+1)},
	} {
		t.Run(name, func(t *testing.T) {
			status(t, e.do("POST", "/v1/bans", in), http.StatusUnprocessableEntity)
		})
	}
	status(t, e.do("POST", "/v1/bans", "not json"), http.StatusBadRequest)
	status(t, pub.do("POST", "/v1/bans", edge.BanSync{Instance: "edge-a", Bans: []edge.BanReport{longest}}), http.StatusForbidden)
	if got := syncBans(t, e, "edge-b", 0); len(got.Bans) != 0 {
		t.Fatalf("a refused ban was stored: %+v", got)
	}
	syncBans(t, e, "edge-a", 0, longest, ban("203.0.113.6", now, 30*24*time.Hour+time.Second))
	if got := syncBans(t, e, "edge-b", 0); len(got.Bans) != 1 || got.Bans[0].End-got.Bans[0].Start != (30*24*time.Hour).Milliseconds() {
		t.Fatalf("the other edge got %+v, want only the 30 day ban", got)
	}
}

// An edge whose clock runs far ahead sends a ban no lift could end yet, next
// to a good one. The good one is shared, the edge still gets the other edges'
// bans in the same answer, and one line names the edge and why.
func TestABanNoEdgeShouldShareIsSkippedAlone(t *testing.T) {
	h, _, e, _ := listHarness(t)
	now := h.now()
	syncBans(t, e, "edge-b", 0, ban("198.51.100.1", now, time.Hour))
	h.logs.Reset()
	got := syncBans(t, e, "edge-a", 0, ban("203.0.113.5", now.Add(5*time.Hour), time.Hour), ban("203.0.113.6", now, time.Hour), ban("203.0.113.7", now.Add(6*time.Hour), time.Hour))
	if len(got.Bans) != 2 || got.Bans[0].IP != "198.51.100.1" || got.Bans[1].IP != "203.0.113.6" {
		t.Fatalf("answered %+v", got.Bans)
	}
	var line struct {
		Level, Edge, Reason string
		Skipped             int
	}
	if err := json.Unmarshal(h.logs.Bytes(), &line); err != nil {
		t.Fatalf("want one line: %v in %s", err, h.logs.String())
	}
	if line.Level != "WARN" || line.Edge != "edge-a" || line.Skipped != 2 || line.Reason != "it starts more than 5 minutes from now" {
		t.Fatalf("logged %+v", line)
	}
}

// After a restore the cursor an edge holds is past the end: it starts over.
func TestBanCursorPastTheEndStartsOver(t *testing.T) {
	h, _, e, _ := listHarness(t)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	if got := syncBans(t, e, "edge-b", 1<<40); len(got.Bans) != 1 || got.Cursor >= 1<<40 {
		t.Fatalf("%+v", got)
	}
}

// A new edge reads more bans than one page holds, without a gap or a repeat.
func TestBansArePaged(t *testing.T) {
	h, _, e, _ := listHarness(t)
	if _, err := h.owner.Exec(t.Context(), `INSERT INTO bans (replica, ip, rule, host, path, started_at, ends_at)
		SELECT 'edge-a', host('10.0.0.0'::inet + g), 'trap', 'h', '/', $1, $2 FROM generate_series(1, $3) g`, h.now(), h.now().Add(time.Hour), banPage+1); err != nil {
		t.Fatal(err)
	}
	p1 := syncBans(t, e, "edge-b", 0)
	p2 := syncBans(t, e, "edge-b", p1.Cursor)
	seen := map[string]bool{}
	for _, b := range append(p1.Bans, p2.Bans...) {
		seen[b.IP] = true
	}
	if !p1.More || p2.More || len(p1.Bans) != banPage || len(p2.Bans) != 1 || len(seen) != banPage+1 {
		t.Fatalf("pages of %d (more %v) and %d (more %v), %d addresses", len(p1.Bans), p1.More, len(p2.Bans), p2.More, len(seen))
	}
}

// While one write to bans is open, another waits, so an edge can't read past a
// seq that commits later.
func TestBanWritesCommitInOrder(t *testing.T) {
	h, _, e, _ := listHarness(t)
	tx, err := h.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }() //nolint:usetesting // a failed test must still free the connection
	if err := lockBans(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "INSERT INTO bans (replica, ip, rule, host, path, started_at, ends_at) VALUES ('edge-slow', '203.0.113.1', 'trap', 'h', '/', $1, $2)", h.now(), h.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	second := make(chan edge.BanSyncAnswer, 1)
	go func() { second <- syncBans(t, e, "edge-a", 0, ban("203.0.113.2", h.now(), time.Hour)) }()
	select {
	case a := <-second:
		t.Fatalf("the second write did not wait: %+v", a)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := <-second; len(a.Bans) != 2 {
		t.Fatalf("answer %+v", a)
	}
}

// One edge writing bans never blocks another's idle poll.
func TestIdleBanSyncDoesNotWaitForWriters(t *testing.T) {
	h, _, e, _ := listHarness(t)
	err := pgx.BeginFunc(t.Context(), h.db, func(tx pgx.Tx) error {
		if err := lockBans(t.Context(), tx); err != nil {
			return err
		}
		syncBans(t, e, "edge-b", 0)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Two real edges on one admin: a scanner that trips the trap on one is refused
// by the other, a third edge started later refuses it from its first requests,
// and a lift lets it back in on all of them.
func TestTwoEdgesShareBans(t *testing.T) {
	h, pub := published(t)
	c := testConfig()
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "trap", Expression: mustParse(`starts_with(http.request.uri.path, "/wp-")`), Settings: snapshot.Settings{Block: new("block"), Ban: new(snapshot.Duration(time.Hour))}})
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("trap"), 201)
	start, get := realEdges(t, h, pub)
	a, b := start("edge-a"), start("edge-b")
	if get(b, "/") != 200 {
		t.Fatal("refused before the ban")
	}
	if get(a, "/wp-login.php") != 403 {
		t.Fatal("trap did not block")
	}
	t0 := time.Now()
	waitFor(t, func() bool { return get(b, "/") == 403 })
	t.Logf("ban reached the other edge in %v", time.Since(t0))
	d := start("edge-new")
	if get(d, "/") != 403 {
		t.Fatal("an edge started after the ban served the banned client")
	}
	status(t, pub.do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.77"}), http.StatusNoContent)
	t0 = time.Now()
	for _, x := range []string{a, b, d} {
		waitFor(t, func() bool { return get(x, "/") == 200 })
	}
	t.Logf("lift reached every edge in %v", time.Since(t0))
}

// realEdges starts edges on one admin, on the real clock. start runs one and
// returns its URL; get is a client's status for a path.
func realEdges(t *testing.T, h *harness, pub *client) (start func(name string) string, get func(base, path string) int) {
	t.Helper()
	h.s.now = time.Now
	plain := httptest.NewServer(h.s.Handler())
	t.Cleanup(plain.Close)
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(up.Close)
	token := h.edgeToken(pub)
	return func(name string) string {
			cfg, err := edge.LoadConfig(env(map[string]string{"ADMIN_URL": plain.URL, "EDGE_SERVICE_TOKEN": token, "CLIENT_IP_SOURCE": "cloudfront", "TRUSTED_PROXIES": "127.0.0.1/32", "UPSTREAM_URL": up.URL, "INSTANCE": name, "DRAIN_DELAY": "1ms", "STATS_INTERVAL": "200ms"}))
			if err != nil {
				t.Fatal(err)
			}
			pubL, _ := net.Listen("tcp", "127.0.0.1:0")
			inL, _ := net.Listen("tcp", "127.0.0.1:0")
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- edge.New(cfg, slog.New(slog.DiscardHandler), nil).Run(ctx, pubL, inL) }()
			t.Cleanup(func() { cancel(); <-done })
			waitFor(t, func() bool {
				resp, err := http.Get("http://" + inL.Addr().String() + "/readyz")
				if err != nil {
					return false
				}
				_ = resp.Body.Close()
				return resp.StatusCode == 200
			})
			return "http://" + pubL.Addr().String()
		}, func(base, path string) int {
			req, _ := http.NewRequest("GET", base+path, nil)
			req.Header.Set("CloudFront-Viewer-Address", "203.0.113.77:1")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode
		}
}

// Ended bans nobody lifted are kept for a week.
func TestEndedBansAreKeptForAWeek(t *testing.T) {
	h, _, e, _ := listHarness(t)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	for _, s := range []struct {
		after time.Duration
		want  int
	}{{7 * 24 * time.Hour, 1}, {2 * time.Hour, 0}} {
		h.advance(s.after)
		if err := h.s.dropOldStats(t.Context()); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := h.db.QueryRow(t.Context(), "SELECT count(*) FROM bans").Scan(&n); err != nil || n != s.want {
			t.Fatalf("%v later: %d bans, want %d, %v", s.after, n, s.want, err)
		}
	}
}
