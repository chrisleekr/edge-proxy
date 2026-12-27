package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// attackRule is a draft rule nobody has published.
func attackRule() snapshot.ConfigRule {
	return snapshot.ConfigRule{ID: "attack", Expression: mustParse(`http.request.uri.query.decoded wildcard $attack_query and http.request.method eq "GET"`), Settings: snapshot.Settings{Block: new("block")}}
}

func attackDraft() *snapshot.Config {
	c := testConfig()
	c.Global.Lists = map[string]expr.ValueList{"attack_query": {Field: expr.QueryDecodedField, Values: []string{"*union*select*", "*waitfor delay*"}}}
	c.ConfigRules = append(c.ConfigRules, trapRule(), attackRule())
	return c
}

type captureStarted struct {
	Capture    captureRow `json:"capture"`
	Conditions []string   `json:"conditions"`
	NewRule    bool       `json:"new_rule"`
}

type captureAnswer struct {
	Replica  string           `json:"replica"`
	Edges    []captureEdge    `json:"edges"`
	Counts   map[string]int64 `json:"counts"`
	Examples []struct {
		Seq     int64               `json:"seq"`
		Edge    string              `json:"edge"`
		Example edge.CaptureExample `json:"example"`
	} `json:"examples"`
	Ended *struct {
		Reason string `json:"reason"`
		By     string `json:"by"`
	} `json:"ended"`
}

func startsCapture(t *testing.T, c *client) captureStarted {
	t.Helper()
	resp := c.do("POST", "/api/capture", map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack"})
	if resp.StatusCode != 201 {
		t.Fatalf("start: %d %s", resp.StatusCode, body(resp))
	}
	return decode[captureStarted](t, resp)
}

// polls is the open page's request for results.
func polls(t *testing.T, c *client, id string, seen map[string]int64) captureAnswer {
	t.Helper()
	resp := c.do("POST", "/api/capture/"+id+"/results", map[string]any{"seen": seen})
	if resp.StatusCode != 200 {
		t.Fatalf("results: %d %s", resp.StatusCode, body(resp))
	}
	return decode[captureAnswer](t, resp)
}

// ages moves the running capture back in time on the database's clock.
func (h *harness) ages(d time.Duration) {
	h.t.Helper()
	if _, err := h.db.Exec(h.t.Context(), "UPDATE live_captures SET started_at = started_at - $1::interval, lease_ends = lease_ends - $1::interval, ends_at = ends_at - $1::interval WHERE ended_at IS NULL", d); err != nil {
		h.t.Fatal(err)
	}
}

func reports(t *testing.T, e *client, id string, r edge.CaptureReport) *http.Response {
	t.Helper()
	return e.do("POST", "/v1/capture/"+id+"/results", r)
}

func example(class string, n int) edge.CaptureExample {
	return edge.CaptureExample{At: int64(n), Class: class, Line: json.RawMessage(fmt.Sprintf(`{"n":%d}`, n))}
}

// A rule is compared with the live one of the same ID, so both answers say when
// there is none.
func TestATestSaysWhenNoLiveRuleHasTheID(t *testing.T) {
	_, pub, _ := banHarness(t)
	for rule, want := range map[string]bool{"trap": false, "attack": true} {
		in := map[string]any{"config": attackDraft(), "phase": "config", "rule": rule}
		resp := pub.do("POST", "/api/capture", in)
		if resp.StatusCode != 201 {
			t.Fatalf("start: %d %s", resp.StatusCode, body(resp))
		}
		st := decode[captureStarted](t, resp)
		if st.NewRule != want {
			t.Errorf("live test of %s: new_rule %v", rule, st.NewRule)
		}
		pub.do("POST", "/api/capture/"+st.Capture.ID+"/stop", map[string]any{"reason": "stopped"}).Body.Close()
		in["lines"] = "not a line"
		resp = pub.do("POST", "/api/past-requests", in)
		if resp.StatusCode != 200 {
			t.Fatalf("check: %d %s", resp.StatusCode, body(resp))
		}
		if a := decode[pastAnswer](t, resp); a.NewRule != want {
			t.Errorf("past requests of %s: new_rule %v", rule, a.NewRule)
		}
	}
}

// A person tests a rule nobody has published: edges hear of it in the next ban
// sync, fetch the draft, and what they find reaches the page once. The policy
// edges serve does not change.
func TestCaptureReachesTheEdgesAndThePage(t *testing.T) {
	h, pub, e := banHarness(t)
	before := e.do("GET", "/v1/snapshot", nil)
	if a := syncBans(t, e, "edge-1", 0); a.Capture != nil {
		t.Fatalf("offered before a start: %+v", a.Capture)
	}
	st := startsCapture(t, pub)
	if want := []string{"the text after ? in its address fits one of the 2 patterns in the list “attack_query”", "its method is “GET”"}; !slices.Equal(st.Conditions, want) {
		t.Fatalf("conditions %q", st.Conditions)
	}
	if d := st.Capture.EndsAt.Sub(st.Capture.StartedAt); d != edge.CaptureMax || st.Capture.By != "pub" {
		t.Fatalf("capture %+v", st.Capture)
	}
	id := st.Capture.ID
	// Both ways a ban sync ends carry the offer: with bans to send and without.
	for _, cursor := range []int64{0, 0} {
		o := syncBans(t, e, "edge-1", cursor, edge.BanReport{IP: "192.0.2.9", Rule: "trap", Start: h.now().UnixMilli(), End: h.now().Add(time.Hour).UnixMilli()}).Capture
		if o == nil || o.ID != id || o.ValidMS <= 0 || o.ValidMS > captureLease.Milliseconds() {
			t.Fatalf("offer %+v", o)
		}
	}
	if o := syncBans(t, e, "edge-1", 1).Capture; o == nil {
		t.Fatal("an idle ban sync has no offer")
	}
	d := decode[edge.CaptureDraft](t, e.do("GET", "/v1/capture/"+id, nil))
	var cfg snapshot.Config
	if err := json.Unmarshal(d.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	if d.Rule != "attack" || d.Phase != expr.PhaseConfig || d.LeftMS <= 0 || !slices.ContainsFunc(cfg.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID == "attack" }) {
		t.Fatalf("draft %+v", d)
	}
	if after := e.do("GET", "/v1/snapshot", nil); after.Header.Get("ETag") != before.Header.Get("ETag") || strings.Contains(body(after), "attack") {
		t.Fatal("the snapshot changed")
	}

	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a", Counts: edge.CaptureCounts{Arrived: 5, Matched: 2}, Examples: []edge.CaptureExample{example("change", 1), example("match", 2)}}), 200)
	// edge-1 restarts and counts from zero; edge-2 can't read the draft.
	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "b", Counts: edge.CaptureCounts{Arrived: 3, Matched: 1}, Examples: []edge.CaptureExample{example("no_match", 3)}}), 200)
	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-2", Run: "c", Problem: "This edge can't read the draft: \x00unknown field"}), 200)
	if _, err := h.db.Exec(t.Context(), `INSERT INTO fleet (instance, last_seen, config_source, bootstrap_age_seconds, versions) VALUES ('edge-1', $1, 'admin', 0, '{1}'), ('edge-3', $1, 'admin', 0, '{1}'), ('edge-0', $2, 'admin', 0, '{1}')`, h.now(), h.now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	a := polls(t, pub, id, nil)
	if a.Counts["arrived"] != 8 || a.Counts["matched"] != 3 || len(a.Examples) != 3 || a.Examples[0].Edge != "edge-1" || a.Examples[0].Example.Class != "change" || string(a.Examples[0].Example.Line) != `{"n":1}` {
		t.Fatalf("answer %+v", a)
	}
	// edge-3 is up and never joined, as an older edge doesn't; edge-0 is gone.
	if want := []captureEdge{{Instance: "edge-1", Checking: true}, {Instance: "edge-3"}, {Instance: "edge-2", Problem: "This edge can't read the draft: unknown field"}}; !slices.Equal(a.Edges, want) {
		t.Fatalf("edges %+v", a.Edges)
	}
	if again := polls(t, pub, id, map[string]int64{a.Replica: a.Examples[2].Seq}); len(again.Examples) != 0 || again.Counts["arrived"] != 8 {
		t.Fatalf("sent twice: %+v", again)
	}

	if got := decode[captureAnswer](t, pub.do("POST", "/api/capture/"+id+"/stop", map[string]string{"reason": "stopped"})); got.Ended == nil || got.Ended.Reason != "stopped" || got.Ended.By != "pub" {
		t.Fatalf("stop %+v", got)
	}
	if a := syncBans(t, e, "edge-1", 1); a.Capture != nil {
		t.Fatal("offered after the stop")
	}
	status(t, e.do("GET", "/v1/capture/"+id, nil), 410)
	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "b"}), 410)
	if h.s.captures.id != "" || h.s.captures.size != 0 {
		t.Fatal("requests are still held")
	}
	action, target, actor, det := h.lastAudit()
	if c := det["counts"].(map[string]any); action != "capture.stop" || target != "rule attack" || actor != "user:pub" || det["reason"] != "stopped" || det["capture"] != id || c["arrived"] != 8.0 {
		t.Fatalf("audit %s %s %s %v", action, target, actor, det)
	}
	// Stopping twice, as Stop and then leaving the page does, writes one row.
	status(t, pub.do("POST", "/api/capture/"+id+"/stop", map[string]string{"reason": "page_gone"}), 200)
	got := h.actions()
	if n := len(got); got[n-2] != "capture.start rule attack" || got[n-1] != "capture.stop rule attack" {
		t.Fatalf("audit %v", got)
	}
	var kept int
	if err := h.db.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM live_capture_edges) + (SELECT count(*) FROM live_captures WHERE draft IS NOT NULL)").Scan(&kept); err != nil || kept != 0 {
		t.Fatalf("%d rows kept, %v", kept, err)
	}
	// Nothing of a request is ever in Postgres or the log.
	if strings.Contains(h.logs.String(), `"n":1`) {
		t.Fatal("an example was logged")
	}
}

// The start row says what the draft changes against the live policy.
func TestCaptureStartIsAudited(t *testing.T) {
	h, pub, _ := banHarness(t)
	st := startsCapture(t, pub)
	action, target, actor, det := h.lastAudit()
	added := det["changes"].(map[string]any)["phases"].(map[string]any)["config_rules"].(map[string]any)["added"]
	if action != "capture.start" || target != "rule attack" || actor != "user:pub" || det["capture"] != st.Capture.ID || det["live_version"] != 1.0 || fmt.Sprint(added) != "[attack]" {
		t.Fatalf("audit %s %s %s %v", action, target, actor, det)
	}
}

// The start row names only what a person changed: not what reading an older
// schema adds and drops, and not autopilot's live rules, which a draft never
// holds.
func TestCaptureStartAuditsOnlyWhatThePersonChanged(t *testing.T) {
	older := func(c *snapshot.Config) {
		c.Schema = 1
		delete(c.Global.Responses, "forbidden")
		delete(c.Global.Defaults.Responses, "forbidden")
		c.Global.Responses["misdirected"] = snapshot.Response{Status: 421, ContentType: "application/json", Body: `{"error":"misdirected"}`}
		c.Global.Defaults.Responses["misdirected"] = "misdirected"
	}
	for _, tc := range []struct {
		name      string
		live      func(*snapshot.Config)
		autopilot bool
		adopt     bool
		edit      func(*snapshot.Config)
		want      string
	}{
		{"an untouched draft of a version in an older schema", older, false, false, func(*snapshot.Config) {}, "no changes"},
		{"an edit to a version in an older schema", older, false, false, func(c *snapshot.Config) { c.RateLimitRules[0].Limit = 5 }, "1 rule changed"},
		{"an untouched draft while an autopilot rule is live", nil, true, false, func(*snapshot.Config) {}, "no changes"},
		{"a draft that adopted the live autopilot rule", nil, true, true, func(*snapshot.Config) {}, "1 rule added, 1 rule removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, pub, _ := banHarness(t)
			publishes(t, pub, false, tc.live)
			if tc.autopilot {
				h.overlayPublish("Autopilot: block a scraper", overlayRule(t, "ap-scraper", "/search", h.now().Add(time.Hour)))
			}
			if tc.adopt {
				status(t, pub.do("POST", "/api/draft/adopt", map[string]string{"id": "ap-scraper"}, "If-Match", pub.revision()), 200)
			}
			c := pub.draft().Config
			tc.edit(&c)
			status(t, pub.do("POST", "/api/capture", map[string]any{"config": c, "phase": "config", "rule": "trap"}), 201)
			action, _, _, det := h.lastAudit()
			b, _ := json.Marshal(det["changes"])
			var got Diff
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if action != "capture.start" || got.summary() != tc.want {
				t.Fatalf("%s records %q, want %q: %s", action, got.summary(), tc.want, b)
			}
		})
	}
}

// Every way a capture ends without a person pressing Stop: the edges stop
// hearing of it at once, one audit row says why, and the page is told.
func TestCaptureEndsByItself(t *testing.T) {
	for _, tc := range []struct {
		name   string
		over   func(t *testing.T, h *harness, pub *client)
		reason string
	}{
		{"the page is gone for 10 seconds", func(_ *testing.T, h *harness, _ *client) { h.ages(captureLease) }, "page_gone"},
		{"it ran for 2 hours with the page open", func(_ *testing.T, h *harness, _ *client) { h.ages(edge.CaptureMax) }, "time_limit"},
		{"a canary starts", func(t *testing.T, _ *harness, pub *client) {
			t.Helper()
			publishes(t, pub, true, func(c *snapshot.Config) { c.RateLimitRules[0].Limit = 8 })
		}, "canary"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, pub, e := banHarness(t)
			id := startsCapture(t, pub).Capture.ID
			status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a", Counts: edge.CaptureCounts{Arrived: 4}, Examples: []edge.CaptureExample{example("match", 1)}}), 200)
			tc.over(t, h, pub)
			if o := syncBans(t, e, "edge-1", 0).Capture; o != nil {
				t.Fatalf("still offered: %+v", o)
			}
			status(t, e.do("GET", "/v1/capture/"+id, nil), 410)
			status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a"}), 410)
			// The leader's job, twice, and then the page that comes back.
			for range 2 {
				if err := h.s.endOverCapture(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			// Every replica drops what it holds, also one that isn't leading.
			if err := h.s.forgetCapture(t.Context()); err != nil {
				t.Fatal(err)
			}
			if h.s.captures.held != nil {
				t.Fatal("requests are still held")
			}
			if a := polls(t, pub, id, nil); a.Ended == nil || a.Ended.Reason != tc.reason {
				t.Fatalf("page told %+v", a.Ended)
			}
			action, _, actor, det := h.lastAudit()
			if action != "capture.stop" || actor != "system:capture" || det["reason"] != tc.reason || det["counts"].(map[string]any)["arrived"] != 4.0 {
				t.Fatalf("audit %s %s %v", action, actor, det)
			}
			if n := len(slices.DeleteFunc(h.actions(), func(a string) bool { return !strings.HasPrefix(a, "capture.stop") })); n != 1 {
				t.Fatalf("%d stop rows", n)
			}
		})
	}
	t.Run("the page is back before the job ran, and can't revive it", func(t *testing.T) {
		h, pub, _ := banHarness(t)
		id := startsCapture(t, pub).Capture.ID
		h.ages(captureLease)
		if a := polls(t, pub, id, nil); a.Ended == nil || a.Ended.Reason != "page_gone" {
			t.Fatalf("page told %+v", a.Ended)
		}
	})
	t.Run("who tested what is forgotten after an hour, also when nobody tests again", func(t *testing.T) {
		h, pub, _ := banHarness(t)
		id := startsCapture(t, pub).Capture.ID
		h.ages(captureLease)
		for _, step := range []struct {
			later time.Duration
			kept  int
		}{{0, 1}, {50 * time.Minute, 1}, {11 * time.Minute, 0}} {
			if _, err := h.db.Exec(t.Context(), "UPDATE live_captures SET ended_at = ended_at - $1::interval", step.later); err != nil {
				t.Fatal(err)
			}
			if err := h.s.endOverCapture(t.Context()); err != nil {
				t.Fatal(err)
			}
			var kept int
			if err := h.db.QueryRow(t.Context(), "SELECT count(*) FROM live_captures WHERE id = $1", id).Scan(&kept); err != nil {
				t.Fatal(err)
			}
			if kept != step.kept {
				t.Fatalf("%s later: %d rows, want %d", step.later, kept, step.kept)
			}
		}
	})
	t.Run("Postgres is down, so no replica can tell that it ended", func(t *testing.T) {
		h, pub, e := banHarness(t)
		id := startsCapture(t, pub).Capture.ID
		status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a", Examples: []edge.CaptureExample{example("match", 1)}}), 200)
		down, cancel := context.WithCancel(t.Context())
		cancel()
		if err := h.s.forgetCapture(down); err == nil {
			t.Fatal("no error")
		}
		if h.s.captures.held != nil {
			t.Fatal("requests are still held")
		}
	})
	t.Run("the open page keeps it going", func(t *testing.T) {
		h, pub, e := banHarness(t)
		id := startsCapture(t, pub).Capture.ID
		for range 4 {
			h.ages(captureLease - 2*time.Second)
			if a := polls(t, pub, id, nil); a.Ended != nil {
				t.Fatalf("ended: %+v", a.Ended)
			}
		}
		if syncBans(t, e, "edge-1", 0).Capture == nil {
			t.Fatal("no longer offered")
		}
	})
}

// A locked table of tests holds up no ban: the edges give the sync 5 seconds.
func TestCaptureNeverHoldsUpTheBanSync(t *testing.T) {
	h, pub, e := banHarness(t)
	startsCapture(t, pub)
	tx, err := h.owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), "LOCK TABLE live_captures IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	answered := make(chan edge.BanSyncAnswer, 1)
	go func() {
		defer close(answered)
		answered <- syncBans(t, e, "edge-1", 0, ban("198.51.100.7", h.now(), time.Hour))
	}()
	select {
	case a := <-answered:
		if len(a.Bans) != 1 || a.Capture != nil {
			t.Fatalf("got %+v", a)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no answer in 4s")
	}
}

// Only one capture runs at a time. A second person is told whose it is and can
// take over; the first is told who did.
func TestCaptureTakeOver(t *testing.T) {
	h, pub, e := banHarness(t)
	h.user("dana", "publisher")
	h.user("vic", "viewer")
	dana, vic := h.signedIn("dana"), h.signedIn("vic")
	first := startsCapture(t, pub).Capture.ID
	in := map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack"}
	resp := dana.do("POST", "/api/capture", in)
	if b := body(resp); resp.StatusCode != 409 || !strings.Contains(b, "pub is testing rule attack") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	running := decode[struct{ Capture *captureRow }](t, vic.do("GET", "/api/capture", nil)).Capture
	if running == nil || running.ID != first || running.By != "pub" {
		t.Fatalf("running %+v", running)
	}
	// The ID is no key: the page of another person can't read, renew or stop it.
	status(t, dana.do("POST", "/api/capture/"+first+"/results", map[string]any{}), 404)
	status(t, dana.do("POST", "/api/capture/"+first+"/stop", map[string]string{"reason": "stopped"}), 404)
	in["take_over"] = "an older one"
	status(t, dana.do("POST", "/api/capture", in), 409)
	in["take_over"] = first
	second := decode[captureStarted](t, dana.do("POST", "/api/capture", in)).Capture.ID
	if a := polls(t, pub, first, nil); a.Ended == nil || a.Ended.Reason != "taken_over" || a.Ended.By != "dana" {
		t.Fatalf("told %+v", a.Ended)
	}
	if o := syncBans(t, e, "edge-1", 0).Capture; o == nil || o.ID != second {
		t.Fatalf("offer %+v", o)
	}
	got := h.actions()
	if want := []string{"capture.start rule attack", "capture.stop rule attack", "capture.start rule attack"}; !slices.Equal(got[len(got)-3:], want) {
		t.Fatalf("audit %v", got)
	}
	// Starting over one whose page is gone needs no take-over, and ends it.
	h.ages(captureLease)
	startsCapture(t, pub)
	if got := h.actions(); len(got) < 5 || got[len(got)-2] != "capture.stop rule attack" {
		t.Fatalf("audit %v", got)
	}
}

// What can't be tested is refused, and nothing is written.
func TestCaptureIsRefused(t *testing.T) {
	h, pub, e := banHarness(t)
	h.user("eve", "editor")
	eve := h.signedIn("eve")
	bad := attackDraft()
	bad.ConfigRules[2].Expression = mustParse(`http.request.uri.path eq "no slash"`)
	start := func(change func(m map[string]any)) map[string]any {
		m := map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack"}
		change(m)
		return m
	}
	bot := h.client() // a token that may publish, but not read traffic
	bot.token = decode[map[string]string](t, h.signedIn("root").do("POST", "/api/tokens", map[string]any{"name": "ci", "kind": "user", "scopes": []string{"config.read", "config.publish"}, "expires_in": "1h"}))["token"]
	before := len(h.actions())
	for _, tc := range []struct {
		name string
		c    *client
		in   map[string]any
		want int
	}{
		{"no permission to publish", eve, start(func(map[string]any) {}), 403},
		{"a token that can't read traffic", bot, start(func(map[string]any) {}), 403},
		{"an edge's token", e, start(func(map[string]any) {}), 403},
		{"no config", pub, start(func(m map[string]any) { delete(m, "config") }), 422},
		{"a draft that doesn't compile", pub, start(func(m map[string]any) { m["config"] = bad }), 422},
		{"a rule the draft doesn't have", pub, start(func(m map[string]any) { m["rule"] = "nope" }), 422},
		{"a rule of another phase", pub, start(func(m map[string]any) { m["phase"] = "rate_limit" }), 422},
		{"a field nobody knows", pub, start(func(m map[string]any) { m["x"] = 1 }), 400},
	} {
		t.Run(tc.name, func(t *testing.T) { status(t, tc.c.do("POST", "/api/capture", tc.in), tc.want) })
	}
	t.Run("results and draft are for edges, control is not", func(t *testing.T) {
		id := startsCapture(t, pub).Capture.ID
		before++
		status(t, pub.do("GET", "/v1/capture/"+id, nil), 403)
		status(t, reports(t, pub, id, edge.CaptureReport{Instance: "x", Run: "x"}), 403)
		status(t, eve.do("POST", "/api/capture/"+id+"/results", map[string]any{}), 403)
		status(t, bot.do("POST", "/api/capture/"+id+"/results", map[string]any{}), 403)
		status(t, pub.do("POST", "/api/capture/"+id+"/stop", map[string]string{"reason": "bored"}), 422)
		for name, in := range map[string]any{
			"no instance":        map[string]any{"run": "a", "counts": map[string]int{}},
			"no counts":          map[string]any{"instance": "a", "run": "a"},
			"an unknown class":   map[string]any{"instance": "a", "run": "a", "counts": map[string]int{}, "examples": []any{map[string]any{"class": "odd"}}},
			"an example too big": map[string]any{"instance": "a", "run": "a", "counts": map[string]int{}, "examples": []any{map[string]any{"class": "match", "line": strings.Repeat("x", edge.MaxCaptureExample)}}},
		} {
			if resp := e.do("POST", "/v1/capture/"+id+"/results", in); resp.StatusCode != 422 {
				t.Errorf("%s: %d", name, resp.StatusCode)
			}
		}
	})
	t.Run("while a canary runs", func(t *testing.T) {
		publishes(t, pub, true, func(c *snapshot.Config) { c.RateLimitRules[0].Limit = 8 })
		status(t, pub.do("POST", "/api/capture", start(func(map[string]any) {})), 409)
	})
	if got := h.actions(); before < 1 || len(slices.DeleteFunc(got, func(a string) bool { return !strings.HasPrefix(a, "capture.start") })) != 1 {
		t.Fatalf("audit %v", got)
	}
	t.Run("before anything is published", func(t *testing.T) {
		h := newHarness(t)
		h.user("pub", "admin")
		status(t, h.signedIn("pub").do("POST", "/api/capture", start(func(map[string]any) {})), 409)
	})
}

// A flood of one kind neither fills admin's memory nor pushes out the few
// requests of another kind.
func TestCaptureHoldsABoundedNumberOfRequests(t *testing.T) {
	c := captureStore{}
	c.add("a", "e", "change", []byte(`"first"`))
	for range 300 {
		c.add("a", "e", "match", make([]byte, 100))
		c.add("a", "e", "no_match", make([]byte, 100))
	}
	if len(c.held["match"]) != 100 || len(c.held["no_match"]) != 50 || len(c.since("a", 0)) != 151 {
		t.Fatalf("%d matches, %d others", len(c.held["match"]), len(c.held["no_match"]))
	}
	for range 400 {
		c.add("a", "e", "match", make([]byte, edge.MaxCaptureExample))
		c.add("a", "e", "unknown", make([]byte, edge.MaxCaptureExample))
		c.add("a", "e", "no_match", make([]byte, edge.MaxCaptureExample))
	}
	if c.size > maxCaptureBytes || c.size < maxCaptureBytes/2 || string(c.held["change"][0].Example) != `"first"` {
		t.Fatalf("%d bytes held, %d that would change", c.size, len(c.held["change"]))
	}
	got := c.since("a", 0)
	if !slices.IsSortedFunc(got, func(a, b heldExample) int { return int(a.Seq - b.Seq) }) || len(c.since("a", got[len(got)-1].Seq)) != 0 || len(c.since("b", 0)) != 0 {
		t.Fatal("wrong order, or another capture's requests")
	}
	c.add("b", "e", "match", []byte("1"))
	if len(c.since("a", 0)) != 0 || c.size != 1 {
		t.Fatal("the last capture's requests are still held")
	}
}

// A large fleet can't hold more than a few of admin's connections with its
// reports.
func TestCaptureReportsAreTakenAFewAtATime(t *testing.T) {
	h, pub, e := banHarness(t)
	id := startsCapture(t, pub).Capture.ID
	for range captureSlots {
		h.s.captures.slots <- struct{}{}
	}
	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a"}), 429)
	<-h.s.captures.slots
	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a"}), 200)
}

// With two replicas, either one renews and ends the capture and has the full
// counts. Each has the examples it was sent.
func TestCaptureOnTwoReplicas(t *testing.T) {
	h, pub, e := banHarness(t)
	other := NewServer(h.s.cfg, h.db, h.s.log)
	other.now = h.now
	srv := httptest.NewTLSServer(other.Handler())
	t.Cleanup(srv.Close)
	there := &client{h: &harness{t: t, srv: srv}, c: pub.c}
	thereEdge := &client{h: there.h, c: e.c, token: e.token}
	id := startsCapture(t, pub).Capture.ID
	status(t, reports(t, e, id, edge.CaptureReport{Instance: "edge-1", Run: "a", Counts: edge.CaptureCounts{Arrived: 1}, Examples: []edge.CaptureExample{example("match", 1)}}), 200)
	status(t, reports(t, thereEdge, id, edge.CaptureReport{Instance: "edge-2", Run: "b", Counts: edge.CaptureCounts{Arrived: 2}, Examples: []edge.CaptureExample{example("match", 2)}}), 200)
	a := polls(t, pub, id, nil)
	// The browser sends its cookie to the one admin host, whichever replica answers.
	from, _ := url.Parse(h.srv.URL)
	to, _ := url.Parse(srv.URL)
	pub.c.Jar.SetCookies(to, pub.c.Jar.Cookies(from))
	b := polls(t, there, id, map[string]int64{a.Replica: a.Examples[0].Seq})
	if a.Counts["arrived"] != 3 || b.Counts["arrived"] != 3 || len(a.Examples) != 1 || len(b.Examples) != 1 || a.Replica == b.Replica || b.Examples[0].Edge != "edge-2" {
		t.Fatalf("here %+v\nthere %+v", a, b)
	}
}

// Real edges on a real admin: a request that got through is shown as one the
// draft would block, with the line as logged; Stop reaches the edges.
func TestCaptureWithRealEdges(t *testing.T) {
	h, pub, _ := banHarness(t)
	h.user("root2", "admin")
	start, get := realEdges(t, h, h.signedIn("root2"))
	a, b := start("edge-a"), start("edge-b")
	id := startsCapture(t, pub).Capture.ID
	seen := map[string]int64{}
	var last captureAnswer
	waitFor(t, func() bool {
		last = polls(t, pub, id, seen)
		return len(last.Edges) == 2 && last.Edges[0].Checking && last.Edges[1].Checking
	})
	for _, x := range []string{a, b} {
		if got := get(x, "/search?q=1%3B%20WAITFOR%20DELAY%201"); got != 200 {
			t.Fatalf("status %d", got)
		}
	}
	var got []edge.CaptureExample
	waitFor(t, func() bool {
		last = polls(t, pub, id, seen)
		for _, x := range last.Examples {
			got = append(got, x.Example)
			seen[last.Replica] = x.Seq
		}
		return len(got) == 2 && last.Counts["would_block"] == 2
	})
	if x := got[0]; x.Change != "block" || x.By != "attack" || x.Why[0].Text.Match != "WAITFOR DELAY" || !strings.Contains(string(x.Line), `"url.query":"q=1%3B%20WAITFOR%20DELAY%201"`) {
		t.Fatalf("example %+v", x)
	}
	status(t, pub.do("POST", "/api/capture/"+id+"/stop", map[string]string{"reason": "stopped"}), 200)
	id = startsCapture(t, pub).Capture.ID
	waitFor(t, func() bool {
		last = polls(t, pub, id, nil)
		return len(last.Edges) == 2 && last.Edges[0].Checking && last.Edges[1].Checking
	})
	if last.Counts["arrived"] != 0 {
		t.Fatalf("counts carried over: %v", last.Counts)
	}
}
