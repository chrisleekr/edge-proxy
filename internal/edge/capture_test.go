package edge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// fakeCapture is admin's side of a live capture: the offer in the ban sync, the
// draft, and the results it is sent.
type fakeCapture struct {
	srv *httptest.Server
	mu  sync.Mutex
	// offer is the capture in each ban sync answer; nil once it has ended.
	offer *CaptureOffer
	draft any
	// draftStatus and resultStatus refuse a request; 0 accepts it.
	draftStatus, resultStatus int
	// hang, while set, holds every request.
	hang chan struct{}
	// held is set once a report waits for hang.
	held    bool
	reports []CaptureReport
	raw     strings.Builder
	// drafts holds, for each report, the draft last fetched before it.
	fetched any
	drafts  []any
}

func newFakeCapture(t *testing.T) *fakeCapture {
	t.Helper()
	a := &fakeCapture{offer: &CaptureOffer{ID: "c1", ValidMS: 5000}}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t0k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		hang := a.hang
		a.held = a.held || hang != nil && strings.HasSuffix(r.URL.Path, "/results")
		a.mu.Unlock()
		if hang != nil {
			select {
			case <-hang:
			case <-r.Context().Done():
			}
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		status, out := 0, any(struct{}{})
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/bans":
			out = BanSyncAnswer{Bans: []SharedBan{}, Capture: a.offer}
		case "GET /v1/capture/c1":
			status, out = a.draftStatus, a.draft
			a.fetched = a.draft
		case "POST /v1/capture/c1/results":
			status = a.resultStatus
			var rep CaptureReport
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Errorf("report: %v", err)
			}
			a.reports = append(a.reports, rep)
			a.drafts = append(a.drafts, a.fetched)
			a.raw.Write(b)
		default:
			status = http.StatusNotFound
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeCapture) with(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f()
}

func (a *fakeCapture) examples() (out []CaptureExample) {
	a.with(func() {
		for _, r := range a.reports {
			out = append(out, r.Examples...)
		}
	})
	return out
}

// sent is every report as it arrived.
func (a *fakeCapture) sent() (s string) {
	a.with(func() { s = a.raw.String() })
	return s
}

func (a *fakeCapture) last() (r CaptureReport) {
	a.with(func() {
		if n := len(a.reports); n > 0 {
			r = a.reports[n-1]
		}
	})
	return r
}

func (a *fakeCapture) reported() (rs []CaptureReport) {
	a.with(func() { rs = slices.Clone(a.reports) })
	return rs
}

func (a *fakeCapture) runs() int {
	runs := map[string]bool{}
	a.with(func() {
		for _, r := range a.reports {
			runs[r.Run] = true
		}
	})
	return len(runs)
}

func (a *fakeCapture) testing(phase expr.Phase, rule string, draft *snapshot.Config) {
	b, _ := json.Marshal(draft)
	a.with(func() {
		a.draft = CaptureDraft{Phase: phase, Rule: rule, LeftMS: (30 * time.Minute).Milliseconds(), Config: b}
	})
}

// captureHarness is an edge serving live, whose capture reports every few
// milliseconds instead of every second.
func captureHarness(t *testing.T, live *snapshot.Config, set ...string) (*harness, *fakeCapture) {
	t.Helper()
	a := newFakeCapture(t)
	e := map[string]string{"ADMIN_URL": a.srv.URL, "EDGE_SERVICE_TOKEN": "t0k", "INSTANCE": "edge-1", "LOG_SAMPLE_RATE": "1"}
	for i := 0; i+1 < len(set); i += 2 {
		e[set[i]] = set[i+1]
	}
	h := newHarness(t, e)
	h.load(envelope(live))
	h.srv.bans.captures.every = 5 * time.Millisecond
	served := h.srv.store.load().active.c
	t.Cleanup(func() {
		h.srv.bans.captures.leave()
		h.srv.bans.captures.wg.Wait()
		linesAgree(t, a, served)
	})
	return h, a
}

// hear is one ban sync answer that offers what admin has on now.
func (h *harness) hear(a *fakeCapture) {
	h.t.Helper()
	var o *CaptureOffer
	a.with(func() { o = a.offer })
	h.srv.bans.captures.follow(h.t.Context(), o, h.srv.edge.now())
}

// join takes part in the capture and waits until requests are handed over.
func (h *harness) join(a *fakeCapture) {
	h.t.Helper()
	h.hear(a)
	waitFor(h.t, func() bool { return h.srv.edge.capture.Load() != nil })
}

// seen sends a request and returns what the page would show of it.
func (h *harness) seen(a *fakeCapture, method, target string, body io.Reader, headers ...string) CaptureExample {
	h.t.Helper()
	n := len(a.examples())
	resp := h.do(method, target, body, headers...)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	waitFor(h.t, func() bool { return len(a.examples()) > n })
	return a.examples()[n]
}

func (e CaptureExample) line(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(e.Line, &m); err != nil {
		t.Fatalf("line %s: %v", e.Line, err)
	}
	return m
}

func blockRule(id, src string) snapshot.ConfigRule {
	return snapshot.ConfigRule{ID: id, Expression: mustParse(src), Settings: snapshot.Settings{Block: new("block")}}
}

func withRules(rules ...snapshot.ConfigRule) *snapshot.Config {
	c := testConfig(1)
	c.ConfigRules = append(c.ConfigRules, rules...)
	return c
}

// A person writes a rule for SQL injection and watches traffic before
// publishing it. A request that got through is shown as one the rule would
// refuse, with the part that matched and the line the edge logged.
func TestCaptureShowsWhatANewRuleWouldBlock(t *testing.T) {
	h, a := captureHarness(t, testConfig(1))
	draft := withRules(snapshot.ConfigRule{ID: "attack", Expression: mustParse(`http.request.uri.query.decoded wildcard $attack_query and http.request.method eq "GET"`), Settings: snapshot.Settings{Block: new("block")}})
	draft.Global.Lists = map[string]expr.ValueList{"attack_query": {Field: expr.QueryDecodedField, Values: []string{"*union*select*", "*waitfor delay*"}}}
	a.testing(expr.PhaseConfig, "attack", draft)
	h.join(a)

	ex := h.seen(a, "GET", "/search?q=1%3B%20WAITFOR%20DELAY%20%270%3A0%3A5%27%0A", nil)
	if ex.Class != "change" || ex.Change != "block" || ex.By != "attack" || ex.Live || len(ex.Why) != 2 {
		t.Fatalf("example %+v", ex)
	}
	want := CaptureText{Attr: "url.query", Before: "q=1; ", Match: "WAITFOR DELAY", After: ` '0:0:5'\n`}
	if y := ex.Why[0]; y.Condition != 0 || y.Says != "yes" || y.Pattern != "*waitfor delay*" || y.Text == nil || *y.Text != want {
		t.Fatalf("why %+v %+v", y, y.Text)
	}
	// The line is the one in the log, but for the time it was written.
	logged, shown := accessLine(t, h, 0), ex.line(t)
	delete(logged, "time")
	delete(shown, "time")
	if fmt.Sprint(logged) != fmt.Sprint(shown) || shown["url.query"] != "q=1%3B%20WAITFOR%20DELAY%20%270%3A0%3A5%27%0A" {
		t.Fatalf("logged %v\nshown  %v", logged, shown)
	}

	ex = h.seen(a, "GET", "/search?q=shoes", nil)
	if ex.Class != "no_match" || ex.Change != "" || len(ex.Why) != 1 || ex.Why[0].Says != "no" || *ex.Why[0].Text != (CaptureText{Attr: "url.query", Same: true, After: "q=shoes"}) {
		t.Fatalf("a request that does not match: %+v", ex)
	}
	c := a.last().Counts
	if c.Arrived != 2 || c.Checked != 2 || c.Matched != 1 || c.Unmatched != 1 || c.WouldBlock != 1 || c.RuleRuns != 2 || c.RuleNanos <= 0 {
		t.Fatalf("counts %+v", c)
	}
}

// A person edits a live rule and sees what changes: what it stops refusing,
// what it no longer matches, and that other rules still decide.
func TestCaptureComparesAnEditedRuleWithWhatHappened(t *testing.T) {
	log := blockRule("bots", `http.request.uri.path eq "/log"`)
	log.Settings.Block = new("log")
	live := withRules(blockRule("block-a", `http.request.uri.path in {"/a" "/b"}`), blockRule("other", `http.request.uri.path eq "/other"`))
	for _, tc := range []struct {
		name  string
		draft []snapshot.ConfigRule
		path  string
		class string
		// change, by and note are the example's.
		change, by, note string
		// counted is the one total that goes up.
		counted string
	}{
		{"a path taken out goes through", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path eq "/a"`)}, "/b", "change", "unblock", "", "", "would_unblock"},
		{"a path left in is still refused", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path eq "/a"`)}, "/a", "match", "", "block-a", "", "refused"},
		{"a path another rule now refuses", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path eq "/a"`), blockRule("other", `http.request.uri.path eq "/b"`)}, "/b", "change", "unmatch", "other", "", "refused"},
		{"a path put in is refused", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path in {"/a" "/b" "/c"}`)}, "/c", "change", "block", "block-a", "", "would_block"},
		{"a later rule only logs, so it wins", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path in {"/a" "/log"}`), log}, "/log", "match", "", "", "", "through"},
		{"an always-allow rule lifts the block", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path in {"/a" "/b"}`), {ID: "office", Expression: mustParse("ip.src in {" + trustedRange + "}"), Settings: snapshot.Settings{Allow: true}}}, "/a", "change", "unblock", "", "", "would_unblock"},
		{"a later rule that can't be told", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path eq "/a"`), {ID: "body", Expression: mustParse(`http.request.body.decoded contains "x"`), Settings: snapshot.Settings{Block: new("log")}}}, "/a", "match", "", "", "untold", "untold"},
		{"an always-allow rule that can't be told", []snapshot.ConfigRule{blockRule("block-a", `http.request.uri.path eq "/a"`), {ID: "body", Expression: mustParse(`ip.src in {` + trustedRange + `} and http.request.body.decoded contains "x"`), Settings: snapshot.Settings{Allow: true}}}, "/a", "match", "", "", "untold", "untold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, live)
			a.testing(expr.PhaseConfig, "block-a", withRules(tc.draft...))
			h.join(a)
			ex := h.seen(a, "GET", tc.path, nil)
			if ex.Class != tc.class || ex.Change != tc.change || ex.By != tc.by || strings.Join(ex.Notes, " ") != tc.note {
				t.Fatalf("got %+v", ex)
			}
			n := a.last().Counts
			got := map[string]int64{"would_block": n.WouldBlock, "refused": n.Refused, "through": n.Through, "would_unblock": n.WouldUnblock, "untold": n.Untold}
			if got[tc.counted] != 1 || n.WouldBlock+n.Refused+n.Through+n.WouldUnblock+n.Untold != 1 {
				t.Fatalf("counts %+v", n)
			}
		})
	}
}

// An always-allow rule spares its clients more than blocks: bans, rate limits
// and a missing token. It does not lift the backstop.
func TestCaptureShowsWhatAnAlwaysAllowRuleLifts(t *testing.T) {
	allow := func(c *snapshot.Config) *snapshot.Config {
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "office", Expression: mustParse("ip.src in {" + trustedRange + "}"), Settings: snapshot.Settings{Allow: true}})
		return c
	}
	maybe := func(c *snapshot.Config) *snapshot.Config {
		c = allow(c)
		c.ConfigRules[len(c.ConfigRules)-1].Expression = mustParse("ip.src in {" + trustedRange + `} and http.request.body.decoded contains "x"`)
		return c
	}
	limited := func(change func(r *snapshot.RateLimitRule)) *snapshot.Config {
		c := testConfig(1)
		r := rlRule("rl", "true", "sliding_window", 1, "ip")
		r.FailMode = "local"
		change(&r)
		c.RateLimitRules = []snapshot.RateLimitRule{r}
		return c
	}
	slow := testConfig(1)
	slow.Global.Backstop.Limit, slow.Global.Backstop.Burst = 1, 1
	for _, tc := range []struct {
		name string
		live *snapshot.Config
		// first is a request sent before the one that is looked at.
		first  string
		draft  func(*snapshot.Config) *snapshot.Config
		status int
		change string
		notes  string
	}{
		{"a ban", withRules(trapConfig(1).ConfigRules[2]), "/wp-login.php", allow, 403, "unblock", ""},
		{"a ban, by a rule that can't be told", withRules(trapConfig(1).ConfigRules[2]), "/wp-login.php", maybe, 403, "", ""},
		{"a rate limit", limited(func(*snapshot.RateLimitRule) {}), "/", allow, 429, "unblock", ""},
		{"a rate limit that lacks its value", limited(func(r *snapshot.RateLimitRule) { r.Key, r.OnMissingKey = []string{"header:x-k", "ip"}, "reject" }), "", allow, 400, "unblock", ""},
		{"a rate limit that can't be counted", limited(func(r *snapshot.RateLimitRule) { r.FailMode = "closed" }), "", allow, 503, "unblock", ""},
		{"not the backstop", slow, "/", allow, 429, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, tc.live)
			b, _ := json.Marshal(tc.live)
			var draft snapshot.Config
			if err := json.Unmarshal(b, &draft); err != nil {
				t.Fatal(err)
			}
			a.testing(expr.PhaseConfig, "office", tc.draft(&draft))
			if tc.first != "" {
				h.do("GET", tc.first, nil).Body.Close()
			}
			h.join(a)
			ex := h.seen(a, "GET", "/", nil)
			if ex.Change != tc.change || strings.Join(ex.Notes, " ") != tc.notes || ex.line(t)["http.response.status_code"] != float64(tc.status) {
				t.Fatalf("got %+v", ex)
			}
		})
	}
	t.Run("taken away, so bans and limits that did not run can't be told", func(t *testing.T) {
		h, a := captureHarness(t, allow(testConfig(1)))
		narrow := allow(testConfig(1))
		narrow.ConfigRules[2].Expression = mustParse("ip.src in {203.0.113.0/24}")
		a.testing(expr.PhaseConfig, "office", narrow)
		h.join(a)
		if ex := h.seen(a, "GET", "/", nil); ex.Change != "unmatch" || !slices.Equal(ex.Notes, []string{"untold"}) {
			t.Fatalf("got %+v", ex)
		}
	})
	t.Run("a missing token, not an invalid one", func(t *testing.T) {
		idp := newFakeIdP(t)
		a := newFakeCapture(t)
		h := newHarness(t, map[string]string{"JWKS_ALLOWED_HOSTS": "127.0.0.1", "ADMIN_URL": a.srv.URL, "EDGE_SERVICE_TOKEN": "t0k", "LOG_SAMPLE_RATE": "1"})
		h.load(authEnvelope(authConfig(idp)))
		h.srv.bans.captures.every = 5 * time.Millisecond
		t.Cleanup(func() { h.srv.bans.captures.leave(); h.srv.bans.captures.wg.Wait() })
		a.testing(expr.PhaseConfig, "office", allow(authConfig(idp)))
		h.join(a)
		if ex := h.seen(a, "GET", "/private", nil); ex.Change != "unblock" {
			t.Fatalf("no token: %+v", ex)
		}
		if ex := h.seen(a, "GET", "/private", nil, "Authorization", "Bearer bad.token.here"); ex.Change != "" || ex.Class != "match" {
			t.Fatalf("a bad token: %+v", ex)
		}
	})
}

// A request the edge refused for its body did not get through either, so a rule
// that would block it changes nothing.
func TestCaptureKnowsABodyWasRefused(t *testing.T) {
	for _, tc := range []struct {
		name, action string
		send         func(h *harness)
	}{
		{"over the limit", "payload_too_large", func(h *harness) {
			h.do("POST", "/", strings.NewReader(strings.Repeat("x", 4096))).Body.Close()
		}},
		{"slower than the read timeout", "body_timeout", func(h *harness) {
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() { _, _ = pw.Write([]byte("partial")) }()
			h.do("POST", "/", pr).Body.Close()
		}},
		{"broken chunk framing", "body_invalid", func(h *harness) {
			raw(h.t, h.front.Listener.Addr().String(), "POST / HTTP/1.1\r\n"+viewer+"Transfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, testConfig(1))
			h.appHandler = func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }
			a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.method eq "POST"`)))
			h.join(a)
			tc.send(h)
			waitFor(t, func() bool { return len(a.examples()) == 1 })
			if ex := a.examples()[0]; ex.Class != "match" || ex.Change != "" || ex.line(t)["edge.action"] != tc.action {
				t.Fatalf("got %+v, line %s", ex, ex.Line)
			}
		})
	}
}

// The line can hold characters that hide or reorder the text around them.
// They reach the page as escapes, with the same value.
func TestCaptureLineHidesNothing(t *testing.T) {
	h, a := captureHarness(t, testConfig(1))
	a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", "true")))
	h.join(a)
	ua := "a\u202eb\U000e0041é"
	ex := h.seen(a, "GET", "/", nil, "User-Agent", ua)
	if ex.line(t)["user_agent.original"] != ua || !strings.Contains(string(ex.Line), `a\u202eb\udb40\udc41é`) {
		t.Fatalf("line %s", ex.Line)
	}
}

// Kill switch and client allowlist stop every block, in the draft as live.
func TestCaptureKnowsWhatStopsEveryBlock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(c *snapshot.Config)
	}{
		{"kill switch", func(c *snapshot.Config) { c.KillSwitch.Block = true }},
		{"client allowlist", func(c *snapshot.Config) { c.Global.ClientAllowlist = []string{trustedRange} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, testConfig(1))
			draft := withRules(blockRule("a", `http.request.uri.path eq "/a"`))
			tc.change(draft)
			a.testing(expr.PhaseConfig, "a", draft)
			h.join(a)
			if ex := h.seen(a, "GET", "/a", nil); ex.Class != "match" || ex.Change != "" {
				t.Fatalf("got %+v", ex)
			}
		})
	}
}

// The body is gone when the draft is checked. A rule that reads it can't be
// told, unless it is live and unchanged: then the live result is shown.
func TestCaptureOfARuleThatReadsTheBody(t *testing.T) {
	rule := blockRule("body", `http.request.body.json["user"] eq "root"`)
	post := func(h *harness, a *fakeCapture) CaptureExample {
		return h.seen(a, "POST", "/login", strings.NewReader(`{"user":"root"}`), "Content-Type", "application/json")
	}
	t.Run("new", func(t *testing.T) {
		h, a := captureHarness(t, testConfig(1))
		a.testing(expr.PhaseConfig, "body", withRules(rule))
		h.join(a)
		if ex := post(h, a); ex.Class != "unknown" || len(ex.Why) != 1 || ex.Why[0].Says != "unknown" || ex.Why[0].Text != nil {
			t.Fatalf("got %+v", ex)
		}
		if c := a.last().Counts; c.Unknown != 1 || c.Matched+c.Unmatched != 0 {
			t.Fatalf("counts %+v", c)
		}
	})
	t.Run("live and unchanged", func(t *testing.T) {
		h, a := captureHarness(t, withRules(rule))
		a.testing(expr.PhaseConfig, "body", withRules(rule))
		h.join(a)
		if ex := post(h, a); ex.Class != "match" || !ex.Live || ex.By != "body" {
			t.Fatalf("got %+v", ex)
		}
		if c := a.last().Counts; c.Matched != 1 || c.Refused != 1 || c.RuleRuns != 0 {
			t.Fatalf("counts %+v", c)
		}
		if strings.Contains(a.sent(), "root") {
			t.Fatal("the body was sent")
		}
	})
}

// A rule can look unchanged while a value list it names, its hosts, or the
// browser floor its signal reads has changed. The live result is then old.
func TestCaptureChecksARuleWhoseMeaningChanged(t *testing.T) {
	old := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36"
	list := func(paths ...string) *snapshot.Config {
		c := withRules(blockRule("r", `http.request.uri.path in $paths`))
		c.Global.Lists = map[string]expr.ValueList{"paths": {Field: "http.request.uri.path", Values: paths}}
		return c
	}
	hosts := func(hs ...string) *snapshot.Config {
		c := withRules(blockRule("r", `http.request.uri.path eq "/b"`))
		c.ConfigRules[2].Hosts = hs
		return c
	}
	floor := func(n int) *snapshot.Config {
		c := withRules(blockRule("r", `client.signals in {"browser_outdated"}`))
		c.Global.BrowserFloor = map[string]int{"chromium": n}
		return c
	}
	for _, tc := range []struct {
		name        string
		live, draft *snapshot.Config
	}{
		{"its list", list("/a"), list("/a", "/b")},
		{"its hosts", hosts("shop.example.com"), hosts("shop.example.com", "api.example.com")},
		{"the browser floor", floor(90), floor(120)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, tc.live)
			a.testing(expr.PhaseConfig, "r", tc.draft)
			h.join(a)
			if ex := h.seen(a, "GET", "/b", nil, "User-Agent", old); ex.Change != "block" || ex.Live {
				t.Fatalf("got %+v", ex)
			}
		})
	}
	t.Run("a rule for another host", func(t *testing.T) {
		h, a := captureHarness(t, testConfig(1))
		a.testing(expr.PhaseConfig, "r", hosts("shop.example.com"))
		h.join(a)
		if ex := h.seen(a, "GET", "/b", nil); ex.Class != "no_match" || !ex.OtherHost || len(ex.Why) != 0 {
			t.Fatalf("got %+v", ex)
		}
	})
}

// A rate-limit rule is shown with what it would count by, and with why it would
// not act. A value the access line does not hold is named, never shown.
func TestCaptureOfARateLimitRule(t *testing.T) {
	with := func(change func(c *snapshot.Config, r *snapshot.RateLimitRule)) *snapshot.Config {
		c := testConfig(1)
		r := rlRule("rl", `http.request.uri.path eq "/login"`, "sliding_window", 5, "ip")
		change(c, &r)
		c.RateLimitRules = append(c.RateLimitRules, r)
		return c
	}
	keyed := func(missing string, key ...string) *snapshot.Config {
		return with(func(_ *snapshot.Config, r *snapshot.RateLimitRule) { r.Key, r.OnMissingKey = key, missing })
	}
	own := rlRule("own", `http.request.uri.path eq "/login"`, "sliding_window", 5, "header:x-api-key", "ip")
	own.Hosts, own.Replaces, own.OnMissingKey = []string{"api.example.com"}, []string{"rl"}, "skip"
	for _, tc := range []struct {
		name        string
		live, draft *snapshot.Config
		headers     []string
		key, notes  string
		replaced    string
	}{
		{"by address", testConfig(1), keyed("skip", "ip"), nil, "ip=198.51.100.7", "", ""},
		{"by what the access line holds", testConfig(1), keyed("skip", "host", "method", "ip"), nil, "host=api.example.com method=GET ip=198.51.100.7", "", ""},
		{"by a header, named only", testConfig(1), keyed("skip", "header:x-api-key", "ip"), []string{"X-Api-Key", "s3cret"}, "header:x-api-key ip=198.51.100.7", "", ""},
		{"by a header the request lacks, so not counted", testConfig(1), keyed("skip", "header:x-api-key", "ip"), nil, "header:x-api-key? ip=198.51.100.7", "missing_skip", ""},
		{"by a cookie the request lacks, so counted by address", testConfig(1), keyed("fallback_ip", "cookie:sid", "ip"), nil, "cookie:sid? ip=198.51.100.7", "missing_ip", ""},
		{"by a country the request lacks, so refused", testConfig(1), keyed("reject", "country", "ip"), nil, "country? ip=198.51.100.7", "missing_reject", ""},
		{"by a network the request lacks", testConfig(1), keyed("skip", "asnum", "ip"), nil, "asnum? ip=198.51.100.7", "missing_skip", ""},
		{"by a body value, which can't be told", testConfig(1), keyed("skip", "body_json:user", "ip"), nil, "body_json:user! ip=198.51.100.7", "", ""},
		{"everyone together", testConfig(1), with(func(_ *snapshot.Config, r *snapshot.RateLimitRule) { r.Key = []string{"constant"}; r.Action = "log" }), nil, "constant", "", ""},
		{"expired", testConfig(1), with(func(_ *snapshot.Config, r *snapshot.RateLimitRule) { r.ExpiresAt = time.Now().Add(-time.Hour) }), nil, "ip=198.51.100.7", "expired", ""},
		{"counting only other statuses", testConfig(1), with(func(_ *snapshot.Config, r *snapshot.RateLimitRule) { r.CountStatuses = []string{"404"} }), nil, "ip=198.51.100.7", "status", ""},
		{"replaced by a host's own rule", testConfig(1), with(func(c *snapshot.Config, _ *snapshot.RateLimitRule) { c.RateLimitRules = append(c.RateLimitRules, own) }), []string{"X-Api-Key", "s3cret"}, "ip=198.51.100.7", "", "own"},
		{"a host's own rule that has nothing to count by", testConfig(1), with(func(c *snapshot.Config, _ *snapshot.RateLimitRule) { c.RateLimitRules = append(c.RateLimitRules, own) }), nil, "ip=198.51.100.7", "", ""},
		{"a request a block refused first", withRules(blockRule("b", `http.request.uri.path eq "/login"`)), keyed("skip", "ip"), nil, "ip=198.51.100.7", "earlier", ""},
		{"a trusted client", withRules(snapshot.ConfigRule{ID: "office", Expression: mustParse("ip.src in {" + trustedRange + "}"), Settings: snapshot.Settings{Allow: true}}), keyed("skip", "ip"), nil, "ip=198.51.100.7", "trusted", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, tc.live)
			a.testing(expr.PhaseRateLimit, "rl", tc.draft)
			h.join(a)
			ex := h.seen(a, "GET", "/login", nil, tc.headers...)
			parts := make([]string, len(ex.Key))
			for i, k := range ex.Key {
				parts[i] = k.Part
				switch {
				case k.Missing:
					parts[i] += "?"
				case k.Unknown:
					parts[i] += "!"
				case k.Value != "":
					parts[i] += "=" + k.Value
				}
			}
			if ex.Class != "match" || strings.Join(parts, " ") != tc.key || strings.Join(ex.Notes, " ") != tc.notes || ex.ReplacedBy != tc.replaced {
				t.Fatalf("key %q, example %+v", strings.Join(parts, " "), ex)
			}
			if strings.Contains(a.sent(), "s3cret") {
				t.Fatal("a header value was sent")
			}
		})
	}
	t.Run("live and unchanged, then narrowed", func(t *testing.T) {
		live := with(func(*snapshot.Config, *snapshot.RateLimitRule) {})
		h, a := captureHarness(t, live)
		a.testing(expr.PhaseRateLimit, "rl", live)
		h.join(a)
		if ex := h.seen(a, "GET", "/login", nil); ex.Class != "match" || !ex.Live {
			t.Fatalf("unchanged: %+v", ex)
		}
		h2, a2 := captureHarness(t, live)
		a2.testing(expr.PhaseRateLimit, "rl", with(func(_ *snapshot.Config, r *snapshot.RateLimitRule) {
			r.Expression = mustParse(`http.request.uri.path eq "/signin"`)
		}))
		h2.join(a2)
		if ex := h2.seen(a2, "GET", "/login", nil); ex.Change != "unmatch" || ex.Live {
			t.Fatalf("narrowed: %+v", ex)
		}
	})
}

// A claim is read only when the live policy checked the token.
func TestCaptureOfARuleThatReadsClaims(t *testing.T) {
	idp := newFakeIdP(t)
	live := authConfig(idp)
	draft := authConfig(idp)
	r := rlRule("rl", `http.request.jwt.claims["tenant"] eq "acme"`, "sliding_window", 5, "jwt_claim:tenant", "ip")
	r.OnMissingKey = "skip"
	draft.RateLimitRules = append(draft.RateLimitRules, r)
	a := newFakeCapture(t)
	h := newHarness(t, map[string]string{"JWKS_ALLOWED_HOSTS": "127.0.0.1", "ADMIN_URL": a.srv.URL, "EDGE_SERVICE_TOKEN": "t0k", "LOG_SAMPLE_RATE": "1"})
	h.load(authEnvelope(live))
	h.srv.bans.captures.every = 5 * time.Millisecond
	t.Cleanup(func() { h.srv.bans.captures.leave(); h.srv.bans.captures.wg.Wait() })
	a.testing(expr.PhaseRateLimit, "rl", draft)
	h.join(a)
	token := []string{"Authorization", "Bearer " + corpToken()}
	if ex := h.seen(a, "GET", "/private", nil, token...); ex.Class != "match" || !ex.Why[0].Hidden || ex.Why[0].Text != nil || ex.Key[0].Missing || ex.Key[0].Value != "" {
		t.Fatalf("a checked token: %+v", ex)
	}
	if ex := h.seen(a, "GET", "/public", nil, token...); ex.Class != "unknown" {
		t.Fatalf("a token nobody checked: %+v", ex)
	}
	for _, secret := range []string{corpToken()[:40], "acme"} {
		if strings.Contains(strings.ReplaceAll(a.sent(), `"tenant"`, ""), secret) {
			t.Fatalf("%s was sent", secret)
		}
	}
}

// The locale is known only where the live policy works it out.
func TestCaptureOfARuleThatReadsTheLocale(t *testing.T) {
	for _, tc := range []struct {
		on   bool
		want string
	}{{true, "match"}, {false, "unknown"}} {
		live, draft := testConfig(1), testConfig(1)
		for _, c := range []*snapshot.Config{live, draft} {
			c.Global.Locale = snapshot.Locale{Supported: []string{"en-AU", "ko-KR"}, Default: "en-AU"}
			c.Global.Defaults.Locale = tc.on
		}
		draft.Global.Defaults.Locale = true
		draft.RateLimitRules = []snapshot.RateLimitRule{rlRule("rl", `edge.locale eq "ko-KR"`, "sliding_window", 5, "ip")}
		h, a := captureHarness(t, live)
		a.testing(expr.PhaseRateLimit, "rl", draft)
		h.join(a)
		if ex := h.seen(a, "GET", "/", nil, "Accept-Language", "ko-KR"); ex.Class != tc.want {
			t.Fatalf("locale on %v: %+v", tc.on, ex)
		}
	}
}

// Header rules: which requests match, and that a refused one never gets there.
func TestCaptureOfAHeaderRule(t *testing.T) {
	draft := testConfig(1)
	draft.RequestHeaderRules = []snapshot.HeaderRule{marker("mark", `starts_with(http.request.uri.path, "/v1/")`, "X-Seen", "yes")}
	live := withRules(blockRule("b", `http.request.uri.path eq "/v1/no"`))
	h, a := captureHarness(t, live)
	a.testing(expr.PhaseRequestHeaders, "mark", draft)
	h.join(a)
	if ex := h.seen(a, "GET", "/v1/a", nil); ex.Class != "match" || ex.Notes != nil {
		t.Fatalf("got %+v", ex)
	}
	if ex := h.seen(a, "GET", "/v1/no", nil); ex.Class != "match" || !slices.Equal(ex.Notes, []string{"earlier"}) {
		t.Fatalf("refused earlier: %+v", ex)
	}
	// Over the body limit: refused before the header rules when the length is
	// declared, and once they have run when it is not.
	big := strings.Repeat("x", 4096)
	if ex := h.seen(a, "POST", "/v1/a", strings.NewReader(big)); ex.line(t)["http.response.status_code"] != 413.0 || !slices.Equal(ex.Notes, []string{"earlier"}) {
		t.Fatalf("declared length: %+v", ex)
	}
	if ex := h.seen(a, "POST", "/v1/a", io.MultiReader(strings.NewReader(big))); ex.line(t)["http.response.status_code"] != 413.0 || ex.Notes != nil {
		t.Fatalf("streamed: %+v", ex)
	}
	h2, a2 := captureHarness(t, draft)
	a2.testing(expr.PhaseRequestHeaders, "mark", draft)
	h2.join(a2)
	if ex := h2.seen(a2, "GET", "/v1/a", nil); ex.Class != "match" || !ex.Live {
		t.Fatalf("live and unchanged: %+v", ex)
	}
}

// Rules may read values the access line never holds. The page then names the
// condition and says the value is not shown.
func TestCaptureNeverSendsSecrets(t *testing.T) {
	for _, tc := range []struct{ name, src, header, value string }{
		{"authorization", `http.request.headers["authorization"] contains "s3cret"`, "Authorization", "Bearer s3cret-token"},
		{"the cookie header", `http.cookie contains "s3cret"`, "Cookie", "sid=s3cret-token"},
		{"one cookie", `http.request.cookies["sid"] contains "s3cret"`, "Cookie", "sid=s3cret-token"},
		{"a header the line does not log", `http.request.headers["x-api-key"] contains "s3cret"`, "X-Api-Key", "s3cret-token"},
		{"the referer's query", `http.referer contains "s3cret"`, "Referer", "https://a.example.com/x?t=s3cret-token"},
		{"the referer as a header", `http.request.headers["referer"] contains "s3cret"`, "Referer", "https://a.example.com/x?t=s3cret-token"},
		{"forwarded addresses", `http.x_forwarded_for contains "s3cret"`, "X-Forwarded-For", "s3cret-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, testConfig(1))
			a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", tc.src)))
			h.join(a)
			ex := h.seen(a, "GET", "/", nil, tc.header, tc.value)
			if ex.Change != "block" || !ex.Why[0].Hidden || ex.Why[0].Text != nil || ex.Why[0].Pattern != "s3cret" {
				t.Fatalf("got %+v", ex)
			}
			if strings.Contains(a.sent(), "s3cret-token") {
				t.Fatalf("the value was sent: %s", a.sent())
			}
		})
	}
}

// What a condition read is shown when the access line holds it too, once for
// each value.
func TestCaptureShowsWhatTheConditionsRead(t *testing.T) {
	long := strings.Repeat("a", 5000)
	for _, tc := range []struct {
		name, src, target string
		headers           []string
		want              []CaptureText
	}{
		{"a browser header", `http.request.headers["accept-language"] contains "ko"`, "/", []string{"Accept-Language", "en, ko"}, []CaptureText{{Attr: "http.request.header.accept-language", Same: true, Before: "en, ", Match: "ko"}}},
		{"the user agent as a header", `http.request.headers["user-agent"] contains "curl"`, "/", []string{"User-Agent", "curl/8"}, []CaptureText{{Attr: "user_agent.original", Same: true, Match: "curl", After: "/8"}}},
		{"two conditions on one value", `http.request.uri.path contains "a" and http.request.uri.path contains "b"`, "/ab", nil, []CaptureText{{Attr: "url.path", Same: true, Before: "/", Match: "a", After: "b"}}},
		{"an address", `ip.src in {198.51.100.0/24}`, "/", nil, []CaptureText{{Attr: "client.address", Same: true, Match: "198.51.100.7"}}},
		{"a condition with nothing to mark", `not http.user_agent contains "x"`, "/", []string{"User-Agent", "curl"}, []CaptureText{{Attr: "user_agent.original", Same: true, After: "curl"}}},
		{"a version the line writes as browsers do", `http.request.version eq "2.0"`, "/", []string{"CloudFront-Viewer-Http-Version", "2.0"}, []CaptureText{{Attr: "network.protocol.version", Match: "2.0"}}},
		{"a long header, cut where the line cuts it", `not http.request.headers["accept-language"] contains "x"`, "/", []string{"Accept-Language", strings.Repeat("a", 400)}, []CaptureText{{Attr: "http.request.header.accept-language", Same: true, After: strings.Repeat("a", 256), Dropped: 144}}},
		{"an argument that is not there", `not http.request.uri.args["q"] contains "x"`, "/", nil, nil},
		{"a yes or no field", `not ssl`, "/", nil, nil},
		{"a match past the cut", `http.request.uri.query contains "evil"`, "/?" + long + "evil" + long, nil, []CaptureText{{Attr: "url.query", Same: true, Before: strings.Repeat("a", 256), Match: "evil", After: strings.Repeat("a", 256), Skipped: 4744, Dropped: 4744}}},
		{"a long value marked whole", `http.request.uri.query matches "evil$"`, "/?" + long + "evil", nil, []CaptureText{{Attr: "url.query", Same: true, Match: strings.Repeat("a", 2304), Dropped: 2700}}},
		{"hidden and right-to-left characters, and bytes that are not text", `http.request.uri.args["q"] contains "evil"`, "/?q=%E2%80%AEevil%FF%09%C3%A9", nil, []CaptureText{{Attr: "url.query", Before: `\u202e`, Match: "evil", After: `\xff\té`}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, testConfig(1), "ALLOW_REGEX", "true")
			a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", tc.src)))
			h.join(a)
			ex := h.seen(a, "GET", tc.target, nil, tc.headers...)
			var got []CaptureText
			for _, y := range ex.Why {
				if y.Text != nil {
					got = append(got, *y.Text)
				}
			}
			if ex.Change != "block" || !slices.Equal(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v\n%+v", got, tc.want, ex)
			}
		})
	}
}

// The cut never splits a character of the text around the match.
func TestCaptureTextStartsAtACharacter(t *testing.T) {
	v := "a" + strings.Repeat("é", 1500) + "bx"
	got := captureText(expr.Found{Value: v, From: len(v) - 1, To: len(v)}, maxQuery)
	if got.Match != "x" || got.Before != strings.Repeat("é", 128)+"b" || got.Skipped != len(v)-258 {
		t.Fatalf("got %+v", got)
	}
}

// Requests refused before any rule ran are counted apart, and nothing is
// checked beyond the limits. The page says how many, so a quiet screen is not
// read as "nothing matches".
func TestCaptureCountsWhatItDidNotCheck(t *testing.T) {
	live := withRules(blockRule("r", `http.request.uri.path eq "/hit"`))
	live.Global.Backstop.Limit, live.Global.Backstop.Burst = 100000, 100000
	h, a := captureHarness(t, live)
	a.testing(expr.PhaseConfig, "r", live)
	// The first report comes when the test asks, so one second lasts as long
	// as it needs.
	h.srv.bans.captures.every = time.Hour
	h.join(a)
	c := h.srv.edge.capture.Load()
	h.do("GET", "/", nil, "CloudFront-Viewer-Address", "nonsense").Body.Close()
	for range CaptureChecks - captureKept + 7 {
		h.do("GET", "/miss", nil).Body.Close()
	}
	for range 3 {
		h.do("GET", "/hit", nil).Body.Close()
	}
	h.srv.bans.captures.leave()
	h.srv.bans.captures.wg.Wait()
	n := c.counts()
	if n.Arrived != 61 || n.Early != 1 || n.OverLimit != 7 || n.Live != 3 {
		t.Fatalf("counts %+v", n)
	}
	h.srv.edge.m.inflight.Add(int64(h.srv.store.load().maxInflight))
	c.offer(h.srv.edge, &reqState{resolved: true, ver: h.srv.store.load().active, start: h.srv.edge.now()}, httptest.NewRequest("GET", "/", nil), 0, "allow", "")
	h.srv.edge.m.inflight.Add(-int64(h.srv.store.load().maxInflight))
	if n := c.counts(); n.Busy != 1 {
		t.Fatalf("busy: %+v", n)
	}
}

// A worker that falls behind loses requests, never blocks them.
func TestCaptureDropsWhenTheWorkerIsBehind(t *testing.T) {
	h, _ := captureHarness(t, testConfig(1))
	c := &capture{phase: expr.PhaseConfig, base: h.srv.edge.now(), jobs: make(chan captureJob, 2)}
	c.ends(h.srv.edge.now().Add(time.Hour))
	c.open.Store(10)
	h.srv.edge.capture.Store(c)
	for range 5 {
		if got := h.served(); got != 200 {
			t.Fatalf("status %d", got)
		}
	}
	waitFor(t, func() bool { return c.arrived.Load() == 5 })
	if n := c.counts(); n.Behind != 3 || len(c.jobs) != 2 {
		t.Fatalf("counts %+v, %d queued", n, len(c.jobs))
	}
	h.srv.edge.capture.Store(nil)
}

// Once the worker has used its time for this second, nothing more is checked or
// handed over until the next one.
func TestCaptureWorkerStopsAtItsTimeLimit(t *testing.T) {
	h, a := captureHarness(t, testConfig(1))
	a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.uri.path eq "/a"`)))
	slow := explainRule
	explainRule = func(x *expr.Explainer, r expr.Request, f func(*expr.Condition) bool) expr.Truth {
		time.Sleep(captureWork)
		return slow(x, r, f)
	}
	t.Cleanup(func() { explainRule = slow })
	h.srv.bans.captures.every = 300 * time.Millisecond
	h.join(a)
	c := h.srv.edge.capture.Load()
	h.do("GET", "/", nil).Body.Close()
	waitFor(t, func() bool { return c.open.Load() == 0 })
	h.do("GET", "/", nil).Body.Close()
	waitFor(t, func() bool { return a.last().Counts.OverLimit == 1 })
	if n := a.last().Counts; n.Checked != 1 || n.Arrived != 2 {
		t.Fatalf("counts %+v", n)
	}
	h.do("GET", "/", nil).Body.Close()
	waitFor(t, func() bool { return a.last().Counts.Checked == 2 })
	h.srv.bans.captures.leave()
	h.srv.bans.captures.wg.Wait()
}

// A flood that is refused anyway doesn't take the places of the requests whose
// outcome would change, and an oversized line is counted, not sent.
func TestCaptureSharesItsExamples(t *testing.T) {
	live := withRules(blockRule("flood", `http.request.uri.path eq "/flood"`))
	draft := withRules(blockRule("flood", `http.request.uri.path eq "/flood"`), blockRule("r", `starts_with(http.request.uri.path, "/")`))
	h, a := captureHarness(t, live)
	a.testing(expr.PhaseConfig, "r", draft)
	h.srv.bans.captures.every = time.Second
	h.join(a)
	for range 9 {
		h.do("GET", "/flood", nil).Body.Close()
	}
	h.do("GET", "/new", nil).Body.Close()
	h.do("GET", "/"+strings.Repeat("x", MaxCaptureExample), nil).Body.Close()
	waitFor(t, func() bool { return a.last().Counts.Checked == 11 })
	n := map[string]int{}
	for _, e := range a.examples() {
		n[e.Class]++
	}
	if n["match"] != 2 || n["change"] != 1 || a.last().Counts.TooLong != 1 {
		t.Fatalf("examples %v, counts %+v", n, a.last().Counts)
	}
}

// Everything that ends a capture, and how long an edge goes on after it.
func TestCaptureEnds(t *testing.T) {
	start := time.UnixMilli(time.Now().UnixMilli()) // the fake clock's precision
	setup := func(t *testing.T) (*harness, *fakeCapture, func(time.Duration)) {
		t.Helper()
		h, a := captureHarness(t, testConfig(1))
		clock := h.fakeClock(start)
		a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.uri.path eq "/a"`)))
		h.join(a)
		return h, a, func(d time.Duration) { clock.Store(start.Add(d).UnixMilli()) }
	}
	off := func(t *testing.T, h *harness) {
		t.Helper()
		waitFor(t, func() bool { return h.srv.edge.capture.Load() == nil })
	}
	t.Run("the next ban sync no longer offers it", func(t *testing.T) {
		h, a, _ := setup(t)
		a.with(func() { a.offer = nil })
		h.hear(a)
		if h.srv.edge.capture.Load() != nil {
			t.Fatal("still on")
		}
	})
	t.Run("admin is dead, so nothing confirms it for 5 seconds", func(t *testing.T) {
		h, _, at := setup(t)
		c := h.srv.edge.capture.Load()
		at(CaptureValid - time.Millisecond)
		if c.over(h.srv.edge.now()) {
			t.Fatal("ended early")
		}
		at(CaptureValid)
		off(t, h)
	})
	t.Run("admin hangs on the report, and no request is taken past the deadline", func(t *testing.T) {
		h, a, at := setup(t)
		c := h.srv.edge.capture.Load()
		hang := make(chan struct{})
		a.with(func() { a.hang = hang })
		// Before a report hangs, the edge would see the deadline itself.
		waitFor(t, func() (held bool) { a.with(func() { held = a.held }); return held })
		at(CaptureValid)
		c.arrived.Store(0)
		if got := h.served(); got != 200 || c.arrived.Load() != 0 {
			t.Fatalf("status %d, %d handed over", got, c.arrived.Load())
		}
		if h.srv.edge.capture.Load() != c {
			t.Fatal("ended before the request, so nothing was refused")
		}
		close(hang)
		off(t, h)
	})
	t.Run("the page's lease has 1 second left", func(t *testing.T) {
		h, a, at := setup(t)
		a.with(func() { a.offer.ValidMS = 1000 })
		h.hear(a)
		at(time.Second)
		off(t, h)
	})
	t.Run("a slow answer counts from when it was asked for", func(t *testing.T) {
		h, a, at := setup(t)
		at(4 * time.Second)
		h.srv.bans.captures.follow(t.Context(), a.offer, start)
		at(CaptureValid)
		off(t, h)
	})
	t.Run("two hours have passed, though admin still offers it", func(t *testing.T) {
		h, a, at := setup(t)
		h.srv.bans.captures.leave()
		draft := a.draft.(CaptureDraft)
		draft.LeftMS = (100 * time.Hour).Milliseconds()
		a.with(func() { a.draft = draft })
		h.join(a)
		at(CaptureMax)
		h.hear(a)
		off(t, h)
		h.hear(a)
		h.srv.bans.captures.wg.Wait()
		if h.srv.edge.capture.Load() != nil {
			t.Fatal("joined again")
		}
	})
	t.Run("admin says it has ended", func(t *testing.T) {
		h, a, _ := setup(t)
		a.with(func() { a.resultStatus = 410 })
		off(t, h)
		if h.srv.bans.captures.cur.lapsed.Load() {
			t.Fatal("would join again")
		}
	})
	t.Run("an admin replica from before captures does not end it", func(t *testing.T) {
		h, a, _ := setup(t)
		a.with(func() { a.resultStatus = 404 })
		n := len(a.reported())
		waitFor(t, func() bool { return len(a.reported()) > n+2 })
		if h.srv.edge.capture.Load() == nil {
			t.Fatal("ended")
		}
	})
	t.Run("another one replaces it, also while the first is still being prepared", func(t *testing.T) {
		h, a, _ := setup(t)
		h.hear(a)
		for _, id := range []string{"c2", "c1", "c3", "c1"} {
			a.with(func() { a.offer = &CaptureOffer{ID: id, ValidMS: 5000} })
			h.hear(a)
			if got := h.srv.edge.capture.Load(); got != nil && got.id != id {
				t.Fatalf("%s is on, %s was offered", got.id, id)
			}
		}
		waitFor(t, func() bool { return h.srv.edge.capture.Load() == h.srv.bans.captures.cur })
	})
	t.Run("admin is being updated, so every other answer is from a replica without captures", func(t *testing.T) {
		h, a, _ := setup(t)
		for i := range 5 {
			waitFor(t, func() bool { return a.runs() == i+1 })
			h.srv.bans.captures.follow(t.Context(), nil, h.srv.edge.now())
			if got := h.served(); got != 200 || h.srv.edge.capture.Load() != nil {
				t.Fatalf("status %d, still on after an answer without it", got)
			}
			h.join(a)
		}
	})
	t.Run("admin was away and is back, so the edge joins again and starts its totals anew", func(t *testing.T) {
		h, a, at := setup(t)
		waitFor(t, func() bool { return a.runs() == 1 })
		at(CaptureValid)
		off(t, h)
		waitFor(t, h.srv.bans.captures.cur.lapsed.Load)
		h.join(a)
		waitFor(t, func() bool { return a.runs() == 2 })
	})
}

// The whole loop: the ban sync brings the offer, and the edge stops with it when
// the process shuts down.
func TestCaptureFollowsTheBanSync(t *testing.T) {
	h, a := captureHarness(t, testConfig(1))
	a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.uri.path eq "/a"`)))
	h.srv.bans.every = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { h.srv.bans.run(ctx); close(done) }()
	waitFor(t, func() bool { return h.srv.edge.capture.Load() != nil })
	a.with(func() { a.offer = nil })
	waitFor(t, func() bool { return h.srv.edge.capture.Load() == nil })
	a.with(func() { a.offer = &CaptureOffer{ID: "c1", ValidMS: 5000} })
	waitFor(t, func() bool { return h.srv.edge.capture.Load() != nil })
	cancel()
	<-done
	if h.srv.edge.capture.Load() != nil {
		t.Fatal("still on after shutdown")
	}
}

// An edge that shuts down does not wait for an admin that hangs.
func TestCaptureDoesNotHoldUpShutdown(t *testing.T) {
	h, a := captureHarness(t, testConfig(1))
	a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.uri.path eq "/a"`)))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { h.srv.bans.run(ctx); close(done) }()
	waitFor(t, func() bool { return h.srv.edge.capture.Load() != nil })
	hang := make(chan struct{})
	defer close(hang)
	a.with(func() { a.hang = hang })
	waitFor(t, func() (held bool) {
		a.with(func() { held = a.held })
		return held
	})
	start := time.Now()
	cancel()
	<-done
	if d := time.Since(start); d >= captureSendTimeout/2 {
		t.Fatalf("took %s", d)
	}
}

// An edge that can't take part says why, keeps saying it, and never joins in a
// loop. One that couldn't fetch the draft tries again.
func TestCaptureAnEdgeCannotCheck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		draft func() any
		want  string
	}{
		{"a draft with a field from a newer version", func() any {
			return CaptureDraft{Phase: expr.PhaseConfig, Rule: "r", LeftMS: 1000000, Config: json.RawMessage(`{"schema":99,"brand_new":true}`)}
		}, "This edge can't read the draft:"},
		{"a draft it can't compile", func() any {
			return CaptureDraft{Phase: expr.PhaseConfig, Rule: "r", LeftMS: 1000000, Config: json.RawMessage(`{"schema":99}`)}
		}, "This edge can't use the draft: schema"},
		{"a rule the draft doesn't have", func() any {
			b, _ := json.Marshal(testConfig(1))
			return CaptureDraft{Phase: expr.PhaseConfig, Rule: "r", LeftMS: 1000000, Config: b}
		}, `The draft has no rule "r".`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := captureHarness(t, testConfig(1))
			a.with(func() { a.draft = tc.draft() })
			h.hear(a)
			waitFor(t, func() bool { return strings.HasPrefix(a.last().Problem, tc.want) })
			h.hear(a)
			if a.runs() != 1 || h.srv.edge.capture.Load() != nil {
				t.Fatalf("%d runs", a.runs())
			}
		})
	}
	for _, status := range []int{500, 404} { // failing, or a replica from before captures
		t.Run(fmt.Sprintf("admin answers %d for the draft, then has it", status), func(t *testing.T) {
			h, a := captureHarness(t, testConfig(1))
			a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.uri.path eq "/a"`)))
			a.with(func() { a.draftStatus = status })
			h.hear(a)
			waitFor(t, h.srv.bans.captures.cur.lapsed.Load)
			a.with(func() { a.draftStatus = 0 })
			h.join(a)
		})
	}
	t.Run("it ended before the draft was fetched", func(t *testing.T) {
		h, a := captureHarness(t, testConfig(1))
		a.with(func() { a.draftStatus = 410 })
		h.hear(a)
		h.srv.bans.captures.wg.Wait()
		if h.srv.bans.captures.cur.lapsed.Load() {
			t.Fatal("would join again")
		}
	})
	t.Run("admin is gone", func(t *testing.T) {
		h, a := captureHarness(t, testConfig(1))
		a.srv.Close()
		h.hear(a)
		h.srv.bans.captures.wg.Wait()
		if !h.srv.bans.captures.cur.lapsed.Load() {
			t.Fatal("would not try again")
		}
	})
}

// A check that panics ends the capture on this edge and says so. The requests
// around it are answered as if there were no capture.
func TestCapturePanicStaysInTheWorker(t *testing.T) {
	h, a := captureHarness(t, testConfig(1))
	a.testing(expr.PhaseConfig, "r", withRules(blockRule("r", `http.request.uri.path eq "/a"`)))
	eval := explainRule
	explainRule = func(*expr.Explainer, expr.Request, func(*expr.Condition) bool) expr.Truth { panic("bad rule") }
	t.Cleanup(func() { explainRule = eval })
	h.join(a)
	if got := h.served(); got != 200 {
		t.Fatalf("status %d", got)
	}
	waitFor(t, func() bool { return a.last().Problem == "The check failed on this edge." })
	if h.srv.edge.capture.Load() != nil || h.metrics()["edge_background_panics_total"] != 1 {
		t.Fatal("still on, or the panic was not counted")
	}
	if got := h.served(); got != 200 {
		t.Fatalf("status %d", got)
	}
	h.srv.bans.captures.leave()
	h.srv.bans.captures.wg.Wait()
}

// Requests, header rules, streams and a capture run together. Under the race
// detector this shows that the worker shares nothing a request still changes,
// and every answer is what it is without a capture.
func TestCaptureNextToTraffic(t *testing.T) {
	live := withRules(blockRule("b", `http.request.uri.path eq "/no"`))
	live.Global.Backstop.Limit, live.Global.Backstop.Burst = 100000, 100000
	live.RequestHeaderRules = []snapshot.HeaderRule{marker("mark", "true", "X-Seen", "yes"), {ID: "drop", Expression: mustParse("true"), Ops: []snapshot.HeaderOp{{Op: "remove", Name: "X-Drop"}}}}
	h, a := captureHarness(t, live)
	draft := withRules(blockRule("b", `http.request.headers["x-drop"] eq "1" and http.request.uri.args["q"] contains "1" and http.request.cookies["c"] eq "2"`))
	a.testing(expr.PhaseConfig, "b", draft)
	h.join(a)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 40 {
				path, want := fmt.Sprintf("/v1/%d?q=1", i), 200
				if i%4 == 0 {
					path, want = "/no", 403
				}
				headers := []string{"X-Drop", "1", "Cookie", "c=2"}
				if g == 0 {
					headers = append(headers, "Accept", "text/event-stream")
				}
				resp := h.do("GET", path, nil, headers...)
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("%s: %d", path, resp.StatusCode)
				}
			}
		})
	}
	wg.Wait()
	waitFor(t, func() bool { return a.last().Counts.WouldBlock > 0 && a.last().Counts.WouldUnblock > 0 })
}

// Off, a capture costs a request nothing it can count. On, a request that isn't
// checked costs no allocation either.
func TestCaptureAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items at random under -race")
	}
	c := testConfig(1)
	c.Global.Backstop.Limit, c.Global.Backstop.Burst = 1_000_000_000, 1_000_000_000
	s, req := inMemoryEdge(t, c, "/v1/items?id=1")
	serve := func() { s.edge.ServeHTTP(httptest.NewRecorder(), req) }
	serve()
	off := testing.AllocsPerRun(200, serve)
	cp := &capture{phase: expr.PhaseConfig, rule: "r", base: s.edge.now(), jobs: make(chan captureJob, captureQueue)}
	cp.ends(s.edge.now().Add(time.Hour))
	s.edge.capture.Store(cp)
	spent := testing.AllocsPerRun(200, serve)
	cp.open.Store(1 << 40)
	full := testing.AllocsPerRun(1000, serve)
	t.Logf("%v off, %v with the limit used up, %v handed over", off, spent, full)
	if spent != off || full > off+2 {
		t.Fatalf("%v allocations off, %v with the limit used up, %v handed over", off, spent, full)
	}
	if n := cp.counts(); n.OverLimit == 0 || n.Behind == 0 {
		t.Fatalf("counts %+v", n)
	}
}

func BenchmarkCaptureOffer(b *testing.B) {
	for _, tc := range []struct {
		name string
		open int64
	}{{"limit used up", 0}, {"handed over", 1 << 60}} {
		b.Run(tc.name, func(b *testing.B) {
			s, req := inMemoryEdge(b, testConfig(1), "/v1/items?id=1")
			c := &capture{phase: expr.PhaseConfig, rule: "r", base: s.edge.now(), jobs: make(chan captureJob, captureQueue)}
			c.ends(s.edge.now().Add(time.Hour))
			c.open.Store(tc.open)
			st := &reqState{resolved: true, ver: s.store.load().active, start: s.edge.now()}
			b.ReportAllocs()
			for b.Loop() {
				c.offer(s.edge, st, req, time.Millisecond, "allow", "")
				select {
				case <-c.jobs:
				default:
				}
			}
		})
	}
}

// Whatever a client sends and whatever rule a person tests, the worker shows it
// without a panic, as valid JSON within the size limit, and agrees with what
// the published rule would do.
func FuzzCaptureCheck(f *testing.F) {
	f.Add(`http.request.uri.query.decoded wildcard "*waitfor delay*"`, "/s?q=WAITFOR%20DELAY", "curl", "a=b")
	f.Add(`not (http.request.uri.args["q"] contains "1" or http.request.cookies["a"] eq "b")`, "/?q=%ff", "\u202e", "a=c")
	f.Add(`http.request.uri.path matches "^/a"`, "/a", "", "")
	f.Fuzz(func(t *testing.T, src, target, ua, cookie string) {
		n, err := expr.Parse(src)
		if err != nil || expr.Render(n) == "" {
			return
		}
		r, err := http.NewRequest("GET", "http://api.example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.URL, err = r.URL.Parse(target); err != nil {
			return
		}
		p, err := matchPath(r)
		if err != nil {
			return
		}
		r.Header = http.Header{"User-Agent": {ua}, "Cookie": {cookie}, "Authorization": {"Bearer very-secret"}}
		cfg := withRules(blockRule("r", "true"))
		cfg.ConfigRules[2].Expression = n
		b, _ := json.Marshal(cfg)
		dep := testDeployment()
		dep.AllowRegex = true
		c := &capture{phase: expr.PhaseConfig, rule: "r"}
		alog := newAccessLog(newTestLogger(io.Discard), &metrics{}, 1, 1, nil)
		if c.prepare(CaptureDraft{Phase: expr.PhaseConfig, Rule: "r", Config: b}, dep, alog) != "" {
			return
		}
		liveCfg, _, _ := snapshot.Compile(testConfig(1), dep)
		live := &version{c: liveCfg}
		st := &reqState{ver: live, requestID: "id", start: time.Now(), resolved: true}
		st.fields = newFields(r, &st.client, p)
		c.check(captureJob{rec: alog.record(st, r, 0, "allow", ""), header: r.Header, url: r.URL, at: time.Now()})
		w := &c.worker
		if len(w.examples)+int(w.counts.TooLong) != 1 {
			t.Fatalf("%d examples, counts %+v", len(w.examples), w.counts)
		}
		out, err := json.Marshal(w.examples)
		if err != nil || len(out) > MaxCaptureExample+2 || strings.Contains(string(out), "very-secret") {
			t.Fatalf("%v, %d bytes", err, len(out))
		}
		if w.counts.Unknown == 1 {
			return
		}
		want := w.draft.c.ConfigRules[2](&st.fields)
		if got := w.counts.Matched == 1; got != want {
			t.Fatalf("%s: checked %v, compiled %v", src, got, want)
		}
	})
}
