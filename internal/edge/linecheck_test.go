package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// linesAgree checks every request a live capture showed again from its access
// line alone. The line may not hold enough to tell, but what it does tell is
// what the edge found. It runs after each capture test.
func linesAgree(t *testing.T, a *fakeCapture, served *snapshot.Compiled) {
	t.Helper()
	load := func(v int64) *snapshot.Compiled {
		if v == served.Config.Version {
			return served
		}
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, rep := range a.reports {
		d, ok := a.drafts[i].(CaptureDraft)
		if !ok || len(rep.Examples) == 0 {
			continue
		}
		var cfg snapshot.Config
		if err := json.Unmarshal(d.Config, &cfg); err != nil {
			t.Fatal(err)
		}
		draft, _, errs := snapshot.Compile(&cfg, served.Deployment)
		if errs != nil {
			t.Fatal(errs)
		}
		for _, ex := range rep.Examples {
			l, problem := NewLineCheck(draft, d.Phase, d.Rule, load)
			if problem != "" {
				t.Fatal(problem)
			}
			l.Check(ex.Line, time.Time{})
			if msg := disagree(ex, l.Result()); msg != "" {
				t.Errorf("rule %s: %s\nlive %+v\nline %+v", d.Rule, msg, ex, l.Result())
			}
		}
	}
}

// disagree says how a line's answer contradicts the live one, "" when it is the
// same or "can't tell".
func disagree(live CaptureExample, res LineResult) string {
	if res.Written.TooLong+res.Sampled.TooLong > 0 {
		return "" // nothing to compare: over the size that is shown
	}
	if len(res.Examples) != 1 {
		return "the line gave no example"
	}
	line := res.Examples[0]
	matches := func(e CaptureExample) string {
		switch {
		case e.Class == "unknown":
			return "can't tell"
		case e.Class == "no_match", e.Change == "unmatch":
			return "no"
		}
		return "yes"
	}
	switch got, want := matches(line), matches(live); {
	case got == "can't tell":
		return ""
	case got != want:
		return "the line says " + got + ", the edge " + want
	case slices.Contains(line.Notes, "untold"):
		return ""
	case slices.Contains(live.Notes, "untold"):
		return "the line tells an outcome the edge can't"
	case line.Change != live.Change || line.By != live.By:
		return "another outcome"
	}
	return ""
}

func lineCheck(t *testing.T, draft *snapshot.Config, rule string, load func(int64) *snapshot.Compiled) *LineCheck {
	t.Helper()
	dep := testDeployment()
	dep.CDNHeaders = []string{"Cf-Bot-Score"}
	dep.ViewerFields = append(dep.ViewerFields, "ip.src.continent")
	c, _, errs := snapshot.Compile(draft, dep)
	if errs != nil {
		t.Fatal(errs)
	}
	l, problem := NewLineCheck(c, expr.PhaseConfig, rule, load)
	if problem != "" {
		t.Fatal(problem)
	}
	return l
}

func noVersion(int64) *snapshot.Compiled { return nil }

// line is an access line of an allowed request, with changes on top. A nil
// value takes an attribute out.
func pastLine(t *testing.T, change map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"time": "2026-12-27T01:02:03Z", "msg": "access", "http.request.method": "GET", "server.address": "api.example.com", "url.path": "/v1/items",
		"http.response.status_code": 200, "edge.action": "allow", "edge.upstream_answered": true, "client.address": "198.51.100.7", "edge.config_version": 1,
	}
	for k, v := range change {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// What a rule compares decides whether a line can answer for it. Where the log
// cut, replaced or left out the value, the answer is "can't tell".
func TestLineCheckAnswersOnlyWhatTheLineHolds(t *testing.T) {
	ua := func(n int) map[string]any { return map[string]any{"user_agent.original": strings.Repeat("a", n)} }
	for _, tc := range []struct {
		name, src string
		line      map[string]any
		want      string
	}{
		{"a query, whole", `http.request.uri.query.decoded contains "1; drop"`, map[string]any{"url.query": "q=1%3B%20drop", "edge.query_keys": []string{"q"}}, "change"},
		{"no query", `http.request.uri.query contains "drop"`, nil, "no_match"},
		{"a cut query", `http.request.uri.query contains "drop"`, map[string]any{"url.query": "q=1", "edge.query_bytes_dropped": 40}, "unknown"},
		{"only the names of a query, from an older edge", `http.request.uri.args["q"] eq "1"`, map[string]any{"edge.query_keys": []string{"q"}}, "unknown"},
		{"only a number of names, from an older edge", `http.request.uri.query eq "x"`, map[string]any{"edge.query_keys_dropped": 1}, "unknown"},
		{"bytes the log replaced", `http.request.uri.query contains "drop"`, map[string]any{"url.query": "q=\ufffd"}, "unknown"},
		{"another condition decides without the query", `http.request.method eq "POST" and http.request.uri.query contains "drop"`, map[string]any{"edge.query_keys": []string{"q"}}, "no_match"},
		{"a short User-Agent", `http.user_agent contains "a"`, ua(508), "change"},
		{"a User-Agent the log may have cut", `http.user_agent contains "b"`, ua(509), "unknown"},
		{"no User-Agent", `http.user_agent eq ""`, nil, "change"},
		{"the User-Agent by its header name", `http.request.headers["user-agent"] contains "a"`, ua(8), "change"},
		{"a User-Agent that is missing or empty, where that differs", `http.request.headers["user-agent"] wildcard "*"`, nil, "unknown"},
		{"a logged header", `http.request.headers["accept"] contains "html"`, map[string]any{"http.request.header.accept": "text/html"}, "change"},
		{"a logged header that is absent", `http.request.headers["accept"] contains "html"`, nil, "no_match"},
		{"a header the log may have cut", `http.request.headers["accept"] contains "html"`, map[string]any{"http.request.header.accept": strings.Repeat("a", 253)}, "unknown"},
		{"a CDN header", `http.request.headers["cf-bot-score"] eq "1"`, map[string]any{"http.request.header.cf-bot-score": "1"}, "change"},
		{"a CDN header the edge may not have logged", `http.request.headers["cf-bot-score"] eq "1"`, nil, "unknown"},
		{"a header that is never logged", `http.request.headers["x-api-key"] eq "1"`, nil, "unknown"},
		{"a cookie", `http.request.cookies["a"] eq "1"`, nil, "unknown"},
		{"the referer field", `http.referer contains "a"`, map[string]any{"http.request.header.referer": "https://a.example/"}, "unknown"},
		{"the referer, logged without its query", `http.request.headers["referer"] contains "a"`, map[string]any{"http.request.header.referer": "https://a.example/"}, "unknown"},
		{"the raw path", `http.request.uri contains "/v1"`, nil, "unknown"},
		{"the path", `http.request.uri.path eq "/v1/items"`, nil, "change"},
		{"a path with a replaced byte", `http.request.uri.path contains "x"`, map[string]any{"url.path": "/\ufffd"}, "unknown"},
		{"the host", `http.host eq "api.example.com"`, nil, "change"},
		{"the country", `ip.src.country eq "DE"`, map[string]any{"client.geo.country_iso_code": "DE"}, "change"},
		{"the continent", `ip.src.continent eq "EU"`, map[string]any{"client.geo.continent_code": "EU"}, "change"},
		{"the address", `ip.src in {198.51.100.0/24}`, nil, "change"},
		{"an IP list of then", `client.ip_lists in {"scanners"}`, map[string]any{"client.ip_lists": []string{"scanners"}}, "change"},
		{"signals under a policy that is not known here", `client.signals in {"ua_tool"}`, map[string]any{"client.signals": []string{"ua_tool"}}, "unknown"},
		{"a signal only a newer edge knows", `client.signals in {"ua_tool"}`, map[string]any{"client.signals": []string{"ua_new"}}, "unknown"},
		{"the body", `http.request.body.decoded contains "x"`, nil, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := lineCheck(t, withRules(blockRule("r", tc.src)), "r", noVersion)
			l.Check(pastLine(t, tc.line), time.Time{})
			res := l.Result()
			if len(res.Examples) != 1 || res.Examples[0].Class != tc.want {
				t.Fatalf("got %+v, want %s", res, tc.want)
			}
		})
	}
}

// agreeFields are what the conditions of FuzzLineCheckAgrees read, with the key
// of a field that needs one.
var agreeFields = [][2]string{
	{"http.request.uri.query"}, {expr.QueryDecodedField}, {"http.request.uri.args", "q"}, {"http.request.uri"}, {"http.request.full_uri"}, {"http.request.uri.path"}, {"http.host"},
	{"http.user_agent"}, {"http.request.headers", "user-agent"}, {"http.request.headers", "accept"}, {"http.request.headers", "referer"}, {"http.referer"}, {"http.request.headers", "x-other"},
	{"http.request.cookies", "a"}, {expr.SignalsField}, {"ip.src.country"}, {"http.request.version"}, {"http.request.method"},
}

var agreeOps = []string{"eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "wildcard", "in", "not_in"}

// agreeCondition compares a field with a piece of what the request has there,
// so that it often holds.
func agreeCondition(f *fields, pick uint32) expr.Node {
	at := func(n int) int { v := int(pick % uint32(n)); pick /= uint32(n); return v }
	field := agreeFields[at(len(agreeFields))]
	n := expr.Node{Field: field[0], Key: field[1], Operator: agreeOps[at(len(agreeOps))]}
	if field[0] == expr.SignalsField {
		n.Operator = []string{"eq", "ne"}[at(2)]
		n.Value = expr.Value{One: []string{"browser_outdated", expr.Signals[at(len(expr.Signals))].Name}[at(2)]}
		return n
	}
	d, _ := expr.LookupField(field[0])
	v := ""
	if d.Type == expr.TypeStringList {
		v, _ = first(f.List(d.Name, http.CanonicalHeaderKey(field[1])))
		if d.Name == "http.request.uri.args" || d.Name == "http.request.cookies" {
			v, _ = first(f.List(d.Name, field[1]))
		}
	} else {
		v = f.String(d.Name)
	}
	if len(v) > 0 && !slices.Contains([]string{"eq", "ne", "in", "not_in"}, n.Operator) {
		from := at(len(v))
		if at(2) == 0 {
			from = max(len(v)-6, 0)
		}
		to := from + 1 + at(len(v)-from)
		switch n.Operator {
		case "starts_with":
			from = 0
		case "ends_with":
			to = len(v)
		}
		v = v[from:to]
	}
	if at(8) == 0 {
		v = "\ufffd" // what the log writes for a byte that is not UTF-8
	}
	switch n.Operator {
	case "wildcard":
		v = "*" + strings.NewReplacer("*", "", `\`, "").Replace(v) + "*"
	case "in", "not_in":
		n.Value = expr.Value{IsList: true, List: []string{v}}
		return n
	}
	n.Value = expr.Value{One: v}
	return n
}

// FuzzLineCheckAgrees checks one request twice: as it arrives, and from the
// line the access log writes of it. The line may not tell, and never says the
// opposite.
func FuzzLineCheckAgrees(f *testing.F) {
	requests := []struct{ path, query, ua, value string }{
		{"/a//b/%2e/c", "q=%27x&q=2&&bare", "curl/8.1", "text/html"},
		{"/", "", "", ""},
		{"/a", "q=\xffdrop", "\xffbot", "\u202e"},
		{"/v1/items", "q=longer;", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36", "text/html,"},
	}
	seeds := rand.New(rand.NewPCG(1, 2))
	for i := range 2000 {
		r := requests[i%len(requests)]
		times := uint8(0)
		if seeds.IntN(3) == 0 {
			times = 255
		}
		action := uint8(len(reasonNames)) // allow
		if seeds.IntN(2) == 0 {
			action = uint8(seeds.IntN(len(reasonNames)))
		}
		f.Add(seeds.Uint32(), seeds.Uint32(), r.path, r.query, r.ua, r.value, times, action, uint8(seeds.Uint32()))
	}
	f.Fuzz(func(t *testing.T, one, two uint32, path, query, ua, value string, times, action, flags uint8) {
		flag := func(i int) bool { return flags&(1<<i) != 0 }
		// Repeated, the texts pass the lengths where the log cuts them.
		n := int(times) + 1
		query, ua, value = strings.Repeat(query, n), strings.Repeat(ua, n), strings.Repeat(value, n)
		if len(query) > 1<<16 || len(ua) > 1<<14 || len(value) > 1<<14 {
			return
		}
		if n > 1 {
			query += "&z=end" // past the cut only
		}
		// The cut goes back to the start of a character, so a run of bytes that
		// start none can leave a shorter text that looks whole.
		if len(ua) > maxUserAgent && len(cut(ua, maxUserAgent)) < maxUserAgent-3 || len(value) > maxHeaderValue && len(cut(value, maxHeaderValue)) < maxHeaderValue-3 {
			return
		}
		r, _ := http.NewRequest("GET", "http://api.example.com/", nil)
		u, err := r.URL.Parse(path)
		if err != nil {
			return
		}
		u.RawQuery = query
		r.URL = u
		p, err := matchPath(r)
		if err != nil {
			return
		}
		r.Header = http.Header{"Cookie": {"a=1"}}
		if ua != "" || flag(0) {
			r.Header["User-Agent"] = []string{ua}
		}
		if value != "" || flag(1) {
			r.Header["Accept"], r.Header["Referer"], r.Header["X-Other"] = []string{value}, []string{"https://a.example/" + value}, []string{value}
		}

		dep := testDeployment()
		compile := func(c *snapshot.Config) *snapshot.Compiled {
			out, _, errs := snapshot.Compile(c, dep)
			if errs != nil {
				return nil
			}
			return out
		}
		st := &reqState{requestID: "id", start: time.Now(), resolved: true}
		st.client = client{ip: netip.MustParseAddr("198.51.100.7"), country: "DE", version: "2.0"}
		st.fields = newFields(r, &st.client, p)

		cfg := withRules(blockRule("r", "true"))
		cfg.ConfigRules[2].Expression = expr.Node{Combinator: map[bool]string{true: "and", false: "or"}[flag(2)], Not: flag(3), Rules: []expr.Node{agreeCondition(&st.fields, one), agreeCondition(&st.fields, two)}}
		// The live policy has the same rule, another one of its name or none, and
		// may let the client through whatever it does.
		live := testConfig(1)
		if flag(4) {
			live.ConfigRules = append(live.ConfigRules, cfg.ConfigRules[2])
			if flag(7) {
				live.ConfigRules[2].Expression = mustParse(`http.request.method eq "GET"`)
			}
		}
		if flag(5) {
			live.ConfigRules = append(live.ConfigRules, snapshot.ConfigRule{ID: "office", Expression: mustParse("ip.src in {198.51.100.0/24}"), Settings: snapshot.Settings{Allow: true}})
		}
		if flag(6) {
			cfg.Global.BrowserFloor = map[string]int{"chromium": 130}
		}
		draft, served := compile(cfg), compile(live)
		if draft == nil || served == nil {
			return
		}
		st.ver, st.client.cdn, st.fields.floor = &version{c: served}, served.CDN, browserFloor(served)
		st.set, st.matched = resolve(served, defaults(served), &st.fields, st.client.ip, nil)
		name := "allow"
		if i := int(action) % (len(reasonNames) + 1); i < len(reasonNames) && reason(i) != reasonPanic {
			st.rejected, st.reason, name = true, reason(i), reasonNames[i]
		} else {
			st.upstream = true
		}

		var text bytes.Buffer
		alog := newAccessLog(slog.New(slog.NewJSONHandler(&text, nil)), &metrics{}, 1, 1, nil)
		rec := alog.record(st, r, 0, name, "")
		c := &capture{phase: expr.PhaseConfig, rule: "r"}
		b, _ := json.Marshal(cfg)
		if problem := c.prepare(CaptureDraft{Phase: expr.PhaseConfig, Rule: "r", Config: b}, dep, newAccessLog(newTestLogger(io.Discard), &metrics{}, 1, 1, nil)); problem != "" {
			t.Fatal(problem)
		}
		c.check(captureJob{at: st.start, rec: rec, client: st.client, header: r.Header, url: r.URL, refused: st.rejected, reason: st.reason, trusted: st.set.allowed(), hit: c.hit(st)})
		if len(c.worker.examples) == 0 { // too long to show
			return
		}
		alog.emit(rec, nil, nil)
		l, problem := NewLineCheck(draft, expr.PhaseConfig, "r", func(int64) *snapshot.Compiled { return served })
		if problem != "" {
			t.Fatal(problem)
		}
		if one%2 == 0 { // a tool laid it out
			var out bytes.Buffer
			if err := json.Indent(&out, text.Bytes(), "\t", "\t"); err != nil {
				t.Fatal(err)
			}
			text = out
		}
		l.Check(text.Bytes(), time.Time{})
		if ex := l.Result().Examples; len(ex) > 0 && !json.Valid(ex[0].Line) {
			t.Fatalf("not JSON: %s", ex[0].Line)
		}
		if msg := disagree(c.worker.examples[0], l.Result()); msg != "" {
			t.Fatalf("%s: %s\nlive %+v\nline %+v", expr.Render(cfg.ConfigRules[2].Expression), msg, c.worker.examples[0], l.Result())
		}
	})
}

// A log store may return the dotted names split into objects, and may keep the
// time to itself. The line reads the same, and is shown with the names whole.
func TestLineCheckReadsNamesALogStoreSplit(t *testing.T) {
	l := lineCheck(t, withRules(blockRule("r", `http.request.uri.query contains "drop" and http.request.headers["accept"] eq "*/*"`)), "r", noVersion)
	at := time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC)
	l.Check([]byte(`{"http":{"request":{"method":"GET","header":{"accept":"*/*"}},"response":{"status_code":200}},"server":{"address":"api.example.com"},"url":{"path":"/s","query":"q=drop"},
		"edge":{"action":"allow","upstream_answered":true,"config_version":1},"client.address":"198.51.100.7"}`), at)
	res := l.Result()
	if len(res.Examples) != 1 || res.Examples[0].Change != "block" || res.Examples[0].At != at.UnixMilli() || res.Written.WouldBlock != 1 || res.Answered != 1 {
		t.Fatalf("got %+v", res)
	}
	if m := res.Examples[0].line(t); m["url.query"] != "q=drop" || m["http.request.method"] != "GET" || m["http.response.status_code"] != 200.0 {
		t.Fatalf("line %v", m)
	}
}

// A tool that lays JSON out puts tabs and line ends between the members of a
// line. It is shown without them, and its values are unchanged.
func TestLineCheckOfALineLaidOut(t *testing.T) {
	l := lineCheck(t, withRules(blockRule("r", `http.request.method eq "GET"`)), "r", noVersion)
	var out bytes.Buffer
	if err := json.Indent(&out, pastLine(t, map[string]any{"user_agent.original": "a\tb \u202e"}), "", "\t"); err != nil {
		t.Fatal(err)
	}
	l.Check(out.Bytes(), time.Time{})
	b, err := json.Marshal(l.Result().Examples)
	if err != nil || !bytes.Contains(b, []byte(`"user_agent.original":"a\tb \u202e"`)) || bytes.ContainsAny(b, "\t\n") {
		t.Fatalf("%s, %v", b, err)
	}
}

// What is not an access line is counted, not guessed at, and a request refused
// before the rules ran is no answer about the rule.
func TestLineCheckCountsWhatItCannotCheck(t *testing.T) {
	l := lineCheck(t, withRules(blockRule("r", `http.request.method eq "GET"`)), "r", noVersion)
	deep := strings.Repeat(`{"a":`, 5000) + "1" + strings.Repeat("}", 5000)
	long, _ := json.Marshal(map[string]string{"a": strings.Repeat("a", maxLine)})
	for _, bad := range []string{deep, string(long), `not json`, `null`, `{"msg":"snapshot loaded","time":"2026-12-27T01:02:03Z"}`, `{"edge.action":7}`} {
		l.Check([]byte(bad), time.Now())
	}
	l.Check(pastLine(t, map[string]any{"client.address": "unknown"}), time.Time{})
	l.Check(pastLine(t, map[string]any{"time": nil}), time.Time{})
	l.Check(pastLine(t, map[string]any{"edge.action": "path", "edge.config_version": nil}), time.Time{})
	l.Check(pastLine(t, map[string]any{"edge.action": "panic"}), time.Time{})
	if res := l.Result(); res.Unusable != 8 || res.Early != 2 || res.Written.Checked != 0 || len(res.Examples) != 0 {
		t.Fatalf("got %+v", res)
	}
}

// A long name around many short ones is not written before each of them.
func TestLineCheckKeepsALineAboutItsSize(t *testing.T) {
	line := `{"edge.action":"allow","` + strings.Repeat("a", maxLine/2) + `":{"b":1` + func() (s string) {
		for i := range 2000 {
			s += fmt.Sprintf(`,"c%d":2`, i)
		}
		return s
	}() + `},"x":{"y":1}}`
	text, l, err := flatLine([]byte(line))
	if err != nil || l.Action != "allow" || len(text) > maxLine || !strings.Contains(string(text), `"x.y":1`) {
		t.Fatalf("%d bytes, %v", len(text), err)
	}
}

// Lines of allowed requests stand for more than one while the edges log only a
// share of them, so they are counted apart from the lines always written.
func TestLineCheckCountsSampledLinesApart(t *testing.T) {
	l := lineCheck(t, withRules(blockRule("r", `http.request.uri.path eq "/v1/items"`)), "r", noVersion)
	for _, rate := range []any{0.05, 0.05, 0.01, 0.02, nil} {
		l.Check(pastLine(t, map[string]any{"edge.sample_rate": rate}), time.Time{})
	}
	l.Check(pastLine(t, map[string]any{"edge.action": "blocked", "http.response.status_code": 403, "time": "2026-12-26T23:00:00Z"}), time.Time{})
	res := l.Result()
	if res.Sampled.WouldBlock != 4 || res.Written.WouldBlock != 1 || res.Written.Refused != 1 || !slices.Equal(res.Rates, []float64{0.05, 0.01}) {
		t.Fatalf("got %+v", res)
	}
}

// An unchanged rule is not run again: the line says what it did, also when it
// reads what no line holds. That needs the policy version of the line. Versions
// are kept compiled up to a bound; past it, and for a version of another
// deployment, the rule is read anew.
func TestLineCheckTrustsTheVersionOfTheLine(t *testing.T) {
	policy := withRules(blockRule("r", `http.request.body.decoded contains "x"`))
	served, _, errs := snapshot.Compile(withRules(blockRule("r", `http.request.body.decoded contains "x"`)), testDeployment())
	other, _, _ := snapshot.Compile(testConfig(1), testDeployment())
	if errs != nil {
		t.Fatal(errs)
	}
	asked := map[int64]int{}
	l := lineCheck(t, policy, "r", func(v int64) *snapshot.Compiled {
		asked[v]++
		if v == 2 {
			return other
		}
		return served
	})
	matched := []map[string]any{{"rule": "r", "type": "access", "result": "blocked"}}
	send := func(v int, m any) string {
		n := len(l.Result().Examples)
		line := map[string]any{"edge.config_version": v}
		if m != nil {
			line["edge.action"], line["edge.matched_rules"] = "blocked", m
		}
		l.Check(pastLine(t, line), time.Time{})
		return l.Result().Examples[n].Class
	}
	if got := []string{send(1, matched), send(1, nil), send(2, matched), send(1, nil)}; !slices.Equal(got, []string{"match", "no_match", "unknown", "no_match"}) {
		t.Fatalf("got %v", got)
	}
	for v := 3; v <= maxLineVersions; v++ {
		send(v, nil)
	}
	if got := send(maxLineVersions+1, nil); got != "unknown" || asked[maxLineVersions+1] != 0 || asked[1] != 1 || len(asked) != maxLineVersions {
		t.Fatalf("%s, versions asked for: %v", got, asked)
	}
}

// A rate-limit rule counts by a key. The line shows some of its parts, and the
// others can't be told.
func TestLineCheckOfARateLimitRule(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		line      map[string]any
		want      CaptureKey
	}{
		{"a query argument that is there", "query:q", map[string]any{"url.query": "q=1"}, CaptureKey{Part: "query:q"}},
		{"a query that was cut", "query:q", map[string]any{"url.query": "q=1", "edge.query_bytes_dropped": 1}, CaptureKey{Part: "query:q", Unknown: true}},
		{"a cookie", "cookie:a", nil, CaptureKey{Part: "cookie:a", Unknown: true}},
		{"a header", "header:accept", map[string]any{"http.request.header.accept": "*/*"}, CaptureKey{Part: "header:accept"}},
		{"the User-Agent", "header:user-agent", map[string]any{"user_agent.original": "curl"}, CaptureKey{Part: "header:user-agent"}},
		{"a header that is missing or empty", "header:accept", nil, CaptureKey{Part: "header:accept", Unknown: true}},
		{"a claim of a request without a token", "jwt_claim:sub", map[string]any{"edge.auth": "missing"}, CaptureKey{Part: "jwt_claim:sub", Missing: true}},
		{"a claim of a verified token", "jwt_claim:sub", map[string]any{"edge.auth": "verified"}, CaptureKey{Part: "jwt_claim:sub", Unknown: true}},
		{"the locale", "locale", map[string]any{"edge.locale": "de"}, CaptureKey{Part: "locale", Value: "de"}},
		{"the network", "asnum", map[string]any{"client.as.number": 3320}, CaptureKey{Part: "asnum", Value: "3320"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig(1)
			r := rlRule("rl", "true", "sliding_window", 5, "ip", tc.key)
			c.RateLimitRules = []snapshot.RateLimitRule{r}
			c.Global.Locale = snapshot.Locale{Supported: []string{"en", "de"}, Default: "en"}
			dep := testDeployment()
			dep.ViewerFields = append(dep.ViewerFields, "ip.src.asnum")
			draft, _, errs := snapshot.Compile(c, dep)
			if errs != nil {
				t.Fatal(errs)
			}
			l, problem := NewLineCheck(draft, expr.PhaseRateLimit, "rl", noVersion)
			if problem != "" {
				t.Fatal(problem)
			}
			l.Check(pastLine(t, tc.line), time.Time{})
			res := l.Result()
			if len(res.Examples) != 1 || len(res.Examples[0].Key) != 2 || res.Examples[0].Key[1] != tc.want {
				t.Fatalf("got %+v", res)
			}
		})
	}
}

// Claims and the locale are read where the line shows them.
func TestLineCheckOfAHeaderRule(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		line      map[string]any
		want      string
	}{
		{"the locale", `edge.locale eq "de"`, map[string]any{"edge.locale": "de"}, "match"},
		{"a locale no rule read then", `edge.locale eq "de"`, nil, "unknown"},
		{"claims without a token", `http.request.jwt.claims["sub"] eq "a"`, map[string]any{"edge.auth": "missing"}, "no_match"},
		{"claims of a verified token", `http.request.jwt.claims["sub"] eq "a"`, map[string]any{"edge.auth": "verified"}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig(1)
			c.Global.Locale = snapshot.Locale{Supported: []string{"en", "de"}, Default: "en"}
			c.RequestHeaderRules = []snapshot.HeaderRule{{ID: "h", Expression: mustParse(tc.src), Ops: []snapshot.HeaderOp{{Op: "set", Name: "X-Tier", Value: "1"}}}}
			draft, _, errs := snapshot.Compile(c, testDeployment())
			if errs != nil {
				t.Fatal(errs)
			}
			l, problem := NewLineCheck(draft, expr.PhaseRequestHeaders, "h", noVersion)
			if problem != "" {
				t.Fatal(problem)
			}
			l.Check(pastLine(t, tc.line), time.Time{})
			if res := l.Result(); len(res.Examples) != 1 || res.Examples[0].Class != tc.want {
				t.Fatalf("got %+v", res)
			}
		})
	}
}

// What is kept to show is bounded, and what is counted is not.
func TestLineCheckKeepsABoundedNumber(t *testing.T) {
	l := lineCheck(t, withRules(blockRule("r", `http.request.uri.path contains "/v1"`)), "r", noVersion)
	l.Check(pastLine(t, map[string]any{"url.path": "/v1/" + strings.Repeat("a", MaxCaptureExample)}), time.Time{})
	for range lineKeeps[captureChange] + 5 {
		l.Check(pastLine(t, nil), time.Time{})
	}
	if res := l.Result(); len(res.Examples) != lineKeeps[captureChange] || res.Written.TooLong != 1 || res.Written.WouldBlock != int64(lineKeeps[captureChange]+6) {
		t.Fatalf("%d examples, counts %+v", len(res.Examples), res.Written)
	}
}

func TestLineRate(t *testing.T) {
	for line, want := range map[string]float64{`{"edge.sample_rate":0.05}`: 0.05, `{"edge":{"sample_rate":0.01}}`: 0.01, `{"edge.action":"allow"}`: 0, `{"edge.sample_rate":1}`: 0, `no line`: 0} {
		if got := LineRate([]byte(line)); got != want {
			t.Errorf("%s: %v, want %v", line, got, want)
		}
	}
}
