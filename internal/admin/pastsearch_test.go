package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// logStore is Datadog as its documentation describes the log search and the
// count, holding logs of several services. It can't run locally.
type logStore struct {
	t    *testing.T
	mu   sync.Mutex
	logs []storedLog // oldest first
	// countsFail refuses counts.
	countsFail bool
	// split returns names cut at their dots, as nested objects.
	split bool
	// fails answers instead of the search, once the page before was given.
	fails map[int]http.HandlerFunc
	pages int
	asked []string
}

type storedLog struct {
	at      time.Time // when the store got it, which is what it searches by
	service string
	line    map[string]any
}

func (d *logStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Filter struct{ Query, From, To, StorageTier string } `json:"filter"`
		Page   struct {
			Limit  int
			Cursor string
		} `json:"page"`
	}
	b, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(b, &in); err != nil {
		http.Error(w, `{"errors":["bad"]}`, 400)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, in.Filter.Query)
	from, _ := strconv.ParseInt(in.Filter.From, 10, 64)
	to, _ := strconv.ParseInt(in.Filter.To, 10, 64)
	q := ddQuery{t: d.t, s: in.Filter.Query}
	match := q.or()
	if q.space(); q.s != "" {
		d.t.Errorf("query not understood from %q on", q.s)
	}
	var found []storedLog
	for _, l := range slices.Backward(d.logs) {
		if ms := l.at.UnixMilli(); ms >= from && ms < to && match(l) {
			found = append(found, l)
		}
	}
	if strings.HasSuffix(r.URL.Path, "/aggregate") {
		if d.countsFail {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"buckets": []any{map[string]any{"by": map[string]any{}, "computes": map[string]any{"c0": len(found)}}}}, "meta": map[string]any{"status": "done"}})
		return
	}
	d.pages++
	if f := d.fails[d.pages]; f != nil {
		f(w, r)
		return
	}
	skip, _ := strconv.Atoi(in.Page.Cursor)
	page := found[min(skip, len(found)):]
	after := ""
	if len(page) > in.Page.Limit {
		page, after = page[:in.Page.Limit], strconv.Itoa(skip+in.Page.Limit)
	}
	data := []any{}
	for _, l := range page {
		line := l.line
		if d.split {
			line = map[string]any{}
			for k, v := range l.line {
				at := line
				parts := strings.Split(k, ".")
				for _, p := range parts[:len(parts)-1] {
					if at[p] == nil {
						at[p] = map[string]any{}
					}
					at = at[p].(map[string]any)
				}
				at[parts[len(parts)-1]] = v
			}
		}
		data = append(data, map[string]any{"type": "log", "attributes": map[string]any{"timestamp": l.at.UTC().Format(time.RFC3339Nano), "service": l.service, "attributes": line}})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "meta": map[string]any{"page": map[string]any{"after": after}, "status": "done"}})
}

// ddQuery reads the part of the search syntax admin writes.
type ddQuery struct {
	t *testing.T
	s string
}

func (q *ddQuery) space() { q.s = strings.TrimLeft(q.s, " ") }

func (q *ddQuery) take(word string) bool {
	q.space()
	rest, ok := strings.CutPrefix(q.s, word)
	if ok {
		q.s = rest
	}
	return ok
}

func (q *ddQuery) or() func(storedLog) bool {
	m := q.and()
	for q.take("OR ") {
		a, b := m, q.and()
		m = func(l storedLog) bool { return a(l) || b(l) }
	}
	return m
}

func (q *ddQuery) and() func(storedLog) bool {
	m := q.term()
	for q.take("AND ") {
		a, b := m, q.term()
		m = func(l storedLog) bool { return a(l) && b(l) }
	}
	return m
}

func (q *ddQuery) term() func(storedLog) bool {
	if q.take("(") {
		m := q.or()
		if !q.take(")") {
			q.t.Errorf("no closing bracket at %q", q.s)
		}
		return m
	}
	not := q.take("-")
	q.space()
	name, rest, _ := strings.Cut(q.s, ":")
	var want string
	if text, ok := strings.CutPrefix(rest, `"`); ok {
		want, q.s, _ = strings.Cut(text, `"`)
	} else {
		n := strings.IndexAny(rest+" ", " )")
		want, q.s = rest[:n], rest[n:]
	}
	return func(l storedLog) bool {
		if name == "service" {
			return (l.service == want) != not
		}
		v, ok := l.line[strings.TrimPrefix(name, "@")]
		return (ok && (want == "*" || fmt.Sprint(v) == want)) != not
	}
}

// pastHarness is admin with the attack rule live and a log store that holds
// what add gives it. The clock stands on a whole minute.
func pastHarness(t *testing.T) (*harness, *client, *logStore) {
	t.Helper()
	d := &logStore{t: t, fails: map[int]http.HandlerFunc{}}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	h := newHarnessWith(t, map[string]string{"DATADOG_SITE": "datadoghq.eu", "DATADOG_EDGE_LOGS_QUERY": "service:edge OR service:edge-eu",
		"DATADOG_API_KEY_FILE": secretFile(t, "0123456789abcdef0123456789abcdef"), "DATADOG_APP_KEY_FILE": secretFile(t, "abcdef0123456789abcdef0123456789abcdef01")})
	h.s.cfg.Datadog.API = srv.URL
	h.clock = h.clock.Truncate(time.Hour)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	// Live, the rule looks for less than in the draft.
	c := attackDraft()
	c.Global.Lists["attack_query"] = expr.ValueList{Field: expr.QueryDecodedField, Values: []string{"*union*select*"}}
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.do("POST", "/api/publish", map[string]any{"message": "test"}, "If-Match", pub.revision()), 201)
	return h, pub, d
}

// add writes n lines like the one given, each a second older than the last,
// from ago before the clock.
func (d *logStore) add(h *harness, ago time.Duration, n int, more map[string]any) {
	for i := range n {
		at := h.clock.Add(-ago - time.Duration(i)*time.Second)
		line := map[string]any{"msg": "access", "time": at.UTC().Format(time.RFC3339Nano), "http.request.method": "GET", "server.address": "api.example.com", "url.path": "/search", "http.response.status_code": 200,
			"edge.action": "allow", "edge.upstream_answered": true, "client.address": "198.51.100.7", "edge.config_version": 1}
		maps.Copy(line, more)
		maps.DeleteFunc(line, func(_ string, v any) bool { return v == nil })
		d.logs = append(d.logs, storedLog{at: at, service: "edge", line: line})
	}
	slices.SortStableFunc(d.logs, func(a, b storedLog) int { return a.at.Compare(b.at) })
}

// counted is what the edges counted themselves, an hour ago.
func (h *harness) counted(answered, blocked int) {
	h.t.Helper()
	rules, _ := json.Marshal([]any{map[string]any{"phase": "config", "id": "attack", "blocked": blocked}})
	if _, err := h.db.Exec(h.t.Context(), `INSERT INTO edge_stats_minute (minute, version, replica, requests, edge_5xx, upstream_5xx, auth_failures, latency_ms, rules, status_codes)
		VALUES ($1, 1, 'r', $2, 0, 0, 0, '{}', $3, jsonb_build_object('upstream', jsonb_build_object('200', $4::int), 'edge', jsonb_build_object('403', $5::int)))`,
		h.clock.Add(-time.Hour), answered+blocked, string(rules), answered, blocked); err != nil {
		h.t.Fatal(err)
	}
}

func searches(t *testing.T, c *client, more map[string]any) pastAnswer {
	t.Helper()
	in := map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack", "hours": 24}
	maps.Copy(in, more)
	resp := c.do("POST", "/api/past-requests", in)
	if resp.StatusCode != 200 {
		t.Fatalf("search: %d %s", resp.StatusCode, body(resp))
	}
	return decode[pastAnswer](t, resp)
}

var (
	attackQuery  = map[string]any{"url.query": "q=1%3BWAITFOR%20DELAY", "edge.query_keys": []string{"q"}}
	attackDenied = map[string]any{"url.query": "q=1%20union%20select", "edge.action": "blocked", "edge.upstream_answered": false, "http.response.status_code": 403, "edge.decided_by": "attack", "edge.matched_rules": []any{map[string]any{"rule": "attack", "type": "access", "result": "blocked"}}}
)

func with(m map[string]any, k string, v any) map[string]any {
	m = maps.Clone(m)
	m[k] = v
	return m
}

// A site that logs every request gets plain counts: no estimate, and the log
// is known to be whole. Another service's logs stay out of it.
func TestPastSearchOfAWholeLog(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 3, attackQuery)
	d.add(h, 2*time.Hour, 9, attackDenied)
	d.add(h, 3*time.Hour, 40, map[string]any{"url.query": "q=shoes"})
	d.add(h, 4*time.Hour, 50, nil)
	d.add(h, time.Minute, 5, attackQuery) // too new to be sure of
	d.logs = append(d.logs, storedLog{at: h.clock.Add(-time.Hour), service: "billing", line: map[string]any{"url.query": "card=1", "edge.upstream_answered": true}})
	h.counted(93, 9)
	for _, split := range []bool{false, true} {
		d.split = split
		a := searches(t, pub, nil)
		if a.Log.Lines != 52 || !a.Log.Narrowed || a.Log.Oldest != nil || a.Log.Problem != "" || a.Unusable != 0 {
			t.Fatalf("log %+v, unusable %d", a.Log, a.Unusable)
		}
		if a.Counts["matched"] != 12 || a.Counts["would_block"] != 3 || a.Counts["refused"] != 9 || a.Counts["unmatched"] != 40 {
			t.Fatalf("counts %v", a.Counts)
		}
		if a.Log.Check != logComplete || a.Log.Logged.About != 93 || a.Log.Counted != 93 || a.Log.Rate != 0 || a.Estimates != nil || a.Log.Blocked == nil || *a.Log.Blocked != [2]int64{9, 9} {
			t.Fatalf("log %+v, estimates %v", a.Log, a.Estimates)
		}
	}
	rows := h.actions()
	if n := len(slices.DeleteFunc(rows, func(a string) bool { return !strings.HasPrefix(a, "past_requests.search") })); n != 2 {
		t.Fatalf("%d searches audited", n)
	}
}

// With 1 in 20 allowed requests logged, lines are not requests. The refusals,
// all logged, never hide that the others are missing.
func TestPastSearchOfASampledLog(t *testing.T) {
	sampled := func(m map[string]any) map[string]any { return with(m, "edge.sample_rate", 0.05) }
	for _, tc := range []struct {
		name            string
		attack, others  int
		rate            any
		counted         int
		want            string
		about, low, top int64 // of the requests that would be blocked
	}{
		{"enough lines to check", 12, 988, 0.05, 20_000, logComplete, 249, 146, 428},
		{"too few to check", 12, 88, 0.05, 2000, logTooFew, 249, 146, 428},
		{"no match among the lines", 0, 1000, 0.05, 20_000, logComplete, 9, 9, 68},
		{"allowed lines are missing", 12, 288, 0.05, 20_000, logIncomplete, 0, 0, 0},
		{"no allowed line is there", 0, 0, 0.05, 20_000, logNoAllowed, 0, 0, 0},
		{"another deployment's lines are there too", 12, 1988, 0.05, 20_000, logTooMany, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, pub, d := pastHarness(t)
			d.add(h, time.Hour, tc.attack, sampled(attackQuery))
			d.add(h, 2*time.Hour, tc.others, sampled(map[string]any{}))
			d.add(h, 3*time.Hour, 5000, with(attackDenied, "url.query", nil))
			d.add(h, 2*time.Hour, 9, with(attackQuery, "edge.logged_rules", []string{"other"})) // matched a log-only rule, so always logged
			h.counted(tc.counted, 5000)
			a := searches(t, pub, nil)
			if a.Log.Check != tc.want {
				t.Fatalf("log %+v", a.Log)
			}
			if f := a.Estimates["would_block"]; f.About != tc.about || f.Low != tc.low || f.High != tc.top {
				t.Fatalf("estimate %+v", f)
			}
		})
	}
}

// The arithmetic, on fixed counts.
func TestPastEstimate(t *testing.T) {
	for _, tc := range []struct {
		written, sampled int64
		p                float64
		want             figure
	}{
		{4, 6, 0, figure{10, 10, 10, 10}},
		{4, 6, 1, figure{10, 10, 10, 10}},
		{0, 0, 0.05, figure{0, 0, 0, 59}},
		{7, 0, 0.01, figure{7, 7, 7, 306}},
		{0, 100, 0.05, figure{100, 2000, 1646, 2430}},
		{0, 1, 0.5, figure{1, 2, 1, 8}},
	} {
		if got := estimate(tc.written, tc.sampled, tc.p); got != tc.want {
			t.Errorf("%d written, %d drawn at %v: %+v, want %+v", tc.written, tc.sampled, tc.p, got, tc.want)
		}
	}
}

// A sampled log is off by chance, so a tenth less than was counted says
// nothing until 3 standard errors are less than a tenth.
func TestPastLogIsJudged(t *testing.T) {
	for _, tc := range []struct {
		name             string
		written, sampled int64
		p                float64
		exact            int64
		want             string
	}{
		{"every request logged", 1000, 0, 0, 1000, logComplete},
		{"every request logged, 9% gone", 910, 0, 0, 1000, logComplete},
		{"every request logged, 11% gone", 890, 0, 0, 1000, logIncomplete},
		{"1 in 20, short by one standard error", 0, 90, 0.05, 2000, logTooFew},
		{"1 in 20, short by more than three", 0, 65, 0.05, 2000, logIncomplete},
		{"1 in 20, none of a few", 0, 0, 0.05, 20, logTooFew},
		{"1 in 100, off by a fifth", 0, 16, 0.01, 2000, logTooFew},
		{"1 in 20, many requests", 0, 5000, 0.05, 100_000, logComplete},
		{"1 in 20, many requests, 12% gone", 0, 4400, 0.05, 100_000, logIncomplete},
		{"allowed requests are not logged", 30, 0, 0, 20_000, logNoAllowed},
		{"more than was counted", 1200, 0, 0, 1000, logTooMany},
		{"nothing was counted", 5, 0, 0, 0, logUnchecked},
	} {
		if got, _ := judgeLog(tc.written, tc.sampled, tc.p, tc.exact); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// Edges that log at different rates give no estimate, and a rate no line read
// has is looked up.
func TestPastSearchFindsTheRate(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, 2*time.Hour, 1000, map[string]any{"edge.sample_rate": 0.05})
	h.counted(20_000, 0)
	if a := searches(t, pub, nil); a.Log.Lines != 0 || a.Log.Rate != 0.05 || a.Log.Check != logComplete || a.Estimates["matched"].High != 59 {
		t.Fatalf("log %+v, estimates %v", a.Log, a.Estimates)
	}
	d.add(h, time.Hour, 1, with(attackQuery, "edge.sample_rate", 0.05))
	d.add(h, time.Hour, 1, with(attackQuery, "edge.sample_rate", 0.5))
	if a := searches(t, pub, nil); a.Log.Check != logMixed || a.Estimates != nil || a.Counts["would_block"] != 2 {
		t.Fatalf("log %+v, estimates %v", a.Log, a.Estimates)
	}
}

// More lines than one search reads: the newest are checked, and the next
// search goes on from there.
func TestPastSearchReadsOnFromTheOldest(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 6000, attackQuery)
	h.counted(6000, 0)
	a := searches(t, pub, nil)
	oldest := h.clock.Add(-time.Hour - 4999*time.Second)
	if a.Log.Lines != 5000 || a.Log.Could != 6000 || a.Log.Oldest == nil || !a.Log.Oldest.Equal(oldest.Add(time.Millisecond)) || a.Counts["would_block"] != 5000 || len(a.Examples) != 100 {
		t.Fatalf("log %+v, counts %v", a.Log, a.Counts)
	}
	a = searches(t, pub, map[string]any{"hours": 0, "from": a.Log.From, "to": a.Log.Oldest})
	if a.Log.Lines != 1001 || a.Log.Oldest != nil { // the last line again
		t.Fatalf("log %+v", a.Log)
	}
}

// Lines reach the store late, one of them by hours. The searches go by when
// the store got them, so together they read every line, and neither claims a
// time it did not read.
func TestPastSearchLeavesNoLateLineOut(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 6000, attackQuery)
	for i := range d.logs {
		late := time.Duration(i%7) * time.Second
		if i == 5500 {
			late = 9 * time.Hour
		}
		d.logs[i].line["time"] = d.logs[i].at.Add(-late).UTC().Format(time.RFC3339Nano)
	}
	h.counted(6000, 0)
	a := searches(t, pub, nil)
	reached := h.clock.Add(-time.Hour - 4999*time.Second)
	if a.Log.Oldest == nil || a.Log.Oldest.Sub(reached) != time.Millisecond {
		t.Fatalf("reached %v, want %v", a.Log.Oldest, reached)
	}
	b := searches(t, pub, map[string]any{"hours": 0, "from": a.Log.From, "to": a.Log.Oldest})
	if a.Log.Lines+b.Log.Lines != 6001 || b.Log.Oldest != nil {
		t.Fatalf("%d and %d lines", a.Log.Lines, b.Log.Lines)
	}
}

// Lines of a sampled log are never passed off as requests, also when the
// comparison that gives the estimate can't be made.
func TestPastSearchOfASampledLogWithoutCounts(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 12, with(attackQuery, "edge.sample_rate", 0.05))
	h.counted(240, 0)
	d.countsFail = true
	if a := searches(t, pub, nil); a.Log.Check != logUnchecked || !a.Log.Sampled || a.Estimates != nil || a.Counts["would_block"] != 12 {
		t.Fatalf("log %+v, estimates %v", a.Log, a.Estimates)
	}
	d.add(h, time.Hour, 1, with(attackQuery, "edge.sample_rate", 0.5))
	if a := searches(t, pub, nil); a.Log.Check != logMixed || !a.Log.Sampled {
		t.Fatalf("log %+v", a.Log)
	}
}

// What was read before Datadog failed is shown, with the reason.
func TestPastSearchWhenDatadogFails(t *testing.T) {
	answers := func(code int, header, value string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(header, value)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"errors":["x"]}`))
		}
	}
	for _, tc := range []struct {
		name string
		page int
		with http.HandlerFunc
		want string
	}{
		{"over its limit", 1, answers(429, "X-RateLimit-Reset", "40"), "Datadog's limit on searches is reached. Try again in 40 seconds."},
		{"over its limit, without saying for how long", 1, answers(429, "X-A", ""), "Datadog's limit on searches is reached. Try again later."},
		{"a key that may not read logs", 1, answers(403, "X-A", ""), "Datadog refused the keys. The application key needs logs_read_data."},
		{"a search it can't read", 1, answers(400, "X-A", ""), "Datadog refused the search. Check DATADOG_EDGE_LOGS_QUERY."},
		{"an error of its own", 2, answers(500, "X-A", ""), "Datadog answered with status 500."},
		{"an answer that is not JSON", 2, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, "Datadog answered something other than logs."},
		{"no connection", 2, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "Datadog could not be reached."},
		{"no answer in time", 2, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, "Datadog took too long to answer."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, pub, d := pastHarness(t)
			h.s.pastTimeout = 1500 * time.Millisecond
			d.add(h, time.Hour, 1500, attackQuery)
			h.counted(1500, 0)
			d.fails[tc.page] = tc.with
			a := searches(t, pub, nil)
			want := int64((tc.page - 1) * 1000)
			if a.Log.Problem != tc.want || a.Log.Lines != want || a.Counts["would_block"] != want || (a.Log.Oldest != nil) != (want > 0) {
				t.Fatalf("log %+v, counts %v", a.Log, a.Counts)
			}
		})
	}
	t.Run("an answer Datadog calls incomplete", func(t *testing.T) {
		h, pub, d := pastHarness(t)
		h.counted(100, 0)
		d.fails[1] = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"data":[],"meta":{"status":"timeout"}}`))
		}
		if a := searches(t, pub, nil); !a.Log.Partial {
			t.Fatalf("log %+v", a.Log)
		}
	})
}

// A rule narrows the search by what every match has, and by nothing it can't
// be sure of.
func TestPastSearchIsNarrowed(t *testing.T) {
	for _, tc := range []struct{ src, want string }{
		{`http.host eq "api.example.com" and http.request.method in {"GET" "POST"}`, `(@http.request.method:"GET" OR @http.request.method:"POST") AND (@server.address:"api.example.com")`},
		{`ip.src.country eq "DE" and (http.request.uri.path eq "/a" and http.user_agent contains "x")`, `(@client.geo.country_iso_code:"DE") AND (@url.path:"/a")`},
		{`http.request.uri.query.decoded wildcard $attack_query`, hasQuery},
		{`http.request.uri.args["q"] contains "x" or http.request.uri.query contains "y"`, hasQuery},
		{`http.request.uri.query contains "x" or http.request.uri.path eq "/a"`, ""},
		{`http.request.uri.query wildcard "*"`, ""},
		{`http.request.uri.query eq ""`, ""},
		{`http.request.uri.query not_contains "x"`, ""},
		{`not (http.request.uri.path eq "/a")`, ""},
		{`http.request.uri.path wildcard "/a*"`, ""},
		{`http.request.uri.path eq "/a\"b"`, ""},
		{`http.request.uri.path eq "/a b"`, ""},
	} {
		n, err := expr.Parse(tc.src)
		if err != nil {
			if n, err = expr.Parse(strings.Replace(tc.src, `query not_contains "x"`, `query ne "x"`, 1)); err != nil {
				t.Fatal(tc.src, err)
			}
		}
		c := attackDraft()
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "r", Expression: n})
		if got := narrow(c, expr.PhaseConfig, "r"); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.src, got, tc.want)
		}
	}
	c := attackDraft()
	c.ConfigRules[len(c.ConfigRules)-1].Hosts = []string{"api.example.com"}
	if got := narrow(c, expr.PhaseConfig, "attack"); got != `(@http.request.method:"GET") AND (@server.address:"api.example.com") AND `+hasQuery {
		t.Errorf("with a host: %s", got)
	}
}

// An edit that finds other requests than the live rule still shows what the
// live rule refuses today.
func TestPastSearchAlsoReadsWhatTheLiveRuleMatches(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 2, attackDenied)
	d.add(h, time.Hour, 1, map[string]any{"url.path": "/new"})
	d.add(h, time.Hour, 7, nil)
	c := attackDraft()
	c.ConfigRules[len(c.ConfigRules)-1].Expression = mustParse(`http.request.uri.path eq "/new"`)
	a := searches(t, pub, map[string]any{"config": c})
	if a.Log.Lines != 3 || a.Counts["would_unblock"] != 2 || a.Counts["would_block"] != 1 {
		t.Fatalf("log %+v, counts %v, asked %q", a.Log, a.Counts, d.asked)
	}
}

func TestPastSearchIsRefused(t *testing.T) {
	h, pub, d := pastHarness(t)
	ask := func(more map[string]any) *http.Response {
		in := map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack"}
		maps.Copy(in, more)
		return pub.do("POST", "/api/past-requests", in)
	}
	ago := func(d time.Duration) time.Time { return h.clock.Add(-d) }
	for name, in := range map[string]map[string]any{
		"over a week":           {"hours": 169},
		"a negative range":      {"hours": -1},
		"lines and a range":     {"hours": 1, "lines": "{}"},
		"half a range":          {"from": ago(time.Hour)},
		"a range from the end":  {"from": ago(time.Hour), "to": ago(2 * time.Hour)},
		"a range up to now":     {"from": ago(time.Hour), "to": ago(0)},
		"a range over a week":   {"from": ago(200 * time.Hour), "to": ago(time.Hour)},
		"hours and a range too": {"hours": 1, "from": ago(2 * time.Hour), "to": ago(time.Hour)},
	} {
		if resp := ask(in); resp.StatusCode != 422 {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	h.s.pastBusy.Store(true)
	status(t, ask(map[string]any{"hours": 1}), 409)
	h.s.pastBusy.Store(false)
	if len(d.asked) != 0 {
		t.Fatalf("asked Datadog %q", d.asked)
	}
	if got := decode[map[string][]string](t, pub.do("GET", "/api/past-requests", nil)); len(got["missing"]) != 0 {
		t.Fatalf("missing %v", got)
	}
	_, pub, _ = banHarness(t)
	status(t, ask(map[string]any{"hours": 1}), 409)
	if got := decode[map[string][]string](t, pub.do("GET", "/api/past-requests", nil)); len(got["missing"]) != 4 {
		t.Fatalf("missing %v", got)
	}
}

// Real edges, their real log lines and their own counts: the log is whole by
// both, and the published rule's refusals agree.
func TestPastSearchWithRealEdges(t *testing.T) {
	h, _, d := pastHarness(t)
	h.clock = time.Now()
	h.user("root", "admin")
	pub := h.signedIn("pub")
	var log logBuffer
	start, get := realEdgesLogging(t, h, h.signedIn("root"), slog.New(slog.NewJSONHandler(&log, nil)))
	e := start("edge-a")
	for i := range 40 {
		get(e, fmt.Sprintf("/search?q=shoes%d", i))
	}
	for range 5 {
		if got := get(e, "/search?q=1%20union%20select%202"); got != 403 {
			t.Fatalf("status %d", got)
		}
	}
	waitFor(t, func() bool {
		if err := h.s.flush(t.Context(), time.Now()); err != nil {
			t.Fatal(err)
		}
		var n int
		_ = h.db.QueryRow(t.Context(), "SELECT coalesce(sum(requests), 0) FROM edge_stats_minute").Scan(&n)
		return n == 45 && len(log.access()) == 45
	})
	for _, l := range log.access() {
		line := map[string]any{}
		_ = json.Unmarshal([]byte(l), &line)
		at, err := time.Parse(time.RFC3339Nano, line["time"].(string))
		if err != nil {
			t.Fatal(err)
		}
		d.logs = append(d.logs, storedLog{at: at, service: "edge", line: line})
	}
	h.s.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	a := searches(t, pub, map[string]any{"hours": 1})
	if a.Log.Check != logComplete || a.Log.Counted != 40 || a.Log.Logged.About != 40 || a.Log.Blocked == nil || *a.Log.Blocked != [2]int64{5, 5} || a.Counts["refused"] != 5 || a.Counts["unmatched"] != 40 {
		t.Fatalf("log %+v, counts %v", a.Log, a.Counts)
	}
}

// A person who leaves ends the search. It is audited all the same, and the
// next one can start.
func TestPastSearchEndsWhenThePersonLeaves(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 1500, attackQuery)
	asked := make(chan struct{})
	ended := make(chan struct{})
	d.fails[2] = func(_ http.ResponseWriter, r *http.Request) {
		close(asked)
		<-r.Context().Done()
		close(ended)
	}
	ctx, cancel := context.WithCancel(t.Context())
	left := make(chan struct{})
	go func() {
		defer close(left)
		b, _ := json.Marshal(map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack", "hours": 24})
		w := httptest.NewRecorder()
		_ = h.s.checkPastRequests(w, httptest.NewRequestWithContext(ctx, "POST", "/api/past-requests", bytes.NewReader(b)), &principal{actor: "user:pub"})
	}()
	<-asked
	cancel()
	<-ended
	<-left
	if n := len(slices.DeleteFunc(h.actions(), func(a string) bool { return !strings.HasPrefix(a, "past_requests.search") })); n != 1 {
		t.Fatalf("%d searches audited", n)
	}
	if a := searches(t, pub, nil); a.Log.Lines != 1500 {
		t.Fatalf("log %+v", a.Log)
	}
}

// Postgres stops answering at each place a search uses it. The search gives
// up, so the next one is not refused as a second one.
func TestPastSearchGivesUpOnAHungPostgres(t *testing.T) {
	h, pub, d := pastHarness(t)
	d.add(h, time.Hour, 12, attackQuery)
	h.counted(12, 0)
	defer func(d time.Duration) { flushTimeout = d }(flushTimeout)
	flushTimeout, h.s.pastTimeout = 200*time.Millisecond, time.Second
	for _, table := range []string{"config_versions", "audit_events", "edge_stats_minute"} {
		tx, err := h.owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), "LOCK TABLE "+table+" IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		answered := make(chan int, 1)
		go func() {
			defer close(answered)
			answered <- pub.do("POST", "/api/past-requests", map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack", "hours": 24}).StatusCode
		}()
		select {
		case code := <-answered:
			if code != 500 {
				t.Errorf("%s: status %d", table, code)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: no answer in 5s", table)
		}
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		if t.Failed() {
			<-answered
			return
		}
		if a := searches(t, pub, nil); a.Log.Lines != 12 || a.Log.Check != logComplete {
			t.Fatalf("%s: log %+v", table, a.Log)
		}
	}
}

// The rule was edited before the time searched, and a request its older version
// refused reached the store hours late. No edge counted that version in the
// range, so only the line itself shows that it is there.
func TestPastSearchReadsALateLineOfAnOlderVersion(t *testing.T) {
	h, pub, d := pastHarness(t)
	c := attackDraft()
	i := slices.IndexFunc(c.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID == "attack" })
	c.ConfigRules[i].Expression = mustParse(`http.request.uri.path eq "/new"`)
	c.Global.Lists = nil
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.do("POST", "/api/publish", map[string]any{"message": "test"}, "If-Match", pub.revision()), 201)
	d.add(h, time.Hour, 1, attackDenied) // by version 1
	d.add(h, time.Hour, 7, map[string]any{"edge.config_version": 2})
	d.add(h, time.Hour, 3, with(with(attackDenied, "edge.config_version", 2), "url.path", "/new"))
	a := searches(t, pub, map[string]any{"config": c})
	if !a.Log.Narrowed || a.Log.Lines != 4 || a.Counts["would_unblock"] != 1 || a.Counts["matched"] != 3 {
		t.Fatalf("log %+v, counts %v", a.Log, a.Counts)
	}
}

// Edges log at two rates, and the lines the rule could match, or the one line
// looked at when there are none, show only one of them.
func TestPastSearchSeesARateItDidNotRead(t *testing.T) {
	for _, attacks := range []int{0, 12} {
		h, pub, d := pastHarness(t)
		d.add(h, time.Hour, attacks, with(attackQuery, "edge.sample_rate", 0.05))
		d.add(h, time.Hour, 1000-attacks, map[string]any{"edge.sample_rate": 0.05})
		d.add(h, 2*time.Hour, 5, map[string]any{"edge.sample_rate": 0.001})
		h.counted(21_000, 0)
		if a := searches(t, pub, nil); !a.Log.Narrowed || a.Log.Check != logMixed || a.Log.Rate != 0 || a.Estimates != nil {
			t.Fatalf("%d attacks: log %+v, estimates %v", attacks, a.Log, a.Estimates)
		}
	}
}

// The rule was edited in the time searched. What only its older version
// matched is read too, or it would be missing without a word. A publish that
// left the rule alone changes nothing.
func TestPastSearchReadsWhatAnOlderVersionOfTheRuleMatched(t *testing.T) {
	h, pub, d := pastHarness(t)
	h.counted(0, 2) // by version 1
	publish := func(c *snapshot.Config) {
		t.Helper()
		status(t, pub.save(pub.revision(), c, adminTest), 200)
		status(t, pub.do("POST", "/api/publish", map[string]any{"message": "test"}, "If-Match", pub.revision()), 201)
	}
	d.add(h, time.Hour, 2, attackDenied)
	d.add(h, time.Hour, 7, nil)
	c := attackDraft()
	c.Global.Lists["attack_query"] = expr.ValueList{Field: expr.QueryDecodedField, Values: []string{"*union*select*"}}
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "other", Expression: mustParse(`http.request.uri.path eq "/other"`), Settings: snapshot.Settings{Block: new("log")}})
	publish(c)
	if a := searches(t, pub, nil); !a.Log.Narrowed || a.Log.Lines != 2 {
		t.Fatalf("another rule changed: log %+v", a.Log)
	}

	c.ConfigRules = slices.Clone(c.ConfigRules)
	i := slices.IndexFunc(c.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID == "attack" })
	c.ConfigRules[i].Expression = mustParse(`http.request.uri.path eq "/new"`)
	c.Global.Lists = nil
	publish(c)
	a := searches(t, pub, map[string]any{"config": c})
	if a.Log.Narrowed || a.Log.Lines != 9 || a.Counts["would_unblock"] != 2 {
		t.Fatalf("the rule changed: log %+v, counts %v", a.Log, a.Counts)
	}

	// Gone from the live policy, and back in the draft with another condition.
	gone := *c
	gone.ConfigRules = slices.Delete(slices.Clone(c.ConfigRules), i, i+1)
	publish(&gone)
	a = searches(t, pub, map[string]any{"config": c})
	if a.Log.Narrowed || a.Log.Lines != 9 || a.Counts["would_unblock"] != 2 {
		t.Fatalf("the rule came back: log %+v, counts %v", a.Log, a.Counts)
	}
}
