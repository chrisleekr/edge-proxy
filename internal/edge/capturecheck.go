package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// captureClass is the group an example is shown in. Each has its own places in
// a second, or a flood that is refused anyway would take them all.
type captureClass int

const (
	captureChange captureClass = iota
	captureMatch
	captureNoMatch
	captureUnknown
	numCaptureClasses
)

var (
	captureClassNames = [numCaptureClasses]string{"change", "match", "no_match", "unknown"}
	capturePlaces     = [numCaptureClasses]int{3, 2, 1, 1}
)

// CaptureExample is one request and what the draft says about it.
type CaptureExample struct {
	At    int64  `json:"at"`    // Unix ms
	Class string `json:"class"` // change, match, no_match or unknown
	// Change is what the draft would do differently: block, unblock or unmatch.
	Change string `json:"change,omitempty"`
	// By is the rule of the draft whose block would refuse the request.
	By string `json:"by,omitempty"`
	// Live is set when the result is what the live policy found.
	Live bool `json:"live,omitempty"`
	// OtherHost is set when the rule does not run on the request's host.
	OtherHost bool         `json:"other_host,omitempty"`
	Why       []CaptureWhy `json:"why,omitempty"`
	// Key is what a rate-limit rule would count the request by.
	Key []CaptureKey `json:"key,omitempty"`
	// Notes say why a match would have no effect: earlier (refused before the
	// rule runs), trusted, expired, status, or missing_skip, missing_ip and
	// missing_reject for a request without the value the rule counts by.
	Notes      []string `json:"notes,omitempty"`
	ReplacedBy string   `json:"replaced_by,omitempty"`
	// Line is the access line, written by the access log's own code.
	Line json.RawMessage `json:"line"`
}

// CaptureWhy is one condition that decided, by its place in the rule.
type CaptureWhy struct {
	Condition int    `json:"condition"`
	Says      string `json:"says"` // yes, no or unknown
	// Pattern is the list entry or pattern that was met.
	Pattern string `json:"pattern,omitempty"`
	// Hidden is set when the value the condition read is not shown, because the
	// access line does not hold it either.
	Hidden bool         `json:"hidden,omitempty"`
	Text   *CaptureText `json:"text,omitempty"`
}

// CaptureText is the value a condition read, cut in three so a page can mark
// the matched part without counting bytes. Characters that don't show, or that
// change the direction of text, are written as escapes.
type CaptureText struct {
	// Attr is the access line's attribute that holds the value.
	Attr string `json:"attr"`
	// Same is set when the value is the attribute's own text, so the marked
	// part is at the same place there.
	Same   bool   `json:"same,omitempty"`
	Before string `json:"before"`
	Match  string `json:"match,omitempty"`
	After  string `json:"after,omitempty"`
	// Skipped and Dropped are the bytes left out before and after.
	Skipped int `json:"skipped,omitempty"`
	Dropped int `json:"dropped,omitempty"`
}

// CaptureKey is one part of a rate-limit key. Value is "" with neither flag
// set when the part is a secret or a client's own value: it is named only.
type CaptureKey struct {
	Part    string `json:"part"`
	Value   string `json:"value,omitempty"`
	Missing bool   `json:"missing,omitempty"`
	Unknown bool   `json:"unknown,omitempty"`
}

// captureWorker is what the worker needs to check a request, and what it found.
type captureWorker struct {
	problem string
	draft   *version
	cfg     *snapshot.Config
	// rule is the tested rule and its place in its phase.
	phase expr.Phase
	rule  captureRule
	at    int
	// access holds the access rules that can block or allow, and the tested one.
	access map[int]captureRule
	// ver is the live version seen last, and same maps the draft's access rules
	// to the live rules with the same condition, whose result is reused.
	ver  *version
	same map[int]int

	line *bytes.Buffer
	log  *accessLog

	counts   CaptureCounts
	spent    time.Duration
	sent     [numCaptureClasses]int
	examples []CaptureExample
}

// captureRule is one draft rule ready to evaluate.
type captureRule struct {
	hosts []string
	node  expr.Node // its lists expanded, to compare with the live rule
	x     *expr.Explainer
}

func newCaptureRule(c *snapshot.Config, hosts []string, n expr.Node) captureRule {
	return captureRule{hosts: hosts, node: expr.Normalize(expr.Expand(n, c.Global.Lists)), x: expr.NewExplainer(n, c.Global.Lists)}
}

// explainRule is a variable so a test can make a check panic.
var explainRule = (*expr.Explainer).Eval

// prepare compiles the draft as a publish would, and returns why it can't.
func (c *capture) prepare(d CaptureDraft, dep snapshot.Deployment, alog *accessLog) string {
	dec := json.NewDecoder(bytes.NewReader(d.Config))
	dec.DisallowUnknownFields()
	var cfg snapshot.Config
	if err := dec.Decode(&cfg); err != nil {
		return "This edge can't read the draft: " + err.Error()
	}
	compiled, _, errs := snapshot.Compile(&cfg, dep)
	if errs != nil {
		return "This edge can't use the draft: " + errs[0].Path + " " + errs[0].Msg
	}
	w := &c.worker
	w.line = &bytes.Buffer{}
	w.log = &accessLog{log: slog.New(slog.NewJSONHandler(w.line, nil)), sample: alog.sample, headers: alog.headers}
	return w.use(compiled, d.Phase, d.Rule)
}

// use makes the worker check rule of phase in a compiled draft, or returns why
// it can't.
func (w *captureWorker) use(compiled *snapshot.Compiled, phase expr.Phase, rule string) string {
	w.cfg, w.phase = compiled.Config, phase
	w.draft = &version{c: compiled, rules: ratelimit.Compile(w.cfg.RateLimitRules)}
	w.access, w.at = map[int]captureRule{}, -1
	for i, r := range w.cfg.ConfigRules {
		if r.Settings.Block != nil || r.Settings.Allow {
			w.access[i] = newCaptureRule(w.cfg, r.Hosts, r.Expression)
		}
		if phase == expr.PhaseConfig && r.ID == rule {
			w.at, w.rule = i, newCaptureRule(w.cfg, r.Hosts, r.Expression)
			w.access[i] = w.rule
		}
	}
	for i, r := range w.cfg.RateLimitRules {
		if phase == expr.PhaseRateLimit && r.ID == rule {
			w.at, w.rule = i, newCaptureRule(w.cfg, r.Hosts, r.Expression)
		}
	}
	for i, r := range w.cfg.RequestHeaderRules {
		if phase == expr.PhaseRequestHeaders && r.ID == rule {
			w.at, w.rule = i, newCaptureRule(w.cfg, r.Hosts, r.Expression)
		}
	}
	if w.at < 0 {
		return fmt.Sprintf("The draft has no rule %q.", rule)
	}
	return ""
}

// captureRequest is one job as the draft's rules read it.
type captureRequest struct {
	captureJob
	st reqState
	// readable reports whether a condition can be read, and known whether a
	// part of a rate-limit key is there to see.
	readable func(*expr.Condition) bool
	known    func(ratelimit.Part) bool
}

func (w *captureWorker) request(j captureJob) *captureRequest {
	q := &captureRequest{captureJob: j}
	q.client.cdn = w.draft.c.CDN
	q.st.client = q.client
	q.st.fields = newFields(&http.Request{Method: j.rec.method, Host: j.rec.host, URL: j.url, Header: j.header}, &q.st.client, j.rec.path)
	f := &q.st.fields
	f.claims, f.loc, f.bots, f.lists, f.floor = j.claims, j.loc, j.bots, j.lists, browserFloor(w.draft.c)
	// Without a token there are no claims; a token nobody checked can't be read.
	claims := j.rec.auth == authNames[authVerified] || j.rec.auth == authNames[authCached] || j.rec.auth == authNames[authMissing]
	q.readable = func(c *expr.Condition) bool {
		switch c.Field.Source {
		case expr.SourceBody:
			return false
		case expr.SourceJWT:
			return claims
		case expr.SourceLocale:
			return j.loc != nil
		}
		return true
	}
	q.known = func(p ratelimit.Part) bool {
		return p.Kind != ratelimit.PartBodyJSON && p.Kind != ratelimit.PartBodyForm && (p.Kind != ratelimit.PartClaim || claims)
	}
	return q
}

func yes(b bool) expr.Truth {
	if b {
		return expr.Yes
	}
	return expr.No
}

func (r captureRule) onHost(host string) bool {
	return len(r.hosts) == 0 || slices.Contains(r.hosts, host)
}

func (r captureRule) eval(q *captureRequest) expr.Truth {
	if !r.onHost(q.st.fields.host) {
		return expr.No
	}
	return explainRule(r.x, &q.st.fields, q.readable)
}

// compare finds the draft's access rules whose condition is also live, once for
// each version: the live result is exact, also for a rule that reads the body.
func (w *captureWorker) compare(ver *version) {
	if w.ver == ver {
		return
	}
	w.ver, w.same = ver, map[int]int{}
	for i, d := range w.access {
		for k, l := range ver.c.Config.ConfigRules {
			if l.ID == w.cfg.ConfigRules[i].ID && w.sameCondition(d, ver, l.Hosts, l.Expression) {
				w.same[i] = k
			}
		}
	}
}

func (w *captureWorker) sameCondition(d captureRule, ver *version, hosts []string, n expr.Node) bool {
	if !slices.Equal(d.hosts, hosts) || !reflect.DeepEqual(d.node, expr.Normalize(expr.Expand(n, ver.c.Config.Global.Lists))) {
		return false
	}
	// Signals also depend on the browser floor and the trusted CDN headers.
	signals := slices.ContainsFunc(d.x.Conditions(), func(c *expr.Condition) bool { return c.Field.Name == expr.SignalsField })
	return !signals || ver.c.CDN == w.draft.c.CDN && browserFloor(ver.c) == browserFloor(w.draft.c)
}

// accessRule is what the draft's access rule i says, and whether that is the
// live policy's own result.
func (w *captureWorker) accessRule(q *captureRequest, i int) (t expr.Truth, live bool) {
	if k, ok := w.same[i]; ok {
		return yes(slices.Contains(q.rec.matched, k)), true
	}
	return w.access[i].eval(q), false
}

// tested is what the tested rule says.
func (w *captureWorker) tested(q *captureRequest) (t expr.Truth, live bool) {
	if w.phase == expr.PhaseConfig {
		return w.accessRule(q, w.at)
	}
	// A match by an unchanged rule is certain. The other way it is not: a
	// request can be refused, or the rule passed over, before it is checked.
	if q.hit && q.rec.ver != nil {
		cfg := q.rec.ver.c.Config
		if w.phase == expr.PhaseRateLimit {
			i := slices.IndexFunc(cfg.RateLimitRules, func(r snapshot.RateLimitRule) bool { return r.ID == w.cfg.RateLimitRules[w.at].ID })
			live = w.sameCondition(w.rule, q.rec.ver, cfg.RateLimitRules[i].Hosts, cfg.RateLimitRules[i].Expression)
		} else {
			i := slices.IndexFunc(cfg.RequestHeaderRules, func(r snapshot.HeaderRule) bool { return r.ID == w.cfg.RequestHeaderRules[w.at].ID })
			live = w.sameCondition(w.rule, q.rec.ver, cfg.RequestHeaderRules[i].Hosts, cfg.RequestHeaderRules[i].Expression)
		}
		if live {
			return expr.Yes, true
		}
	}
	return w.rule.eval(q), false
}

// decide is what the draft's access rules do with a request: whether they block, by which
// rule, and whether they trust the client. As in resolve, the last matching
// rule that sets block wins and a trusted client is never blocked.
func (w *captureWorker) decide(q *captureRequest) (t expr.Truth, by string, trusted expr.Truth) {
	trusted = yes(w.draft.c.AllowedClient(q.client.ip) != "")
	for i, r := range w.cfg.ConfigRules {
		if r.Settings.Block == nil && !r.Settings.Allow {
			continue
		}
		says, _ := w.accessRule(q, i)
		if says == expr.No {
			continue
		}
		if r.Settings.Allow && trusted != expr.Yes {
			trusted = says
		}
		if r.Settings.Block == nil {
			continue
		}
		would := yes(*r.Settings.Block == "block")
		switch {
		case says == expr.Yes:
			t, by = would, r.ID
		case would != t:
			t = expr.Unknown
		}
	}
	switch {
	case t == expr.No || trusted == expr.Yes || w.cfg.KillSwitch.Block:
		return expr.No, "", trusted
	case trusted == expr.Unknown:
		t = expr.Unknown
	}
	return t, by, trusted
}

// limited reports a refusal by a rate-limit rule.
func (j *captureJob) limited() bool {
	return j.refused && (j.reason == reasonRateLimited || j.reason == reasonRateLimitKey || j.reason == reasonRateLimitUnavailable)
}

// early reports a refusal before the rate-limit rules ran, or an answer to a
// CORS preflight, which the edge gives itself before them.
func (j *captureJob) early() bool {
	if !j.refused {
		return !j.rec.upstream
	}
	return j.reason == reasonBlocked || j.reason == reasonBanned || j.reason == reasonBackstop || j.reason == reasonAuth
}

// policyRefused reports a refusal by the policy or for the request's body, not
// by the upstream or a client that went away.
func (j *captureJob) policyRefused() bool {
	return j.refused && (j.early() || j.limited() || j.reason == reasonPayloadTooLarge || j.reason == reasonBodyTimeout || j.reason == reasonBodyInvalid)
}

// trustLifts reports a refusal that a trusted client is spared, besides a
// block: a ban, a rate limit and a missing token.
func (j *captureJob) trustLifts() bool {
	return j.limited() || j.refused && (j.reason == reasonBanned || j.reason == reasonAuth && j.rec.auth == authNames[authMissing])
}

// outcome compares what the draft's access rules would do with what happened.
func (w *captureWorker) outcome(q *captureRequest, ex *CaptureExample) {
	n := &w.counts
	would, by, trusted := w.decide(q)
	switch {
	case would == expr.Yes && q.policyRefused():
		n.Refused++
		ex.By = by
	case would == expr.Yes:
		n.WouldBlock++
		ex.Change, ex.By = "block", by
	case would == expr.Unknown, trusted == expr.Unknown && q.trustLifts(),
		// Bans and rate limits did not run for a client trusted until now.
		q.trusted && trusted != expr.Yes && !q.policyRefused():
		n.Untold++
		ex.Notes = append(ex.Notes, "untold")
	case q.refused && q.reason == reasonBlocked, trusted == expr.Yes && q.trustLifts():
		n.WouldUnblock++
		ex.Change = "unblock"
	case q.policyRefused():
		n.Refused++
	default:
		n.Through++
	}
}

// check runs the draft on one request, and keeps an example while its group
// has a place left in this second.
func (c *capture) check(j captureJob) {
	w := &c.worker
	w.compare(j.rec.ver)
	q := w.request(j)
	ex, class, match := w.check(q)
	if w.sent[class] == capturePlaces[class] {
		return
	}
	w.sent[class]++
	w.describe(&ex, q, match)
	w.keep(ex, j.rec)
}

// check runs the draft on one request and counts the result. describe adds what
// only a request that is shown needs.
func (w *captureWorker) check(q *captureRequest) (CaptureExample, captureClass, expr.Truth) {
	n := &w.counts
	n.Checked++
	if q.hit {
		n.LiveChecked++
	}
	start := time.Now()
	match, live := w.tested(q)
	if !live {
		n.RuleNanos += time.Since(start).Nanoseconds()
		n.RuleRuns++
	}
	ex := CaptureExample{At: q.at.UnixMilli(), Live: live}
	class := captureNoMatch
	switch match {
	case expr.Yes:
		n.Matched++
		class = captureMatch
	case expr.Unknown:
		n.Unknown++
		class = captureUnknown
	default:
		n.Unmatched++
	}
	if match == expr.No && q.hit {
		n.Unmatch++
		ex.Change = "unmatch"
	}
	if w.phase == expr.PhaseConfig && (match == expr.Yes || q.hit) {
		w.outcome(q, &ex)
	}
	if ex.Change != "" {
		class = captureChange
	}
	ex.Class = captureClassNames[class]
	return ex, class, match
}

func (w *captureWorker) describe(ex *CaptureExample, q *captureRequest, match expr.Truth) {
	if match == expr.Yes {
		w.effect(ex, q)
	}
	w.explain(ex, q)
}

// keep adds the access line and queues the example, or counts it as too long.
func (w *captureWorker) keep(ex CaptureExample, rec accessRecord) {
	w.line.Reset()
	w.log.emit(rec, nil, nil)
	ex.Line = visibleJSON(bytes.TrimSpace(w.line.Bytes()))
	b, _ := json.Marshal(ex) // only marshalable fields, and a line of valid JSON
	if len(b) > MaxCaptureExample {
		w.counts.TooLong++
		return
	}
	w.examples = append(w.examples, ex)
}

// effect says what keeps a matching rate-limit or header rule from acting, and
// what a rate-limit rule counts by.
func (w *captureWorker) effect(ex *CaptureExample, q *captureRequest) {
	if w.phase == expr.PhaseConfig {
		return
	}
	note := func(on bool, s string) {
		if on {
			ex.Notes = append(ex.Notes, s)
		}
	}
	note(q.early() || w.phase == expr.PhaseRequestHeaders && (q.limited() || q.noHeaders), "earlier")
	if w.phase == expr.PhaseRequestHeaders {
		return
	}
	r := &w.draft.rules[w.at]
	note(q.trusted, "trusted")
	note(r.ExpiresAt <= q.at.UnixMilli(), "expired")
	note(r.Count && !w.draft.c.Counts[w.at].Has(q.rec.status), "status")
	for _, i := range r.ReplacedBy {
		o := w.cfg.RateLimitRules[i]
		if _, missing := w.key(q, i); newCaptureRule(w.cfg, o.Hosts, o.Expression).eval(q) == expr.Yes && (!missing || w.draft.rules[i].OnMissingKey != ratelimit.MissingSkip) {
			ex.ReplacedBy = o.ID
		}
	}
	var missing bool
	if ex.Key, missing = w.key(q, w.at); missing {
		note(true, map[ratelimit.OnMissing]string{ratelimit.MissingSkip: "missing_skip", ratelimit.MissingFallbackIP: "missing_ip", ratelimit.MissingReject: "missing_reject"}[r.OnMissingKey])
	}
}

// key lists what rate-limit rule i counts by. A value the access line shows is
// shown; a header, cookie, argument, claim or body value is only named.
func (w *captureWorker) key(q *captureRequest, i int) (parts []CaptureKey, missing bool) {
	for k, part := range w.draft.rules[i].Parts {
		p := CaptureKey{Part: w.cfg.RateLimitRules[i].Key[k], Unknown: !q.known(part)}
		if p.Unknown {
			parts = append(parts, p)
			continue
		}
		switch part.Kind {
		case ratelimit.PartIP:
			p.Value = displayIP(q.client.ip)
		case ratelimit.PartASNum:
			p.Value, p.Missing = strconv.FormatInt(q.client.asn, 10), !q.client.hasASN
		case ratelimit.PartConstant:
		case ratelimit.PartHeader, ratelimit.PartCookie, ratelimit.PartQuery, ratelimit.PartClaim:
			_, ok := q.st.partValue(part)
			p.Missing = !ok
		default:
			v, ok := q.st.partValue(part)
			p.Value, p.Missing = v, !ok
		}
		if p.Missing {
			p.Value, missing = "", true
		}
		parts = append(parts, p)
	}
	return parts, missing
}

// explain names the conditions that decided and shows what they read.
func (w *captureWorker) explain(ex *CaptureExample, q *captureRequest) {
	if !w.rule.onHost(q.st.fields.host) {
		ex.OtherHost = true
		return
	}
	says := [...]string{expr.No: "no", expr.Yes: "yes", expr.Unknown: "unknown"}
	_, why := w.rule.x.Explain(&q.st.fields, q.readable)
	shown := map[string]bool{}
	for _, d := range why {
		y := CaptureWhy{Condition: d.Index, Says: says[d.Truth]}
		if d.Truth != expr.Unknown {
			w.show(&y, d.Condition, q, shown)
		}
		ex.Why = append(ex.Why, y)
	}
}

// show adds what the condition read, with the part that met it marked. Each
// value is shown once: the conditions of a rule often read the same one.
func (w *captureWorker) show(y *CaptureWhy, c *expr.Condition, q *captureRequest, shown map[string]bool) {
	found, ok := c.Find(&q.st.fields)
	y.Pattern = visible(cut(found.Pattern, maxHeaderValue))
	attr := w.attr(c)
	if attr == "" {
		y.Hidden = true
		return
	}
	if !ok {
		found.Value = c.First(&q.st.fields)
	}
	id := c.Field.Name + "\x00" + c.Node.Key
	if found.Value == "" || shown[id] {
		return
	}
	shown[id] = true
	y.Text = captureText(found, limitOf(attr))
	y.Text.Attr = attr
	switch attr {
	case "url.query":
		y.Text.Same = found.Value == q.rec.query
	case "network.protocol.version":
		y.Text.Same = otelHTTPVersion(found.Value) == found.Value
	default:
		y.Text.Same = true
	}
}

// limitOf is where the access log cuts an attribute the client writes.
func limitOf(attr string) int {
	switch {
	case attr == "user_agent.original":
		return maxUserAgent
	case strings.HasPrefix(attr, "http.request.header."):
		return maxHeaderValue
	}
	return maxQuery
}

// attrOf is the access line's attribute that holds a field. A field that is not
// here is never shown, so a new one starts hidden.
var attrOf = map[string]string{
	"http.request.full_uri": "url.query", "http.request.uri": "url.query", "http.request.uri.query": "url.query",
	"http.request.uri.args": "url.query", expr.QueryDecodedField: "url.query", "http.request.uri.path": "url.path",
	"http.host": "server.address", "http.request.method": "http.request.method", "http.user_agent": "user_agent.original",
	"ip.src": "client.address", "ip.src.country": "client.geo.country_iso_code", "ip.src.continent": "client.geo.continent_code",
	"ip.src.asnum": "client.as.number", "http.request.version": "network.protocol.version", "ssl": "url.scheme",
	"tls.client.ja4": "tls.client.ja4", "tls.client.ja3": "tls.client.ja3", expr.SignalsField: "client.signals",
	expr.IPListsField: "client.ip_lists", expr.DenylistedField: "client.ip_lists", "edge.locale": "edge.locale",
}

func (w *captureWorker) attr(c *expr.Condition) string {
	if c.Field.Name != "http.request.headers" {
		return attrOf[c.Field.Name]
	}
	key := http.CanonicalHeaderKey(c.Node.Key)
	if key == "User-Agent" {
		return "user_agent.original"
	}
	for _, h := range w.log.headers {
		if h.key == key {
			return h.attr
		}
	}
	return ""
}

// captureAround is how much is shown around a match past the logged length.
const captureAround = 256

// captureText cuts a value at limit, as the access line does, and moves on to
// the match when that lies past the cut.
func captureText(f expr.Found, limit int) *CaptureText {
	v, start, end := f.Value, 0, min(len(f.Value), limit)
	if f.To > limit {
		start = max(f.From-captureAround, 0)
		end = min(f.To+captureAround, start+captureAround+limit, len(v))
	}
	for start > 0 && !utf8.RuneStart(v[start]) {
		start--
	}
	end = start + len(cut(v[start:], end-start))
	from, to := min(f.From, end), min(f.To, end)
	return &CaptureText{Before: visible(v[start:from]), Match: visible(v[from:to]), After: visible(v[to:end]), Skipped: start, Dropped: len(v) - end}
}

// visible writes characters that don't show, or that reorder the text around
// them, as escapes: a client picks these values.
func visible(s string) string {
	clean := func(r rune) bool { return r != utf8.RuneError && unicode.IsPrint(r) }
	if strings.IndexFunc(s, func(r rune) bool { return !clean(r) }) < 0 {
		return s
	}
	var b strings.Builder
	for i, w := 0, 0; i < len(s); i += w {
		var r rune
		r, w = utf8.DecodeRuneInString(s[i:])
		if clean(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteToASCII(s[i : i+w])
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

// visibleJSON is visible for a JSON text without space between its tokens. Its
// value stays the same: only strings hold such characters then, and JSON has an
// escape for each.
func visibleJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, r := range string(b) {
		if unicode.IsPrint(r) {
			out = utf8.AppendRune(out, r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			out = fmt.Appendf(out, `\u%04x`, u)
		}
	}
	return out
}
