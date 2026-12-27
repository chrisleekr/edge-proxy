package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// LineCheck shows what a draft rule would have done with past requests, read
// back from their access lines. It is the live capture's check, but a line
// holds less than a request does, so more of its answers are "can't tell". It
// never runs in an edge that serves traffic.
type LineCheck struct {
	w captureWorker
	// rule is the tested rule, and typ its type in edge.matched_rules.
	rule, typ string
	// load compiles a stored policy version, or returns nil when it can't.
	load     func(int64) *snapshot.Compiled
	versions map[int64]*version
	// same keeps what compare found for each version: lines of two versions
	// come mixed while a canary runs.
	same  map[*version]map[int]int
	taken [numCaptureClasses]int
	res   LineResult
}

const (
	// maxLineVersions bounds the versions held compiled. Lines of further ones
	// are checked as if the rule had changed since.
	maxLineVersions = 20
	// maxLineRates is enough to know that edges logged at different rates.
	maxLineRates = 2
	// These bound the work on a line somebody pastes: each level is parsed
	// again, and its name is written before every name in it. Attribute names
	// have four parts.
	maxLine       = 64 << 10
	maxLineDepth  = 8
	maxLinePrefix = 256
)

var errLongLine = errors.New("longer than an access line")

// lineKeeps is how many of the first lines are kept of each class.
var lineKeeps = [numCaptureClasses]int{100, 100, 25, 25}

// LineResult is what a LineCheck found so far.
type LineResult struct {
	// Written counts the lines an edge writes whatever its sample rate: each is
	// one request. Sampled counts those of the allowed requests it logs only a
	// share of, so each stands for more. The two must not be added up as lines.
	Written, Sampled CaptureCounts
	// Rates are the sample rates on the lines, at most maxLineRates of them.
	Rates []float64
	// Early counts requests refused before any rule ran, NoQuery lines that had
	// a query and don't hold it, and Unusable what is no access line.
	Early, NoQuery, Unusable int64
	// Answered counts the lines whose request the upstream answered.
	Answered int64
	Examples []CaptureExample
}

// NewLineCheck checks rule of phase in a compiled draft, or returns why it
// can't.
func NewLineCheck(draft *snapshot.Compiled, phase expr.Phase, rule string, load func(int64) *snapshot.Compiled) (*LineCheck, string) {
	l := &LineCheck{load: load, versions: map[int64]*version{}, same: map[*version]map[int]int{nil: nil}}
	l.w.log = &accessLog{headers: logged(slices.Concat(browserHeaders[:], draft.Deployment.CDNHeaders)...)}
	l.rule, l.typ = rule, map[expr.Phase]string{expr.PhaseConfig: "access", expr.PhaseRateLimit: "rate_limit", expr.PhaseRequestHeaders: "headers"}[phase]
	return l, l.w.use(draft, phase, rule)
}

// Result is what the lines checked so far say.
func (l *LineCheck) Result() LineResult { return l.res }

// loggedLine is an access line, as emit writes it. What is absent there was
// absent from the request, unless a comment says otherwise.
type loggedLine struct {
	Time     time.Time `json:"time"`
	Method   string    `json:"http.request.method"`
	Host     string    `json:"server.address"`
	Path     string    `json:"url.path"`
	Status   float64   `json:"http.response.status_code"`
	Action   string    `json:"edge.action"`
	Upstream bool      `json:"edge.upstream_answered"`
	// A request with a query from an edge that did not log it yet has only the
	// names, or their number.
	Query        *string     `json:"url.query"`
	QueryDropped float64     `json:"edge.query_bytes_dropped"`
	QueryKeys    []string    `json:"edge.query_keys"`
	KeysDropped  float64     `json:"edge.query_keys_dropped"`
	Auth         string      `json:"edge.auth"`
	Allowlist    string      `json:"edge.allowlist"`
	Matched      []ruleEntry `json:"edge.matched_rules"`
	SampleRate   float64     `json:"edge.sample_rate"`
	Client       string      `json:"client.address"`
	UserAgent    string      `json:"user_agent.original"`
	ASN          *float64    `json:"client.as.number"`
	Country      string      `json:"client.geo.country_iso_code"`
	Continent    string      `json:"client.geo.continent_code"`
	JA4          string      `json:"tls.client.ja4"`
	JA3          string      `json:"tls.client.ja3"`
	Signals      []string    `json:"client.signals"`
	IPLists      []string    `json:"client.ip_lists"`
	Version      string      `json:"network.protocol.version"`
	Scheme       string      `json:"url.scheme"`
	// Absent also when no rule read the locale.
	Locale string  `json:"edge.locale"`
	Policy float64 `json:"edge.config_version"`

	// headers are the logged request headers, by canonical name.
	headers map[string]string
}

const headerAttr = "http.request.header."

// flatLine reads a line whose names a log store may have split at the dots.
// The text it returns has them whole again.
func flatLine(raw []byte) (text []byte, l *loggedLine, err error) {
	if len(raw) > maxLine {
		return nil, nil, errLongLine
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, nil, err
	}
	flat, split := map[string]json.RawMessage{}, false
	var add func(prefix string, m map[string]json.RawMessage, depth int)
	add = func(prefix string, m map[string]json.RawMessage, depth int) {
		for k, v := range m {
			if v[0] != '{' || depth == maxLineDepth || len(prefix)+len(k) > maxLinePrefix {
				flat[prefix+k] = v
				continue
			}
			split = true
			var in map[string]json.RawMessage
			_ = json.Unmarshal(v, &in) // valid: the whole text was
			add(prefix+k+".", in, depth+1)
		}
	}
	add("", top, 1)
	text = raw
	if split {
		text, _ = json.Marshal(flat) // only valid JSON
	}
	l = &loggedLine{headers: map[string]string{}}
	if err := json.Unmarshal(text, l); err != nil {
		return nil, nil, err
	}
	for k, v := range flat {
		var s string
		if name, ok := strings.CutPrefix(k, headerAttr); ok && json.Unmarshal(v, &s) == nil {
			l.headers[http.CanonicalHeaderKey(name)] = s
		}
	}
	return text, l, nil
}

// Check checks one line. at is when the log store got it, for a line without a
// time of its own.
func (l *LineCheck) Check(raw []byte, at time.Time) {
	text, in, err := flatLine(raw)
	if err != nil {
		l.res.Unusable++
		return
	}
	if in.Time.IsZero() {
		in.Time = at
	}
	ip, ipErr := netip.ParseAddr(in.Client)
	refused := in.Action != "allow"
	why := slices.Index(reasonNames[:], in.Action)
	if refused && why < 0 || in.Time.IsZero() || in.Method == "" || in.Client != "" && ipErr != nil {
		l.res.Unusable++
		return
	}
	if in.Upstream {
		l.res.Answered++
	}
	// The edge picks the policy version right before the rules run.
	if in.Policy < 1 || in.Action == reasonNames[reasonPanic] {
		l.res.Early++
		return
	}
	if in.Query == nil && !in.wholeQuery() {
		l.res.NoQuery++
	}
	counts := &l.res.Written
	if !refused && in.SampleRate > 0 && in.SampleRate < 1 {
		counts = &l.res.Sampled
		if len(l.res.Rates) < maxLineRates && !slices.Contains(l.res.Rates, in.SampleRate) {
			l.res.Rates = append(l.res.Rates, in.SampleRate)
		}
	}
	q := l.request(in, ip)
	if refused {
		q.refused, q.reason = true, reason(why)
	}
	w := &l.w
	w.counts = *counts
	ex, class, match := w.check(q)
	if l.taken[class] < lineKeeps[class] {
		w.describe(&ex, q, match)
		var line bytes.Buffer
		_ = json.Compact(&line, text) // valid: it was read above
		ex.Line = visibleJSON(line.Bytes())
		if b, _ := json.Marshal(ex); len(b) > MaxCaptureExample {
			w.counts.TooLong++
		} else {
			l.taken[class]++
			l.res.Examples = append(l.res.Examples, ex)
		}
	}
	*counts = w.counts
}

// policy is the compiled version a line was decided by, nil when it is not
// known here.
func (l *LineCheck) policy(n int64) *version {
	v, ok := l.versions[n]
	if !ok && len(l.versions) < maxLineVersions {
		if c := l.load(n); c != nil {
			v = &version{c: c}
		}
		l.versions[n] = v
	}
	return v
}

// request is the request a line describes, as the draft's rules read it.
func (l *LineCheck) request(in *loggedLine, ip netip.Addr) *captureRequest {
	w := &l.w
	j := captureJob{
		at:     in.Time,
		rec:    accessRecord{method: in.Method, host: in.Host, path: in.Path, status: int(in.Status), auth: in.Auth, upstream: in.Upstream},
		client: client{ip: ip, country: in.Country, continent: in.Continent, version: expr.HTTPVersion(in.Version), ja4: in.JA4, ja3: in.JA3, ssl: in.Scheme == "https", hasSSL: in.Scheme != ""},
		header: http.Header{}, url: &url.URL{Path: in.Path},
		trusted: in.Allowlist != "",
	}
	if in.ASN != nil {
		j.client.asn, j.client.hasASN = int64(*in.ASN), true
	}
	if in.Query != nil {
		j.rec.query, j.url.RawQuery = *in.Query, *in.Query
	}
	for k, v := range in.headers {
		j.header[k] = []string{v}
	}
	if in.UserAgent != "" {
		j.header["User-Agent"] = []string{in.UserAgent}
	}
	ver := l.policy(int64(in.Policy))
	access := map[string]bool{}
	for _, m := range in.Matched {
		j.hit = j.hit || m.Type == l.typ && m.Rule == l.rule
		if m.Type == "access" {
			access[m.Rule] = true
			j.trusted = j.trusted || m.Result == "allowed"
		}
	}
	if j.hit && ver != nil && !hasRule(ver.c.Config, w.phase, l.rule) {
		ver = nil // the number is of another deployment's policy
	}
	if ver != nil {
		for i, r := range ver.c.Config.ConfigRules {
			if access[r.ID] {
				j.rec.matched = append(j.rec.matched, i)
			}
		}
	}
	j.rec.ver = ver
	if same, ok := l.same[ver]; ok {
		w.ver, w.same = ver, same
	} else {
		w.compare(ver)
		l.same[ver] = w.same
	}

	q := w.request(j)
	f := &q.st.fields
	f.locale, f.localeSet = in.Locale, true
	f.ipLists = in.IPLists
	bits, known := signalBitsOf(in.Signals)
	f.signals = bits
	f.parsed |= parsedIPLists | parsedSignals
	// Signals were found with the floor and the trusted headers of then.
	known = known && ver != nil && ver.c.CDN == w.draft.c.CDN && browserFloor(ver.c) == browserFloor(w.draft.c)
	q.readable = func(c *expr.Condition) bool { return in.holds(c, f, known) }
	q.known = in.shows
	return q
}

// signalBitsOf is signalLists the other way. It fails on a name this version
// doesn't know.
func signalBitsOf(names []string) (bits uint16, ok bool) {
	for _, n := range names {
		i := slices.IndexFunc(expr.Signals, func(d expr.SignalDef) bool { return d.Name == n })
		if i < 0 {
			return 0, false
		}
		bits |= 1 << i
	}
	return bits, true
}

// wholeQuery reports whether the line holds the request's query as it was, or
// shows that there was none.
func (in *loggedLine) wholeQuery() bool {
	if in.Query == nil {
		return len(in.QueryKeys) == 0 && in.KeysDropped == 0
	}
	return in.QueryDropped == 0 && unchanged(*in.Query)
}

// unchanged reports whether the log kept every byte of a text: JSON has no
// place for one that is not UTF-8.
func unchanged(s string) bool { return !strings.ContainsRune(s, utf8.RuneError) }

// uncut also reports whether a text is shorter than where the log cuts it. The
// cut leaves no mark, and moves back to the start of a character.
func uncut(s string, limit int) bool { return len(s) <= limit-utf8.UTFMax && unchanged(s) }

// holds reports whether the line holds what c compares, so the answer is the
// one the edge would have given. A field that is not here can't be told, so a
// new one starts that way.
func (in *loggedLine) holds(c *expr.Condition, f *fields, signals bool) bool {
	switch c.Field.Name {
	case "ip.src", "ip.src.country", "ip.src.asnum", "http.request.method", "http.request.version", "ssl", "tls.client.ja4", "tls.client.ja3", expr.IPListsField, expr.DenylistedField:
		return true
	case "http.request.uri.path":
		return unchanged(in.Path)
	case "http.host":
		return unchanged(in.Host)
	case "ip.src.continent":
		return unchanged(in.Continent)
	case "http.request.uri.query", expr.QueryDecodedField, "http.request.uri.args":
		return in.wholeQuery()
	case "http.user_agent":
		return uncut(in.UserAgent, maxUserAgent)
	case expr.SignalsField:
		return signals
	case "edge.locale":
		return in.Locale != ""
	case "http.request.jwt.claims":
		return in.Auth == authNames[authMissing]
	case "http.request.headers":
		return in.holdsHeader(c, f)
	}
	return false
}

func (in *loggedLine) holdsHeader(c *expr.Condition, f *fields) bool {
	key := http.CanonicalHeaderKey(c.Node.Key)
	limit := maxHeaderValue
	switch key {
	case "User-Agent":
		limit = maxUserAgent
	case "Referer":
		return false // only its origin and path are logged
	}
	if v, ok := f.r.Header[key]; ok {
		return uncut(v[0], limit)
	}
	if key != "User-Agent" && !slices.Contains(browserHeaders[:], key) {
		return false // not logged at all, or not by that edge
	}
	// An empty header is not logged either, so both must give one answer.
	none := c.Holds(f)
	f.r.Header[key] = []string{""}
	empty := c.Holds(f)
	delete(f.r.Header, key)
	return none == empty
}

// shows reports whether the line shows if the request had a part of a
// rate-limit key.
func (in *loggedLine) shows(p ratelimit.Part) bool {
	switch p.Kind {
	case ratelimit.PartBodyJSON, ratelimit.PartBodyForm, ratelimit.PartCookie:
		return false
	case ratelimit.PartClaim:
		return in.Auth == authNames[authMissing]
	case ratelimit.PartQuery:
		return in.wholeQuery()
	case ratelimit.PartLocale:
		return in.Locale != ""
	case ratelimit.PartHeader:
		_, ok := in.headers[p.Name]
		return ok || p.Name == "User-Agent" && in.UserAgent != ""
	}
	return true
}

// LineRate is the sample rate on a line, 0 when it has none.
func LineRate(raw []byte) float64 {
	if _, l, err := flatLine(raw); err == nil && l.SampleRate < 1 {
		return max(l.SampleRate, 0)
	}
	return 0
}
