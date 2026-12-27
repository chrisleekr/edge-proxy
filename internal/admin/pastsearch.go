package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// Bounds of one search of past requests in Datadog.
const (
	pastPages     = 5
	pastPageLines = 1000
	pastMaxPage   = 8 << 20 // bytes of a page's answer
	pastMaxHours  = 7 * 24
	// pastSettles is how old a request is before it is searched for: lines and
	// the edges' counts both arrive late.
	pastSettles       = 3 * time.Minute
	pastSearchTimeout = 30 * time.Second
	// maxNarrowValues bounds the search text a rule adds.
	maxNarrowValues = 50
)

// What the log is worth as a base for counts, by comparing the requests the
// upstream answered in the log and in the edges' own exact counts.
const (
	logComplete   = "complete"
	logTooFew     = "too_few"    // sampled, and too few to tell
	logIncomplete = "incomplete" // some are missing
	logNoAllowed  = "no_allowed" // nearly all are missing
	logTooMany    = "too_many"   // more than the edges counted
	logMixed      = "mixed"      // edges logged at different rates
	logUnchecked  = "unchecked"  // nothing to compare
)

// pastLog says what was searched, and what the answer is worth.
type pastLog struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Oldest is how far back the search got, when there are more lines: a
	// search up to it reads on. It is Datadog's time of a log, which orders the
	// search. A line's own time is earlier, by hours when it was shipped late.
	Oldest *time.Time `json:"oldest,omitempty"`
	Lines  int64      `json:"lines"`
	// Narrowed is set when lines the rule can't match were left out, and Could
	// is how many lines were left, when more than were read and it is known.
	Narrowed bool  `json:"narrowed"`
	Could    int64 `json:"could,omitempty"`
	// Problem is why reading stopped early, in words. Partial is set when
	// Datadog said that an answer is not whole.
	Problem string `json:"problem,omitempty"`
	Partial bool   `json:"partial"`

	Check string `json:"check"`
	// Logged is how many answered requests the log stands for, and Counted how
	// many the edges counted.
	Logged  figure `json:"logged"`
	Counted int64  `json:"counted"`
	// Sampled is set when lines stand for more than one request, and Rate is
	// the share of allowed requests logged, when there is one.
	Sampled bool    `json:"sampled"`
	Rate    float64 `json:"rate,omitempty"`
	// Blocked is how many requests this rule blocked, in the log and as the
	// edges counted them. Absent when that could not be compared.
	Blocked *[2]int64 `json:"blocked,omitempty"`
}

// figure is a number of requests worked out from lines: the lines, the number
// they stand for, and the range it is in.
type figure struct {
	Lines int64 `json:"lines"`
	About int64 `json:"about"`
	Low   int64 `json:"low"`
	High  int64 `json:"high"`
}

// estimate works out the requests behind lines that are always written and
// lines drawn at rate p. The range is where a count is 2 standard errors or
// less from what p would give; with no line drawn, High is the count that is
// missed 1 time in 20.
func estimate(written, sampled int64, p float64) figure {
	f := figure{Lines: written + sampled}
	if p <= 0 || p >= 1 {
		f.About, f.Low, f.High = f.Lines, f.Lines, f.Lines
		return f
	}
	w, s, q := float64(written), float64(sampled), 1-p
	mid, half := s+2*q, 2*math.Sqrt(s*q+q*q)
	f.About = int64(math.Round(w + s/p))
	f.Low = max(f.Lines, int64(math.Floor(w+(mid-half)/p)))
	f.High = int64(math.Ceil(w + (mid+half)/p))
	if sampled == 0 {
		f.High = written + int64(math.Ceil(math.Log(0.05)/math.Log(q)))
	}
	return f
}

// judgeLog compares the answered requests the log stands for with the exact
// count. A gap is one only above a tenth and above 3 standard errors: a
// sampled log is off by chance.
func judgeLog(written, sampled int64, p float64, exact int64) (string, figure) {
	f := estimate(written, sampled, p)
	if exact == 0 {
		return logUnchecked, f
	}
	tenth, gap, chance := float64(exact)/10, float64(f.About-exact), 0.0
	if p > 0 && p < 1 {
		chance = 3 * math.Sqrt(float64(max(exact-written, 0))*(1-p)/p)
	}
	switch limit := max(tenth, chance); {
	case gap > limit:
		return logTooMany, f
	case -gap > limit && f.About*20 < exact:
		return logNoAllowed, f
	case -gap > limit:
		return logIncomplete, f
	case chance > tenth:
		return logTooFew, f
	}
	return logComplete, f
}

// ddLogs is Datadog's answer to a log search:
// https://docs.datadoghq.com/api/latest/logs/search-logs-post.md
type ddLogs struct {
	Data []struct {
		Attributes struct {
			Timestamp  time.Time       `json:"timestamp"`
			Attributes json.RawMessage `json:"attributes"`
		} `json:"attributes"`
	} `json:"data"`
	Meta ddMeta `json:"meta"`
}

type ddMeta struct {
	Page struct {
		After string `json:"after"`
	} `json:"page"`
	Status   string            `json:"status"`
	Warnings []json.RawMessage `json:"warnings"`
}

// partial reports whether Datadog says the answer is not whole.
func (m ddMeta) partial() bool { return m.Status == "timeout" || len(m.Warnings) > 0 }

// ddFilter searches the searchable indexes only: other tiers are slow, and
// are billed by what is scanned.
func ddFilter(query string, from, to time.Time) map[string]any {
	return map[string]any{"query": query, "from": strconv.FormatInt(from.UnixMilli(), 10), "to": strconv.FormatInt(to.UnixMilli(), 10), "storage_tier": "indexes"}
}

func (s *Server) ddLogPage(ctx context.Context, query string, from, to time.Time, limit int, cursor string) (a ddLogs, err error) {
	page := map[string]any{"limit": limit}
	if cursor != "" {
		page["cursor"] = cursor
	}
	err = s.ddLogsPost(ctx, "/api/v2/logs/events/search", map[string]any{"filter": ddFilter(query, from, to), "sort": "-timestamp", "page": page}, &a)
	return a, err
}

// ddLogCount is how many logs a search finds:
// https://docs.datadoghq.com/api/latest/logs/aggregate-events.md
func (s *Server) ddLogCount(ctx context.Context, query string, from, to time.Time) (int64, error) {
	var a struct {
		Data struct {
			Buckets []struct {
				Computes map[string]float64 `json:"computes"`
			} `json:"buckets"`
		} `json:"data"`
		Meta ddMeta `json:"meta"`
	}
	if err := s.ddLogsPost(ctx, "/api/v2/logs/analytics/aggregate", map[string]any{"filter": ddFilter(query, from, to), "compute": []any{map[string]any{"aggregation": "count"}}}, &a); err != nil {
		return 0, err
	}
	if a.Meta.partial() {
		return 0, errors.New("datadog's count is not whole")
	}
	n := 0.0
	for _, b := range a.Data.Buckets {
		n += b.Computes["c0"]
	}
	return int64(n), nil
}

func (s *Server) ddLogsPost(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	b, err := s.datadog(ctx, http.MethodPost, path, body, pastMaxPage)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, out) != nil {
		return fail(http.StatusBadGateway, "datadog answered something other than logs")
	}
	return nil
}

// ddProblem words a failed search for the person who asked.
func ddProblem(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "Datadog took too long to answer."
	}
	if e, ok := errors.AsType[*connectorStatus](err); ok {
		switch e.status {
		case http.StatusTooManyRequests:
			if n, err := strconv.Atoi(e.header.Get("X-RateLimit-Reset")); err == nil && n > 0 {
				return fmt.Sprintf("Datadog's limit on searches is reached. Try again in %d seconds.", n)
			}
			return "Datadog's limit on searches is reached. Try again later."
		case http.StatusUnauthorized, http.StatusForbidden:
			return "Datadog refused the keys. The application key needs logs_read_data."
		case http.StatusBadRequest:
			return "Datadog refused the search. Check DATADOG_EDGE_LOGS_QUERY."
		}
		return fmt.Sprintf("Datadog answered with status %d.", e.status)
	}
	if p, ok := errors.AsType[*problem](err); ok {
		return "D" + strings.TrimPrefix(p.Detail, "d") + "."
	}
	return "Datadog's answer could not be read."
}

// hasQuery finds the lines of requests with a query string, also those that
// name its parameters only.
const hasQuery = "(@url.query:* OR @edge.query_keys:* OR @edge.query_keys_dropped:*)"

// narrow is the Datadog search every request rule matches is found by, or ""
// when it asks for nothing Datadog can compare as the edge does.
func narrow(c *snapshot.Config, phase expr.Phase, rule string) string {
	n, ok := ruleExpression(c, phase, rule)
	if !ok {
		return ""
	}
	var hosts []string
	for _, r := range c.ConfigRules {
		if phase == expr.PhaseConfig && r.ID == rule {
			hosts = r.Hosts
		}
	}
	for _, r := range c.RateLimitRules {
		if phase == expr.PhaseRateLimit && r.ID == rule {
			hosts = r.Hosts
		}
	}
	for _, r := range c.RequestHeaderRules {
		if phase == expr.PhaseRequestHeaders && r.ID == rule {
			hosts = r.Hosts
		}
	}
	all := required(expr.Normalize(expr.Expand(n, c.Global.Lists)))
	if q := anyOf("server.address", hosts); q != "" {
		all = append(all, q)
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), " AND ")
}

// narrowAttrs are the fields a line holds just as the rules read them.
var narrowAttrs = map[string]string{"http.host": "server.address", "http.request.method": "http.request.method", "ip.src.country": "client.geo.country_iso_code", "http.request.uri.path": "url.path"}

// required lists what each request n matches has.
func required(n expr.Node) []string {
	switch {
	case n.IsGroup() && n.Not:
		return nil
	case n.IsGroup() && n.Combinator == "or":
		// Of alternatives only one thing is looked for: that all read the query.
		if len(n.Rules) > 0 && !slices.ContainsFunc(n.Rules, func(c expr.Node) bool { return !slices.Contains(required(c), hasQuery) }) {
			return []string{hasQuery}
		}
		return nil
	case n.IsGroup():
		var out []string
		for _, c := range n.Rules {
			out = append(out, required(c)...)
		}
		return out
	}
	values := n.Value.List
	if !n.Value.IsList {
		values = []string{n.Value.One}
	}
	switch n.Field {
	case "http.request.uri.query", expr.QueryDecodedField, "http.request.uri.args":
		// An empty query has none of these, unless the text to find is empty too.
		if slices.Contains([]string{"eq", "in", "contains", "starts_with", "ends_with", "wildcard", "strict_wildcard"}, n.Operator) &&
			!slices.ContainsFunc(values, func(v string) bool { return strings.Trim(v, "*") == "" }) {
			return []string{hasQuery}
		}
		return nil
	}
	if attr := narrowAttrs[n.Field]; attr != "" && (n.Operator == "eq" || n.Operator == "in") {
		if q := anyOf(attr, values); q != "" {
			return []string{q}
		}
	}
	return nil
}

// anyOf finds the lines whose attribute is one of values, or is "" when
// Datadog's documentation does not say how to write one of them.
func anyOf(attr string, values []string) string {
	if len(values) == 0 || len(values) > maxNarrowValues {
		return ""
	}
	terms := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r == '"' || r == '\\' || r == 0x7f || r == 0xfffd }) {
			return ""
		}
		terms = append(terms, "@"+attr+`:"`+v+`"`)
	}
	return "(" + strings.Join(terms, " OR ") + ")"
}

// pastSearch is one search of past requests.
type pastSearch struct {
	phase expr.Phase
	rule  string
	check *edge.LineCheck
	// draft and live are the policies with the rule; live is nil when nothing
	// is published.
	draft, live *snapshot.Config
	log         pastLog
}

// readPast reads the newest lines of the range into the check. It returns an
// error only when nobody waits for the answer any more.
func (s *Server) readPast(ctx context.Context, p *pastSearch) error {
	l := &p.log
	query := "(" + s.cfg.Datadog.EdgeLogs + ")"
	// Also what the live rule matches: by the draft alone, a request it no
	// longer matches would be missing.
	narrowed, shapes := narrow(p.draft, p.phase, p.rule), int64(0)
	if p.live != nil && narrowed != "" {
		if _, ok := ruleExpression(p.live, p.phase, p.rule); ok {
			shapes = 1
			if q := narrow(p.live, p.phase, p.rule); q == "" {
				narrowed = ""
			} else if q != narrowed {
				narrowed = "(" + narrowed + ") OR (" + q + ")"
			}
		}
	}
	if narrowed != "" {
		if known, ok := s.ruleVersions(ctx, p, shapes); ok {
			// A line can arrive hours after its request, decided by a version
			// that no edge counted in the range. All of those are read.
			other := []string{"@edge.config_version:*"}
			for _, v := range known {
				other = append(other, fmt.Sprintf("-@edge.config_version:%d", v))
			}
			query += " AND ((" + narrowed + ") OR (" + strings.Join(other, " AND ") + "))"
			l.Narrowed = true
		}
	}
	// The counts below need some of the time.
	rctx, cancel := context.WithTimeout(ctx, s.pastTimeout*2/3)
	defer cancel()
	cursor, whole := "", false
	var reached time.Time
	for range pastPages {
		page, err := s.ddLogPage(rctx, query, l.From, l.To, pastPageLines, cursor)
		if gone := left(ctx); gone != nil {
			return gone
		}
		if err != nil {
			l.Problem = ddProblem(err)
			break
		}
		for _, d := range page.Data {
			p.check.Check(d.Attributes.Attributes, d.Attributes.Timestamp)
			reached = d.Attributes.Timestamp
		}
		l.Lines += int64(len(page.Data))
		l.Partial = l.Partial || page.Meta.partial()
		if cursor = page.Meta.Page.After; cursor == "" || len(page.Data) == 0 {
			whole = true
			break
		}
	}
	if whole {
		return nil
	}
	if l.Problem == "" {
		if n, err := s.ddLogCount(ctx, query, l.From, l.To); err == nil {
			if n <= l.Lines {
				return nil
			}
			l.Could = n
		}
	}
	if !reached.IsZero() {
		// Others of the same millisecond may not have been read. Two searches
		// may both show a line, and never leave one out.
		reached = reached.Add(time.Millisecond)
		l.Oldest = &reached
	}
	return left(ctx)
}

// ruleLists names the rules of a phase in a stored policy.
var ruleLists = map[expr.Phase]string{expr.PhaseConfig: "config_rules", expr.PhaseRateLimit: "rate_limit_rules", expr.PhaseRequestHeaders: "request_header_rules"}

// ruleVersions lists the live version and those that decided requests in the
// range, if they have the rule in want different forms: 1 when all have the live
// one, 0 when none has the rule. If not, or if that can't be told, the search is
// not narrowed: a request only an older version matched would be missing
// without a word. The edges' counts name the versions, also a canary and what
// an edge that lagged behind ran.
func (s *Server) ruleVersions(ctx context.Context, p *pastSearch, want int64) (known []int64, ok bool) {
	err := s.pastCount(ctx, &known, `SELECT array_agg(DISTINCT v.version)
		FROM config_versions v LEFT JOIN LATERAL jsonb_path_query(v.config->$3::text, '$[*] ? (@.id == $id)', jsonb_build_object('id', $4::text)) AS r(rule) ON true
		WHERE v.status = 'active' OR v.version IN (SELECT version FROM edge_stats_minute WHERE minute >= $1 AND minute <= $2)
		HAVING count(DISTINCT jsonb_build_array(r.rule->'expression', r.rule->'hosts', v.config->'global'->'lists')) FILTER (WHERE r.rule IS NOT NULL) = $5`,
		p.log.From.Truncate(time.Minute), p.log.To, ruleLists[p.phase], p.rule, want)
	return known, err == nil
}

// left is the error of a request whose sender is gone. A search that ran out
// of time is none: what it found is shown.
func left(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	return nil
}

// pastCount reads one value from Postgres, also when the search is out of time.
func (s *Server) pastCount(ctx context.Context, n any, sql string, args ...any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	return s.db.QueryRow(ctx, sql, args...).Scan(n)
}

// weighPast compares the log with the edges' counts over the whole minutes
// that were read.
func (s *Server) weighPast(ctx context.Context, p *pastSearch) error {
	l, res := &p.log, p.check.Result()
	l.Check, l.Sampled = logUnchecked, len(res.Rates) > 0
	switch len(res.Rates) {
	case 0:
	case 1:
		l.Rate = res.Rates[0]
	default:
		l.Check = logMixed
		return nil
	}
	from, to := l.From.Add(time.Minute-1).Truncate(time.Minute), l.To.Truncate(time.Minute)
	if l.Oldest != nil {
		from = l.Oldest.Truncate(time.Minute).Add(time.Minute)
	}
	if l.Lines == 0 && l.Problem != "" || !from.Before(to) {
		return nil
	}
	if err := s.pastCount(ctx, &l.Counted, `SELECT coalesce(sum(v::bigint), 0)::bigint FROM edge_stats_minute, jsonb_each_text(status_codes->'upstream') AS c(k, v)
		WHERE minute >= $1 AND minute < $2`, from, to); err != nil {
		return err
	}
	base := "(" + s.cfg.Datadog.EdgeLogs + ") AND "
	written, err := s.ddLogCount(ctx, base+"@edge.upstream_answered:true AND -@edge.sample_rate:*", from, to)
	if err != nil {
		return left(ctx)
	}
	sampled, err := s.ddLogCount(ctx, base+"@edge.upstream_answered:true AND @edge.sample_rate:*", from, to)
	if err != nil {
		return left(ctx)
	}
	switch {
	case written+sampled == 0 && res.Answered > 0, sampled == 0 && len(res.Rates) > 0:
		// Lines were read that these counts don't have, so the counts are wrong.
		return nil
	case sampled > 0 && l.Rate == 0:
		l.Sampled = true
		// None of the lines read says at which rate the others are logged.
		page, err := s.ddLogPage(ctx, base+"@edge.sample_rate:*", from, to, 1, "")
		if err != nil || len(page.Data) == 0 {
			return left(ctx)
		}
		if l.Rate = edge.LineRate(page.Data[0].Attributes.Attributes); l.Rate == 0 {
			return nil
		}
	}
	if sampled > 0 {
		// The lines read may leave out those logged at another rate.
		same, err := s.ddLogCount(ctx, base+"@edge.upstream_answered:true AND @edge.sample_rate:"+strconv.FormatFloat(l.Rate, 'f', -1, 64), from, to)
		if err != nil || same < sampled {
			l.Rate = 0
			if same > 0 {
				l.Check = logMixed
			}
			return left(ctx)
		}
	}
	l.Check, l.Logged = judgeLog(written, sampled, l.Rate, l.Counted)
	if p.phase != expr.PhaseConfig || p.live == nil {
		return nil
	}
	var counted int64
	if err := s.pastCount(ctx, &counted, `SELECT coalesce(sum((r->>'blocked')::bigint), 0)::bigint FROM edge_stats_minute, jsonb_array_elements(rules) r
		WHERE minute >= $1 AND minute < $2 AND r->>'phase' = 'config' AND r->>'id' = $3`, from, to, p.rule); err != nil {
		return err
	}
	if counted > 0 {
		if n, err := s.ddLogCount(ctx, base+`@edge.action:blocked AND @edge.decided_by:"`+p.rule+`"`, from, to); err == nil {
			l.Blocked = &[2]int64{n, counted}
		}
	}
	return left(ctx)
}
