package admin

import (
	"context"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// What a route's traffic meets: the edge's own Simulate on a sample request,
// and for every rule whether it always, never or only sometimes matches.

// routeFields are what a route fixes. Every other field depends on the
// client or on values the route doesn't record.
var routeFields = map[string]bool{"http.host": true, "http.request.method": true, "http.request.uri.path": true}

// placeholderSamples fill a template two ways. A condition on the path that
// gives different answers for them depends on the placeholder's value.
var placeholderSamples = [2]map[string]string{
	{"{id}": "1", "{uuid}": "00000000-0000-0000-0000-000000000000", "{hex}": "0123456789abcdef", "{token}": "a1b2c3d4e5f6g7h8i9j0", "{*}": "x"},                     //nolint:gosec // sample path segments, not credentials
	{"{id}": "987654321", "{uuid}": "ffffffff-ffff-4fff-bfff-ffffffffffff", "{hex}": "fedcba9876543210ab", "{token}": "Z9Y8X7W6V5U4T3S2R1Q0", "{*}": "other-value"}, //nolint:gosec // sample path segments, not credentials
}

// samplePath fills the template's placeholders with sample set i. A
// placeholder can be a whole segment or part of one, as in app.{hex}.js.
func samplePath(template string, i int) string {
	return fill(template, func(p string) string { return placeholderSamples[i][p] })
}

// fill replaces each placeholder in s with f's answer for it.
func fill(s string, f func(placeholder string) string) string {
	for p := range placeholderSamples[0] {
		s = strings.ReplaceAll(s, p, f(p))
	}
	return s
}

// valueSamples fill the template's placeholders from a condition's own
// values: aligned by position, so "path eq /users/42" is seen to match some
// /users/{id}, and each piece of a value in each placeholder, so "contains
// 42" is too. Agreement across samples is evidence, not proof.
func valueSamples(template string, v expr.Value) []string {
	tsegs := strings.Split(samplePath(template, 0), "/")
	var holes []int
	for i, s := range strings.Split(template, "/") {
		if hasPlaceholder(s) {
			holes = append(holes, i)
		}
	}
	var out []string
	for _, val := range append([]string{v.One}, v.List...) {
		vsegs := strings.Split(val, "/")
		aligned := slices.Clone(tsegs)
		for _, i := range holes {
			if i < len(vsegs) && vsegs[i] != "" {
				aligned[i] = vsegs[i]
			}
		}
		out = append(out, strings.Join(aligned, "/"))
		for _, piece := range vsegs {
			for _, i := range holes {
				if piece != "" {
					segs := slices.Clone(tsegs)
					segs[i] = piece
					out = append(out, strings.Join(segs, "/"))
				}
			}
		}
	}
	return out
}

func hasPlaceholder(s string) bool { return fill(s, func(string) string { return "" }) != s }

// routeRequest is a request that has only a route's fields.
type routeRequest struct{ host, method, path string }

func (q routeRequest) String(f string) string {
	switch f {
	case "http.host":
		return q.host
	case "http.request.method":
		return q.method
	}
	return q.path
}
func (routeRequest) List(string, string) []string { return nil }
func (routeRequest) IP(string) netip.Addr         { return netip.Addr{} }
func (routeRequest) Int(string) (int64, bool)     { return 0, false }
func (routeRequest) Bool(string) bool             { return false }

// Match outcomes of a rule for a route.
const (
	matchNever   = "never"
	matchDepends = "depends"
	matchAlways  = "always"
)

// ruleMatch says whether a rule applies to a route's traffic.
type ruleMatch struct {
	ID    string `json:"id"`
	Match string `json:"match"`
	// DependsOn names, by label, what decides a "depends" rule.
	DependsOn []string `json:"depends_on,omitempty"`
}

// classify evaluates n for the route with three-valued logic: conditions on
// route fields are run through the expression compiler against the sample
// paths; anything else is unknown, and its label is recorded in deps.
func classify(n expr.Node, phase expr.Phase, lists map[string]expr.ValueList, k routeKey, deps map[string]bool) int {
	if !n.IsGroup() {
		if !routeFields[n.Field] {
			f, _ := expr.LookupField(n.Field)
			// "Header x-beta" tells the reader which header, not just that one matters.
			deps[strings.TrimSpace(f.Label+" "+n.Key)] = true
			return 0
		}
		// A regex can't be sampled meaningfully against a placeholder.
		if n.Field == "http.request.uri.path" && n.Operator == "matches" && hasPlaceholder(k.template) {
			deps["Path value"] = true
			return 0
		}
		m, issues := expr.Compile(n, expr.Env{Phase: phase, ViewerAvailable: func(string) bool { return true }, AllowRegex: true, RelativePaths: true, Lists: lists})
		if issues != nil {
			// Only a config that no longer compiles gets here, and that is
			// refused before classify runs.
			deps["this condition"] = true
			return 0
		}
		v := n.Value
		if v.ListName != "" {
			// Samples come from the values; the condition stays unexpanded so
			// a large value list still fits the expression text limit.
			v = expr.Value{List: lists[v.ListName].Values, IsList: true}
		}
		paths := append([]string{samplePath(k.template, 0), samplePath(k.template, 1)}, valueSamples(k.template, v)...)
		a := m(routeRequest{k.host, k.method, paths[0]})
		for _, p := range paths[1:] {
			if m(routeRequest{k.host, k.method, p}) != a {
				deps["Path value"] = true
				return 0
			}
		}
		if a {
			return 1
		}
		return -1
	}
	// "and" is decided by any never, "or" by any always; otherwise one
	// unknown child leaves the group unknown. An empty group gives the
	// other value, as the compiler does.
	decide, other := -1, 1
	if n.Combinator == "or" {
		decide, other = 1, -1
	}
	seen := map[int]bool{}
	for _, c := range n.Rules {
		seen[classify(c, phase, lists, k, deps)] = true
	}
	out := other
	switch {
	case seen[decide]:
		out = decide
	case seen[0]:
		out = 0
	}
	if n.Not {
		out = -out
	}
	return out
}

// flowRule is what route flow needs of a rule: its expression, its hosts,
// and for rate limits the indexes of the rules replacing it.
type flowRule struct {
	id         string
	hosts      []string
	expr       expr.Node
	replacedBy []int
}

// matchRules classifies every rule of one phase for the route. Hosts are
// checked apart from the expression, as the edge does, so a long host list
// never meets the expression text limit.
func matchRules(phase expr.Phase, lists map[string]expr.ValueList, k routeKey, rules []flowRule) []ruleMatch {
	cls := make([]int, len(rules))
	deps := make([]map[string]bool, len(rules))
	for i, r := range rules {
		cls[i], deps[i] = -1, map[string]bool{}
		if len(r.hosts) == 0 || slices.Contains(r.hosts, k.host) {
			cls[i] = classify(expr.Normalize(r.expr), phase, lists, k, deps[i])
		}
	}
	out := []ruleMatch{}
	for i, r := range rules {
		c := cls[i]
		// The edge skips a replaced rule only when a replacing rule is
		// checked, and a missing key part or the slot cap can prevent that,
		// so a replacer that may match leaves this rule depending on it.
		for _, j := range r.replacedBy {
			if c != -1 && cls[j] != -1 {
				c = 0
				deps[i]["rule "+rules[j].id] = true
				maps.Copy(deps[i], deps[j])
			}
		}
		m := ruleMatch{ID: r.id, Match: [...]string{matchNever, matchDepends, matchAlways}[c+1]}
		if m.Match == matchDepends {
			m.DependsOn = slices.Sorted(maps.Keys(deps[i]))
		}
		out = append(out, m)
	}
	return out
}

// flowConfig compiles the version the flow is asked for: the active one by
// default, "draft", or a version number.
func (s *Server) flowConfig(ctx context.Context, v string) (*snapshot.Compiled, *int64, error) {
	var version *int64
	switch v {
	case "draft":
	case "":
		av, err := activeVersion(ctx, s.db)
		if err != nil {
			return nil, nil, err
		}
		if av == nil {
			return nil, nil, fail(http.StatusNotFound, "nothing published yet")
		}
		version = av
	default:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, nil, fail(http.StatusBadRequest, `version must be a number or "draft"`)
		}
		version = &n
	}
	c, _, err := s.compiledFor(ctx, version)
	return c, version, err
}

func (s *Server) routeFlow(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := routeID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	k, err := s.loadRoute(ctx, s.db, id)
	if err != nil {
		return err
	}
	c, version, err := s.flowConfig(ctx, r.URL.Query().Get("version"))
	if err != nil {
		return err
	}
	// The most common query shape stands for the route's queries.
	var shapes map[string]int64
	if err := s.db.QueryRow(ctx, "SELECT sum_counts(query_shapes) FROM observed_route_hour WHERE route_id = $1", id).Scan(&shapes); err != nil {
		return err
	}
	delete(shapes, otherKey)
	shape := ""
	for sh, n := range shapes {
		if n > shapes[shape] || n == shapes[shape] && sh < shape {
			shape = sh
		}
	}
	target := (&url.URL{Path: samplePath(k.template, 0)}).EscapedPath()
	if shape != "" {
		target += "?" + strings.ReplaceAll(shape, "&", "=x&") + "=x"
	}
	host := k.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 literal
	}
	// No IP: the sample client is 192.0.2.1, the config-test default; the
	// flow says whether it is on the allowlist.
	req := TestRequest{Method: k.method, Host: host, Path: target}
	sim, err := simulate(c, req)
	if err != nil {
		return fail(http.StatusUnprocessableEntity, "the route can't be simulated: "+err.Error())
	}
	cfg := c.Config
	out := struct {
		Version *int64      `json:"version"`
		Draft   bool        `json:"draft"`
		Sample  TestRequest `json:"sample"`
		Result  SimView     `json:"result"`
		// BlockRule is named here from the simulated snapshot, so the UI need not match ids against a config it fetched separately.
		BlockRule string                 `json:"block_rule,omitempty"`
		Rules     map[string][]ruleMatch `json:"rules"`
	}{Version: version, Draft: version == nil, Sample: req, Result: sim, Rules: map[string][]ruleMatch{}}
	if sim.Settings.Block != "" {
		// The edge keeps the block setting of the last matched rule that sets one.
		for _, id := range sim.ConfigRules {
			if i := slices.IndexFunc(cfg.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID == id }); cfg.ConfigRules[i].Settings.Block != nil {
				out.BlockRule = id
			}
		}
	}
	var rules []flowRule
	for _, x := range cfg.ConfigRules {
		rules = append(rules, flowRule{id: x.ID, hosts: x.Hosts, expr: x.Expression})
	}
	out.Rules["config"] = matchRules(expr.PhaseConfig, cfg.Global.Lists, k, rules)
	rules = nil
	for _, x := range cfg.RateLimitRules {
		f := flowRule{id: x.ID, hosts: x.Hosts, expr: x.Expression}
		for j, o := range cfg.RateLimitRules {
			if slices.Contains(o.Replaces, x.ID) {
				f.replacedBy = append(f.replacedBy, j)
			}
		}
		rules = append(rules, f)
	}
	out.Rules["rate_limit"] = matchRules(expr.PhaseRateLimit, cfg.Global.Lists, k, rules)
	rules = nil
	for _, x := range cfg.RequestHeaderRules {
		rules = append(rules, flowRule{id: x.ID, hosts: x.Hosts, expr: x.Expression})
	}
	out.Rules["request_headers"] = matchRules(expr.PhaseRequestHeaders, cfg.Global.Lists, k, rules)
	return writeJSON(w, http.StatusOK, out)
}

// routeCondition returns an expression that matches the route, for a new
// rule to start from. A placeholder segment becomes "*" in a wildcard, which
// also matches deeper paths; the editor shows the condition to adjust. A host
// that can't be a hosts entry is matched in the expression instead.
func (s *Server) routeCondition(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := routeID(r)
	if err != nil {
		return err
	}
	k, err := s.loadRoute(r.Context(), s.db, id)
	if err != nil {
		return err
	}
	path := expr.Node{Field: "http.request.uri.path", Operator: "eq", Value: expr.Value{One: k.template}}
	if hasPlaceholder(k.template) {
		// Literal \ and * are escaped; {*} holds a * too, so each placeholder
		// is found by its escaped form.
		esc := strings.NewReplacer(`\`, `\\`, `*`, `\*`)
		pattern := esc.Replace(k.template)
		for p := range placeholderSamples[0] {
			pattern = strings.ReplaceAll(pattern, esc.Replace(p), "*")
		}
		path = expr.Node{Field: "http.request.uri.path", Operator: "wildcard", Value: expr.Value{One: pattern}}
	}
	n := expr.Node{Combinator: "and", Rules: []expr.Node{
		{Field: "http.request.method", Operator: "eq", Value: expr.Value{One: k.method}},
		path,
	}}
	host := k.host
	if host != "" && snapshot.HostProblem(host) != "" {
		// A hosts entry can't hold this host (an IPv6 literal, say), so the
		// condition keeps the route scoped by matching the host itself.
		n.Rules = append([]expr.Node{{Field: "http.host", Operator: "eq", Value: expr.Value{One: host}}}, n.Rules...)
		host = ""
	}
	if issues := expr.Check(n, expr.Env{Phase: expr.PhaseConfig, AllowRegex: s.cfg.Deployment.AllowRegex}); issues != nil {
		return &problem{Status: http.StatusUnprocessableEntity, Title: "No condition can match this route", Errors: issues}
	}
	return writeJSON(w, http.StatusOK, map[string]any{"expression": n, "text": expr.Render(n), "host": host})
}
