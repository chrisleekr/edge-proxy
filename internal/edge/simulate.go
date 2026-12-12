package edge

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// SimRequest is a synthetic request for config tests. Trust is
// deployment-specific, so the test states the trusted values directly.
type SimRequest struct {
	Method string
	Host   string
	// Target is the request target as sent: path plus optional query.
	Target  string
	IP      string
	Headers map[string][]string
	Country string
	ASN     int64
	SSL     bool
	// JA4, JA3 and HTTPVersion are what the CDN would send; malformed
	// fingerprints and unknown versions are absent, as live.
	JA4, JA3    string
	HTTPVersion string
	// VerifiedBot puts the IP in the verified crawler ranges.
	VerifiedBot bool
	// IPLists puts the IP in these IP lists, by name.
	IPLists []string
	// JWTClaims stand in for a verified token's claims.
	JWTClaims map[string][]string
	// Body is the request body, read as the edge reads it when a rule reads a body field.
	Body string
}

// SimResult is what the edge would decide for a SimRequest.
type SimResult struct {
	// Rejected names the check that would reject the request, or "", in the
	// edge's order: a step 2 method or path check, blocked for a block
	// setting of block, auth for required auth with no token, or
	// rate_limit_key for a missing key part under on_missing_key: reject.
	Rejected       string
	ConfigRules    []string
	RateLimitRules []string
	// RateLimitCapped is true when matching rules beyond the cap were skipped.
	RateLimitCapped bool
	// Preflight is true when the edge answers the request as a CORS
	// preflight (step 6), so no later step runs.
	Preflight bool
	Settings  SimSettings
	// Allowlist is the client allowlist entry the IP matched, or "". The
	// block and rate-limit rules are then skipped, and a required token
	// becomes optional.
	Allowlist string
	// AllowRule is the ID of the always-allow rule that matched, or "". It
	// skips the same checks as the allowlist.
	AllowRule string `json:"allow_rule,omitempty"`
	// UpstreamHeaders are the request's headers after the header phase
	// (step 9): forward filter, header rules and the locale header. The
	// forwarding headers the edge always sets (X-Forwarded-*,
	// X-Edge-Client-IP, X-Request-Id, and the trace context when tracing
	// is on) depend on deployment and are left out.
	UpstreamHeaders http.Header
}

// SimSettings are the resolved config-phase settings. The JSON names are
// the keys config tests compare by.
type SimSettings struct {
	AuthMode         string            `json:"auth_mode"`
	Accepted         []string          `json:"accepted"`
	CORSPolicy       string            `json:"cors_policy"`
	Locale           bool              `json:"locale"`
	Responses        map[string]string `json:"responses"`
	BodyLimit        int64             `json:"body_limit"`
	UpstreamTimeout  snapshot.Duration `json:"upstream_timeout"`
	RateLimitHeaders bool              `json:"ratelimit_headers"`
	Block            string            `json:"block"`
	// Ban is how long a block here bans the client IP on the edge that
	// serves it; simulation records no ban.
	Ban snapshot.Duration `json:"ban,omitempty"`
}

// Simulate runs the edge's own path and method checks, config phase, CORS
// preflight, auth, rate-limit selection and header phase on req, in serve's
// order, so config tests and live traffic can't disagree. Stateful steps
// (backstop, quotas) depend on the running edge and are left out.
func Simulate(c *snapshot.Compiled, req SimRequest) (SimResult, error) {
	ip, err := netip.ParseAddr(req.IP)
	if err != nil {
		return SimResult{}, fmt.Errorf("ip: %w", err)
	}
	// In the edge's order: method, then Host, which NewRequest would refuse first.
	if checkMethod(req.Method) != nil {
		return SimResult{Rejected: reasonNames[reasonMethod]}, nil
	}
	if checkHost(req.Host) != nil {
		return SimResult{Rejected: reasonNames[reasonHost]}, nil
	}
	r, err := http.NewRequest(req.Method, "http://"+req.Host+req.Target, strings.NewReader(req.Body))
	if err != nil {
		return SimResult{}, fmt.Errorf("request: %w", err)
	}
	for k, vs := range req.Headers {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	r.RequestURI = req.Target // as the server would set it
	p, err := matchPath(r)
	if err != nil {
		return SimResult{Rejected: reasonNames[reasonPath]}, nil
	}
	hasSSL := slices.Contains(c.Deployment.ViewerFields, "ssl")
	cl := client{ip: clean(ip), country: isoCode(req.Country), ssl: req.SSL, hasSSL: hasSSL, asn: req.ASN, hasASN: req.ASN > 0, version: expr.HTTPVersion(req.HTTPVersion), cdn: c.CDN}
	// As in identify: with an ssl source, a fingerprint on a plain request is
	// absent, since only TLS has one.
	if req.SSL || !hasSSL {
		if expr.ValidJA4(req.JA4) {
			cl.ja4 = req.JA4
		}
		if expr.ValidJA3(req.JA3) {
			cl.ja3 = req.JA3
		}
	}
	// Rule expiry is judged at the time of the simulation.
	st := &reqState{client: cl, requestID: "simulated", start: time.Now()}
	// The body read needs the snapshot, for the body limit and the wanted keys.
	st.ver = &version{c: c}
	st.fields = newFields(r, &st.client, p)
	st.fields.st = st
	f := &st.fields
	f.floor = browserFloor(c)
	if req.VerifiedBot {
		bots := expr.NewIPSet([]netip.Prefix{netip.PrefixFrom(cl.ip, cl.ip.BitLen())})
		f.bots = &bots
	}
	if len(req.IPLists) > 0 {
		if len(req.IPLists) > expr.MaxIPLists {
			return SimResult{}, fmt.Errorf("ip_lists: %d lists, limit %d", len(req.IPLists), expr.MaxIPLists)
		}
		self := []netip.Prefix{netip.PrefixFrom(cl.ip, cl.ip.BitLen())}
		ps := make([][]netip.Prefix, len(req.IPLists))
		for i, n := range req.IPLists {
			if !expr.ValidListName(n) {
				return SimResult{}, fmt.Errorf("ip_lists: %q is not an IP list name", n)
			}
			ps[i] = self
		}
		// Every list holds the same one address: one combination of at most
		// MaxIPLists names, far under the builder's cap, so it can't refuse.
		f.lists, _ = expr.NewIPLists(req.IPLists, ps)
	}
	set, matched := resolve(c, defaults(c), f, cl.ip, nil)
	if set.locale {
		f.loc = newLocaleResolver(c)
	}
	var res SimResult
	for _, i := range matched {
		res.ConfigRules = append(res.ConfigRules, c.Config.ConfigRules[i].ID)
	}
	res.Allowlist, res.AllowRule = set.allowlist, set.allowRule
	res.Settings = SimSettings{
		AuthMode: set.authMode, Accepted: set.accepted, CORSPolicy: set.cors, Locale: set.locale,
		Responses: map[string]string{}, BodyLimit: set.bodyLimit,
		UpstreamTimeout: snapshot.Duration(set.upstreamTimeout), RateLimitHeaders: set.rateLimitHeaders, Block: set.block,
	}
	for k, name := range set.responses {
		res.Settings.Responses[kindNames[k]] = name
	}
	if b := c.Config.ConfigRules; set.block == "block" && b[set.blockRule].Settings.Ban != nil {
		res.Settings.Ban = *b[set.blockRule].Settings.Ban
	}
	// Steps 4 to 9 in serve's order, stopping where live traffic stops.
	if set.block == "block" {
		res.Rejected = reasonNames[reasonBlocked]
		return res, nil
	}
	if set.cors != "" && isPreflight(r) {
		res.Preflight = true
		return res, nil
	}
	// Claims exist only where the request's auth setting verifies a token;
	// a verified token always has some.
	if set.authMode != "none" {
		if len(req.JWTClaims) == 0 && set.authMode != "optional" {
			res.Rejected = reasonNames[reasonAuth]
			return res, nil
		}
		f.claims = req.JWTClaims
	}
	// A trusted client skips step 8 but still gets the header phase.
	if !set.allowed() {
		rules := ratelimit.Compile(c.Config.RateLimitRules)
		checks, capped, reject := st.planChecks(&version{c: c, rules: rules, order: rlOrder(rules, c.SiteWide)}, nil)
		for _, ch := range checks {
			res.RateLimitRules = append(res.RateLimitRules, ch.rule.ID)
		}
		res.RateLimitCapped = capped
		if reject {
			res.Rejected = reasonNames[reasonRateLimitKey]
			return res, nil
		}
	}
	// Step 10 refuses a declared length over body_limit once the rules passed, so
	// a test sees the 413 live traffic gets.
	if r.ContentLength > set.bodyLimit {
		res.Rejected = reasonNames[reasonPayloadTooLarge]
		return res, nil
	}
	plan := compileHeaders(c)
	res.UpstreamHeaders = r.Header.Clone()
	upstreamHeaders(c, &plan, st, res.UpstreamHeaders, sourceHeaders(c.Deployment))
	return res, nil
}
