package edge

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// maxRateLimitCalls is the most Valkey calls step 8 makes: every site-wide
// rule plus the capped others.
const maxRateLimitCalls = snapshot.MaxSiteWide + maxMatchedRateLimit

// maxCountRules caps rules with count_statuses per request. They take no
// Valkey call, so they have their own cap.
const maxCountRules = 5

// Bounds on per-replica rate-limit state (CLAUDE.md, bounded memory).
const maxPenalties = 100_000

// maxBans bounds the IP ban table.
const maxBans = 100_000

// maxLocalState bounds fail_mode local state, split evenly between rules
// so a rule keyed on client-chosen values can only fill its own share.
// Tests lower it.
var maxLocalState = 100_000

// backstop is step 5: a per-IP token bucket in this replica, always on.
func (e *Edge) backstop(st *reqState) bool {
	r, tracked := st.ver.backstop.Allow(st.client.ip, st.start)
	if !tracked {
		e.m.backstopUntracked.Add(1)
	}
	if r.Allowed {
		return true
	}
	st.retry = seconds(r.Retry)
	e.reject(st, kRateLimited, reasonBackstop)
	return false
}

// rlResult is one check's answer, kept for the access line. The rule's
// settings are in the version, so only the request's answer is copied.
type rlResult struct {
	ratelimit.Result
	state rlState
}

// rlState says where a check's Result came from.
type rlState uint8

const (
	rlAnswered     rlState = iota // Valkey, the local store or the penalty cache answered
	rlError                       // Valkey failed, fail_mode open or closed, so there is no count
	rlCountPending                // a count rule, counted after the response
	rlCounted                     // a count rule that counted this response's status
)

// rlCheck is one rule step 8 evaluates for this request.
type rlCheck struct {
	rule *ratelimit.Rule
	idx  int
	key  string
	o    ratelimit.Outcome
	// fallback is set when the key is the client IP (on_missing_key: fallback_ip).
	fallback bool
	// bit is the request's value bit for a distinct rule.
	bit int64
}

// rateLimit is step 8: the local penalty cache first, then one pipelined
// Valkey batch for the rest.
func (e *Edge) rateLimit(st *reqState) bool {
	v := st.ver
	var (
		buf     [maxRateLimitCalls + maxCountRules]rlCheck
		calls   [maxRateLimitCalls]ratelimit.Call
		pending [maxRateLimitCalls]int
	)
	checks, capped, reject := st.planChecks(v, buf[:0])
	if e.rejectCutBody(st, st.fields.r) {
		return false
	}
	if capped {
		e.m.rulesCapped.Add(1)
	}
	if reject {
		e.reject(st, kBadRequest, reasonRateLimitKey)
		return false
	}
	// The kill switch turns every rule into action: log.
	kill := v.c.Config.KillSwitch.RateLimit
	now := st.start.UnixMilli()
	np := 0
	for k := range checks {
		c := &checks[k]
		if until := e.penalties.Until(c.key, now); until > 0 && !kill {
			e.m.penaltyHits.Add(1)
			c.o.Result = ratelimit.Result{Reset: until - now, Retry: until - now, Now: now, Blocked: until}
			continue
		}
		if c.rule.Count {
			// Counted after the response; only a cached block refuses now.
			c.o.Allowed = true
			if st.nCounts < maxCountRules {
				st.counts[st.nCounts] = *c
				st.nCounts++
			}
			continue
		}
		p := c.rule.Params
		if kill {
			p.Penalty = 0
		}
		calls[np], pending[np] = ratelimit.Call{Key: c.key, P: p, Bit: c.bit}, k
		np++
	}
	if np > 0 {
		var outs [maxRateLimitCalls]ratelimit.Outcome
		e.valkeyDo(st, calls[:np], outs[:np])
		for k := range np {
			checks[pending[k]].o = outs[k]
		}
	}
	return e.decide(st, checks, kill, now)
}

// maxMatchedRateLimit caps non-site-wide rules per request.
const maxMatchedRateLimit = 5

// planChecks picks the rules step 8 checks, with their keys: every
// site-wide rule, then other matching rules in order, blocking rules before
// shadow ones, up to the cap. Count rules have a cap of their own. A rule
// that replaces others comes first in its group, so a client can't push it
// past the cap, and a replaced rule stands down only when a replacing rule
// was checked: a replacing rule skipped for a missing key or capped leaves
// the replaced rule limiting. Clients can choose which rules match, so a
// rule that can't block never takes a slot from one that can: shadow rules
// come last, and a rule skipped for a missing key takes no slot. An expired
// rule takes none either. reject is set when a rule with on_missing_key:
// reject lacks a key part.
func (st *reqState) planChecks(v *version, out []rlCheck) (checks []rlCheck, capped, reject bool) {
	checks = out
	now := st.start.UnixMilli()
	for _, i := range v.c.SiteWide {
		if v.expired(i, now) {
			continue
		}
		c, ok, rej := st.check(v, i)
		if rej {
			return checks, false, true
		}
		if ok {
			checks = append(checks, c)
		}
	}
	var n, nCount int
	for _, i := range v.order {
		if !v.c.RateLimitRules[i](&st.fields) || v.expired(i, now) {
			continue
		}
		if replacedBy(v.rules[i].ReplacedBy, checks) {
			continue
		}
		slots, limit := &n, maxMatchedRateLimit
		if v.rules[i].Count {
			slots, limit = &nCount, maxCountRules
		}
		if *slots == limit {
			capped = true
			// Simulate builds versions without stats.
			if v.stats != nil {
				v.stats.rules[i].capped.Add(1)
			}
			continue
		}
		c, ok, rej := st.check(v, i)
		if rej {
			return checks, capped, true
		}
		if ok {
			checks = append(checks, c)
			*slots++
		}
	}
	return checks, capped, false
}

// replacedBy reports whether a check of one of the rules at idx is planned.
func replacedBy(idx []int, checks []rlCheck) bool {
	for _, i := range idx {
		for k := range checks {
			if checks[k].idx == i {
				return true
			}
		}
	}
	return false
}

// rlOrder is the order planChecks evaluates the non-site-wide rules in:
// blocking rules first, then shadow ones. Within each, rules that replace
// others come first, then the rest, each in rule order.
func rlOrder(rules []ratelimit.Rule, siteWide []int) []int {
	replacing := make([]bool, len(rules))
	for _, r := range rules {
		for _, j := range r.ReplacedBy {
			replacing[j] = true
		}
	}
	order := make([]int, 0, len(rules))
	for _, shadow := range [2]bool{false, true} {
		for _, rep := range [2]bool{true, false} {
			for i := range rules {
				// SiteWide comes from the normalized expression; the raw one may wrap true.
				if rules[i].Shadow == shadow && replacing[i] == rep && !slices.Contains(siteWide, i) {
					order = append(order, i)
				}
			}
		}
	}
	return order
}

// expired reports whether rule i has expired at now, in Unix
// milliseconds, and counts it when it has.
func (v *version) expired(i int, now int64) bool {
	if v.rules[i].ExpiresAt > now {
		return false
	}
	// Simulate builds versions without stats.
	if v.stats != nil {
		v.stats.rules[i].expired.Add(1)
	}
	return true
}

// check builds rule i's key. ok is false when a key part is missing and the
// rule skips; rej when it rejects. fallback_ip keys on the client IP alone.
func (st *reqState) check(v *version, i int) (c rlCheck, ok, rej bool) {
	r := &v.rules[i]
	var bit int64
	if r.Params.Algo == ratelimit.Distinct {
		// A request without the counted value adds nothing to count.
		if bit, ok = st.distinctBit(r.DistinctOf); !ok {
			return c, false, false
		}
	}
	var buf [256]byte
	sub, ok := st.subject(r, buf[:0])
	if !ok {
		switch r.OnMissingKey {
		case ratelimit.MissingSkip:
			return c, false, false
		case ratelimit.MissingReject:
			// A rule that only logs never refuses, and without its key it
			// has nothing to count.
			if r.Shadow || v.c.Config.KillSwitch.RateLimit {
				return c, false, false
			}
			st.rlRule = r.ID
			return c, false, true
		}
		sub = ratelimit.FallbackSubject(buf[:0], st.client.ip)
	}
	return rlCheck{rule: r, idx: i, key: r.Key(sub), fallback: !ok, bit: bit}, true, false
}

// distinctBit is the bit of the value a distinct rule counts. ok is false
// when the request has no such value.
func (st *reqState) distinctBit(d ratelimit.Part) (int64, bool) {
	var b [24]byte
	switch d.Kind {
	case ratelimit.PartPath:
		return ratelimit.DistinctBit(st.fields.path), true
	case ratelimit.PartIP:
		return ratelimit.DistinctBit(ratelimit.AppendIP(b[:0], st.client.ip)), true
	case ratelimit.PartASNum:
		return ratelimit.DistinctBit(ratelimit.AppendInt(b[:0], st.client.asn)), st.client.hasASN
	}
	v, ok := st.partValue(d) // query, ja4 or a body field
	return ratelimit.DistinctBit(v), ok
}

// countResponse counts an upstream response for each count rule the
// request matched whose statuses include it. It takes from the rule's state
// in this replica at the full limit, not a fleet share: a replica blocks
// only once it has seen the limit itself, never stricter than configured.
// The response that goes over has already been sent, so the block is
// cached for the next request and lasts to the penalty end or the window's.
func (e *Edge) countResponse(st *reqState, status int) {
	v := st.ver
	kill := v.c.Config.KillSwitch.RateLimit
	now := e.now().UnixMilli()
	for k := range st.nCounts {
		c := &st.counts[k]
		if !v.c.Counts[c.idx].Has(status) {
			continue
		}
		shadow := c.rule.Shadow || kill
		p := c.rule.Params
		if shadow {
			p.Penalty = 0
		}
		r, tracked := v.local[c.idx].Take(c.key, p, now)
		if !tracked {
			e.m.localUntracked.Add(1)
		}
		st.counted(c.idx, r)
		if r.Allowed {
			continue
		}
		if shadow {
			v.stats.rules[c.idx].logged.Add(1)
			st.logged = true
			if sampleTop() {
				v.stats.loggedTop.add(c.key, c.rule.ID, st.display(c))
			}
			continue
		}
		until := r.Blocked
		if until == 0 {
			until = now + r.Reset
		}
		// A full cache means this over-limit subject is not refused: count
		// rules have no other enforcement. Availability first; the drop is counted.
		if !e.penalties.Block(c.key, until) {
			e.m.penaltyDropped.Add(1)
		}
	}
}

// counted stores a count rule's answer at the rule's place in rlOut. A
// request checks at most a dozen rules, so a scan is cheaper than an index.
func (st *reqState) counted(idx int, r ratelimit.Result) {
	for k, i := range st.rlIdx[:st.nRL] {
		if i == idx {
			st.rlOut[k].Result, st.rlOut[k].state = r, rlCounted
			return
		}
	}
}

func (e *Edge) valkeyDo(st *reqState, calls []ratelimit.Call, outs []ratelimit.Outcome) {
	if e.valkey == nil {
		for i := range outs {
			outs[i].Err = ratelimit.ErrNotConnected
		}
		return
	}
	if st.span == nil || !st.span.IsRecording() {
		e.valkey.Do(calls, outs)
		return
	}
	_, sp := e.tracer.Start(st.tctx, "valkey ratelimit", trace.WithSpanKind(trace.SpanKindClient))
	e.valkey.Do(calls, outs)
	failed := 0
	for _, o := range outs {
		if o.Err != nil {
			failed++
		}
	}
	sp.SetAttributes(attribute.String("db.system.name", "valkey"), attribute.Int("edge.ratelimit_calls", len(calls)), attribute.Int("edge.ratelimit_failed", failed))
	if failed > 0 {
		sp.SetStatus(codes.Error, "")
	}
	sp.End()
}

// decide applies fail modes, shadow mode and penalties, and answers 429 if
// any blocking rule is over its limit. Rules are independent counters: every
// matched rule consumed quota, even when another one blocks.
func (e *Edge) decide(st *reqState, checks []rlCheck, kill bool, now int64) bool {
	var limited, unavailable bool
	var retry int64
	for i := range checks {
		c := &checks[i]
		rs := &st.ver.stats.rules[c.idx]
		rs.evaluated.Add(1)
		out := &st.rlOut[st.nRL]
		st.rlIdx[st.nRL] = c.idx
		st.nRL++
		shadow := c.rule.Shadow || kill
		*out = rlResult{}
		// A count rule is counted after the response, unless a cached penalty
		// already refused it.
		if c.rule.Count && c.o.Allowed {
			out.state = rlCountPending
		}
		if c.o.Err != nil {
			rs.failed.Add(1)
			if errors.Is(c.o.Err, ratelimit.ErrBreakerOpen) {
				e.m.valkeyBreakerOpen.Add(1)
			} else {
				e.m.valkeyErrors.Add(1)
			}
			switch c.rule.FailMode {
			case ratelimit.FailOpen:
				out.state = rlError
				continue
			case ratelimit.FailClosed:
				out.state = rlError
				// The first rule that fails closed answers the 503, unless a
				// limited rule answers 429 instead.
				if !shadow && !limited && !unavailable {
					st.rlRule = c.rule.ID
				}
				unavailable = unavailable || !shadow
				continue
			}
			p := localParams(c.rule.Params, e.store.fleet.Load())
			if kill {
				p.Penalty = 0
			}
			var tracked bool
			c.o.Result, tracked = st.ver.local[c.idx].Take(c.key, p, now)
			if !tracked {
				e.m.localUntracked.Add(1)
			}
		}
		out.Result = c.o.Result
		if !shadow && st.set.rateLimitHeaders && !c.rule.Count {
			st.addRateLimitHeaders(c)
		}
		if c.o.Allowed {
			continue
		}
		if shadow {
			rs.logged.Add(1)
			st.logged = true
			if sampleTop() {
				st.ver.stats.loggedTop.add(c.key, c.rule.ID, st.display(c))
			}
			continue
		}
		rs.limited.Add(1)
		if sampleTop() {
			st.ver.stats.top.add(c.key, c.rule.ID, st.display(c))
		}
		if c.o.Blocked > 0 && !e.penalties.Block(c.key, now+c.o.Blocked-c.o.Now) {
			e.m.penaltyDropped.Add(1)
		}
		if !limited {
			st.rlRule = c.rule.ID
		}
		limited = true
		retry = max(retry, c.o.Retry)
	}
	switch {
	case limited:
		st.retry = seconds(retry)
		e.reject(st, kRateLimited, reasonRateLimited)
		return false
	case unavailable:
		st.retry = 1
		e.reject(st, kUnavailable, reasonRateLimitUnavailable)
		return false
	}
	return true
}

// localParams divides a rule across the fleet for fail_mode local: each
// replica allows its share while Valkey is unavailable.
func localParams(p ratelimit.Params, n int64) ratelimit.Params {
	p.Limit = max(p.Limit/n, 1)
	if p.Burst > 0 {
		p.Burst = max(p.Burst/n, 1)
	}
	return p
}

// subject writes the rule's characteristic values. ok is false when one is
// missing: an absent header, cookie, argument, claim, country, AS number or
// locale, or a body without one value at the path.
func (st *reqState) subject(r *ratelimit.Rule, b []byte) (_ []byte, ok bool) {
	c := &st.client
	b = ratelimit.Subject(b)
	for _, part := range r.Parts {
		switch part.Kind {
		case ratelimit.PartIP:
			b = ratelimit.AppendIP(b, c.ip)
		case ratelimit.PartASNum:
			if !c.hasASN {
				return b, false
			}
			b = ratelimit.AppendInt(b, c.asn)
		case ratelimit.PartConstant:
		default:
			v, ok := st.partValue(part)
			if !ok {
				return b, false
			}
			b = ratelimit.AppendValue(b, v)
		}
	}
	return b, true
}

// partValue is the value of a string characteristic.
func (st *reqState) partValue(part ratelimit.Part) (string, bool) {
	f, c := &st.fields, &st.client
	switch part.Kind {
	case ratelimit.PartHeader:
		return first(f.r.Header[part.Name])
	case ratelimit.PartCookie:
		return first(f.List("http.request.cookies", part.Name))
	case ratelimit.PartQuery:
		return first(f.List("http.request.uri.args", part.Name))
	case ratelimit.PartBodyJSON:
		v, ok := f.readBody(expr.BodyJSONField, part.Name).json.one[part.Name]
		return foldBodyValue(v), ok
	case ratelimit.PartBodyForm:
		v, ok := f.readBody(expr.BodyFormField, part.Name).form.one[part.Name]
		return foldBodyValue(v), ok
	case ratelimit.PartClaim:
		return first(f.claims[part.Name])
	case ratelimit.PartHost:
		return f.host, true
	case ratelimit.PartMethod:
		return f.r.Method, true
	case ratelimit.PartCountry:
		return c.country, c.country != ""
	case ratelimit.PartJA4:
		return c.ja4, c.ja4 != ""
	default: // PartLocale
		v := f.localeValue()
		return v, v != ""
	}
}

// foldBodyValue drops the differences most apps ignore in a name, so rewriting
// Ann@example.com as " ann@example.com" doesn't buy a fresh count. U+FEFF is not
// a space to Go, but JavaScript's trim drops it.
func foldBodyValue(v string) string {
	return strings.ToLower(strings.TrimFunc(v, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' }))
}

// display shows a limited subject in admin without revealing secrets:
// IPs as keyed (IPv6 by /64), client-chosen values by their
// first 4 characters. The key's hash tells subjects with one prefix apart.
func (st *reqState) display(c *rlCheck) string {
	if c.fallback {
		return displayIP(st.client.ip)
	}
	var parts []string
	for _, part := range c.rule.Parts {
		switch part.Kind {
		case ratelimit.PartIP:
			parts = append(parts, displayIP(st.client.ip))
		case ratelimit.PartASNum:
			parts = append(parts, "AS"+strconv.FormatInt(st.client.asn, 10))
		case ratelimit.PartConstant:
		case ratelimit.PartHeader, ratelimit.PartCookie, ratelimit.PartQuery, ratelimit.PartBodyJSON, ratelimit.PartBodyForm, ratelimit.PartClaim:
			v, _ := st.partValue(part) // present: the key was built
			parts = append(parts, part.Name+"="+mask(v))
		default:
			v, _ := st.partValue(part)
			parts = append(parts, v)
		}
	}
	if parts == nil {
		return "all" // a constant key: one bucket for every client
	}
	return strings.Join(parts, " ")
}

func displayIP(ip netip.Addr) string {
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

// mask shows at most the first 4 characters of a value that may be a
// secret, and never more than half of it, so no value is shown in full.
// Unprintable characters show as '?': a NUL would fail admin's jsonb insert.
func mask(v string) string {
	keep := min(4, utf8.RuneCountInString(v)/2)
	var b strings.Builder
	for _, r := range v {
		if keep == 0 {
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		keep--
	}
	return b.String() + "…"
}

// first is the first value of a repeated header, cookie or argument, so a
// client can't pick a bucket by reordering duplicates.
func first(vs []string) (string, bool) {
	if len(vs) == 0 {
		return "", false
	}
	return vs[0], true
}

// addRateLimitHeaders records the IETF draft-11 RateLimit-Policy and
// RateLimit items for one enforced rule. Rule IDs are [a-z0-9_-], so %q
// writes a valid Structured Field string.
func (st *reqState) addRateLimitHeaders(c *rlCheck) {
	if st.rlPolicy == nil {
		// One allocation holds both values for the usual one or two rules.
		buf := make([]byte, 0, 256)
		st.rlPolicy, st.rlState = buf[:0:128], buf[128:128]
	} else {
		st.rlPolicy = append(st.rlPolicy, ", "...)
		st.rlState = append(st.rlState, ", "...)
	}
	p := c.rule.Params
	st.rlPolicy = strconv.AppendInt(append(strconv.AppendQuote(st.rlPolicy, c.rule.ID), ";q="...), p.Limit, 10)
	st.rlPolicy = strconv.AppendInt(append(st.rlPolicy, ";w="...), p.Period/1000, 10)
	st.rlState = strconv.AppendInt(append(strconv.AppendQuote(st.rlState, c.rule.ID), ";r="...), c.o.Remaining, 10)
	st.rlState = strconv.AppendInt(append(st.rlState, ";t="...), int64(seconds(c.o.Reset)), 10)
}

// seconds rounds milliseconds up, so a client waiting that long succeeds.
func seconds(ms int64) int { return int((ms + 999) / 1000) }
