package edge

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
	"go.opentelemetry.io/otel/trace"
)

// kind is an edge-generated response kind.
type kind int

const (
	kBadRequest kind = iota
	kUnauthorized
	kPayloadTooLarge
	kRateLimited
	kBadGateway
	kUnavailable
	kOverloaded
	kGatewayTimeout
	kForbidden
	numKinds
)

// kindNames must name exactly snapshot's response kinds: an unknown name
// would map to kBadRequest. A test checks they agree.
var kindNames = [numKinds]string{
	"bad_request", "unauthorized", "payload_too_large", "rate_limited",
	"bad_gateway", "unavailable", "overloaded", "gateway_timeout", "forbidden",
}

var kindByName = func() map[string]kind {
	m := make(map[string]kind, numKinds)
	for k, n := range kindNames {
		m[n] = kind(k)
	}
	return m
}()

// settings are one request's config-phase results.
type settings struct {
	authMode         string
	accepted         []string
	cors             string
	locale           bool
	responses        [numKinds]string // template names
	bodyLimit        int64
	upstreamTimeout  time.Duration
	rateLimitHeaders bool
	// block is "", block or log; blockRule is the index of the rule that
	// set it, the one whose outcome counts.
	block     string
	blockRule int
	// allowlist is the client allowlist entry that matched, "" if none.
	allowlist string
	// allowRule is the ID of the first matching always-allow rule, "" if none.
	allowRule string
	// lifted is the block value an allow cleared, "" if none, so the access
	// log can name the rule whose block was lifted (blockRule).
	lifted string
}

// activeBan returns the ban that refuses ip under v: one a person set, which
// needs no rule, else a trap's while v has its rule. It takes no lock for the
// first, and a version without ban rules skips the shard lookup.
func (e *Edge) activeBan(ip netip.Addr, v *version, now int64) (ratelimit.Ban, bool) {
	if m := e.manualBans.Load(); m != nil {
		if b := (*m)[ratelimit.BanKey(ip)]; b.End > now {
			return b, true
		}
	}
	if len(v.banRules) > 0 {
		if b, ok := e.bans.Get(ip, now); ok && v.banRules[b.Rule] {
			return b, true
		}
	}
	return ratelimit.Ban{}, false
}

// allowed reports a client that skips blocks, bans, rate-limit rules and a
// required token: on the allowlist or matched by an always-allow rule.
func (s *settings) allowed() bool { return s.allowlist != "" || s.allowRule != "" }

// defaults are the settings before any config rule matches. They depend
// only on the config, so a version builds them once.
func defaults(c *snapshot.Compiled) settings {
	cfg := c.Config
	d := cfg.Global.Defaults
	s := settings{authMode: "none", accepted: cfg.Auth.DefaultAccepted, locale: d.Locale, bodyLimit: d.BodyLimit, upstreamTimeout: time.Duration(d.UpstreamTimeout)}
	for k, name := range d.Responses {
		s.responses[kindByName[k]] = name
	}
	return s
}

// resolve runs the config phase: s holds the defaults, then every matching
// rule applies in order, a later rule overwriting what an earlier one set.
// matched receives the indexes of matching rules. A client on the allowlist
// or matched by an always-allow rule ends up with no block and no required
// token (a token it sends is still verified), and serve and Simulate both
// skip its rate limits, so one place decides what trusted means.
func resolve(c *snapshot.Compiled, s settings, req expr.Request, ip netip.Addr, matched []int) (settings, []int) {
	cfg := c.Config
	for i, m := range c.ConfigRules {
		if !m(req) {
			continue
		}
		matched = append(matched, i)
		r := cfg.ConfigRules[i].Settings
		if r.Auth != nil {
			s.authMode, s.accepted = r.Auth.Mode, r.Auth.Accepted
			if len(s.accepted) == 0 {
				s.accepted = cfg.Auth.DefaultAccepted
			}
		}
		if r.CORSPolicy != nil {
			s.cors = *r.CORSPolicy
		}
		if r.Locale != nil {
			s.locale = *r.Locale
		}
		for k, name := range r.Responses {
			s.responses[kindByName[k]] = name
		}
		if r.BodyLimit != nil {
			s.bodyLimit = *r.BodyLimit
		}
		if r.UpstreamTimeout != nil {
			s.upstreamTimeout = time.Duration(*r.UpstreamTimeout)
		}
		if r.RateLimitHeaders != nil {
			s.rateLimitHeaders = *r.RateLimitHeaders
		}
		if r.Block != nil {
			s.block, s.blockRule = *r.Block, i
		}
		if r.Allow && s.allowRule == "" {
			s.allowRule = cfg.ConfigRules[i].ID
		}
	}
	if cfg.KillSwitch.Auth {
		s.authMode = "none"
	}
	// Availability first: the kill switch stops every block at once.
	if cfg.KillSwitch.Block && s.block == "block" {
		s.block = "log"
	}
	s.allowlist = c.AllowedClient(ip)
	if s.allowed() {
		// Step 8 is skipped, so no RateLimit headers are sent either.
		s.lifted, s.block, s.rateLimitHeaders = s.block, "", false
		if s.authMode == "required" {
			s.authMode = "optional"
		}
	}
	return s, matched
}

// Edge serves the public port.
type Edge struct {
	cfg       *Config
	id        *identity
	store     *store
	m         *metrics
	alog      *accessLog
	log       *slog.Logger
	valkey    *ratelimit.Valkey // nil without VALKEY_URL
	penalties *ratelimit.Penalties
	bans      *ratelimit.Bans
	// manualBans are the bans people set in admin, by ban key; nil while there
	// are none. Apart from bans, which holds one ban per client and follows
	// the rules, so a trap can't replace what a person decided. A new trip
	// still sets the rule's own ban, which can end later. Admin swaps the
	// whole map, so an edit or a lift needs no merge.
	manualBans atomic.Pointer[map[netip.Addr]ratelimit.Ban]
	// lists is the IP list set from admin; nil until fetched or while no
	// list is on.
	lists atomic.Pointer[expr.IPLists]
	// capture is the live capture this edge takes part in; nil while there is
	// none, so a request then costs one read.
	capture atomic.Pointer[capture]
	// banWake starts a ban sync at once instead of at its next tick.
	banWake chan struct{}
	tokens  *tokenCache
	pool    *bufferPool
	rp      *httputil.ReverseProxy
	tracer  trace.Tracer // nil when tracing is off
	// bodies bounds the bytes held by buffered request bodies.
	bodies bodyBudget
	// active counts handlers that have not finished, so shutdown can wait
	// for stream spans to end before the last flush.
	active atomic.Int64
	// draining is set once shutdown starts.
	draining atomic.Bool
	now      func() time.Time
	// strip are the canonical source headers removed before forwarding.
	strip []string
}

// reqState is everything one request accumulates. It is allocated once per
// request; fixed-size buffers avoid further allocation in the common case.
type reqState struct {
	sw        statusWriter
	start     time.Time
	headersAt time.Time // when the upstream's response headers arrived
	stream    bool      // SSE or WebSocket, by the request
	accept    string    // the first Accept line, read at step 1
	requestID string
	client    client
	fields    fields
	ver       *version
	cohort    string
	set       settings
	resolved  bool
	matchBuf  [8]int
	matched   []int
	hdrBuf    [16]int
	hdrMatch  []int // matched request-header rules
	reason    reason
	rejected  bool
	// logged is set when a log-only rule found the request refusable: a block
	// rule in log mode matched, or a log-only rate-limit rule was over its
	// limit. The access line is then always written.
	logged bool
	// ban is the ban a banned request met, or the one a trap request set;
	// banDropped means the table was full and the trap's ban was not kept.
	ban        ratelimit.Ban
	banDropped bool
	// rlIdx holds the rate-limit rules step 8 checked, as indexes into the
	// version's rules, and rlOut what each found at the same position, so the
	// access line can show them without an allocation here. The arrays are as
	// large as step 8's checks can be.
	rlIdx    [maxRateLimitCalls + maxCountRules]int
	rlOut    [maxRateLimitCalls + maxCountRules]rlResult
	nRL      int
	upstream bool // response came from the upstream
	// upErr is why the upstream exchange failed, and cause its class, for
	// the access line. The writer goroutine formats it, so the request path
	// keeps only the value.
	upErr error
	cause upstreamCause
	// Atomic because the transport reads the body on its own goroutine, and
	// the exchange can fail while a read is still waiting on the client.
	bodyLarge atomic.Bool  // the body hit the limit
	bodySlow  atomic.Bool  // the body read deadline passed
	bodyBad   atomic.Bool  // the body could not be read, such as broken chunk framing
	bodyWait  atomic.Bool  // a body read is waiting on the client
	bodyEnd   atomic.Int32 // bodyAtEnd or bodyCut, whichever came first
	// bodies is the budget the body read reserved from, nil in Simulate, and
	// bodyReserved is what it holds until the upstream has read the body or
	// finish runs; atomic because the transport releases it from its goroutine.
	// bodyKeep is the bytes of the values rules read, held until finish; written
	// before the transport can read the body, so it needs no atomic.
	bodies       *bodyBudget
	bodyReserved atomic.Int64
	bodyKeep     int64
	retry        int // Retry-After seconds

	auth                authResult
	authIssuer, authSub string // set when a token verified

	// counts are the count rules step 8 checked, counted after the response.
	counts  [maxCountRules]rlCheck
	nCounts int

	cors              *corsPolicy // nil when no CORS policy applies
	rlRule            string      // the rate-limit rule behind a 429, 400 or 503 refusal
	rlPolicy, rlState []byte      // RateLimit-Policy and RateLimit values

	// Set by proxy for the shared ReverseProxy's hooks.
	ctx     stateCtx
	upTimer *time.Timer

	// The server span, nil when tracing is off, and the context that
	// carries it to child spans and the upstream.
	span trace.Span
	tctx context.Context
}

func (e *Edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.active.Add(1)
	defer e.active.Add(-1) // deferred first, so it runs after finish
	st := &reqState{start: e.now(), bodies: &e.bodies}
	st.sw.ResponseWriter, st.sw.draining = w, &e.draining
	defer e.finish(st, r)
	defer e.recoverPanic(st)
	e.serve(st, r)
}

func (e *Edge) serve(st *reqState, r *http.Request) {
	// Step 1: shed overload before any work. Streams have their own cap so
	// they can't starve ordinary requests.
	ld := e.store.load()
	cnt, limit, rsn := &e.m.inflight, e.cfg.MaxInflight, reasonOverloaded
	if ld != nil {
		limit = ld.maxInflight
	}
	// Read once: it marks an SSE request here and picks a template body in respond.
	st.accept, _ = first(r.Header["Accept"])
	st.stream = isStream(r, st.accept)
	if st.stream {
		cnt, limit, rsn = &e.m.streams, e.cfg.MaxStreams, reasonStreamsOverloaded
	}
	if cnt.Add(1) > int64(limit) {
		cnt.Add(-1)
		e.reject(st, kOverloaded, rsn)
		return
	}
	defer cnt.Add(-1)

	// Step 2: client identity and request shape.
	cl, err := e.id.identify(r)
	st.client = cl
	st.requestID = requestID(r, cl.trusted)
	// Traced even when identification fails, so a rejected request is too.
	e.startSpan(st, r)
	if err != nil {
		e.reject(st, kBadRequest, identifyReason(err))
		return
	}
	if checkMethod(r.Method) != nil {
		e.reject(st, kBadRequest, reasonMethod)
		return
	}
	if checkHost(r.Host) != nil {
		e.reject(st, kBadRequest, reasonHost)
		return
	}
	p, err := matchPath(r)
	if err != nil {
		e.reject(st, kBadRequest, reasonPath)
		return
	}

	// Step 3: the snapshot loaded at step 1 serves the whole request.
	if ld == nil {
		e.reject(st, kUnavailable, reasonNoSnapshot)
		return
	}
	st.ver, st.cohort = pin(ld, cl.ip, st.start)
	st.client.cdn = st.ver.c.CDN

	// Step 4: config phase.
	st.fields = newFields(r, &st.client, p)
	st.fields.st = st
	st.fields.bots = &ld.snap.Bots
	st.fields.lists = e.lists.Load()
	st.fields.floor = browserFloor(st.ver.c)
	st.set, st.matched = resolve(st.ver.c, st.ver.defaults, &st.fields, cl.ip, st.matchBuf[:0])
	st.resolved = true
	if st.set.allowlist != "" {
		e.m.allowlisted.Add(1)
	}
	st.cors = st.ver.cors[st.set.cors]
	if st.set.locale {
		st.fields.loc = st.ver.locale
	}
	if e.rejectCutBody(st, r) {
		return
	}
	// A blocked request costs no backstop token, token check or quota.
	switch st.set.block {
	case "block":
		// The winning block rule's ban applies, so a later rule that blocks
		// without ban overrides an earlier trap, as every setting does.
		if cr := st.ver.c.Config.ConfigRules[st.set.blockRule]; cr.Settings.Ban != nil {
			b := ratelimit.Ban{Rule: cr.ID, Start: st.start.UnixMilli(), End: st.start.Add(time.Duration(*cr.Settings.Ban)).UnixMilli(), Host: r.Host, Path: st.fields.path, Country: st.client.country, ASN: st.client.asn, UserAgent: r.UserAgent()}
			if cur, report, ok := e.bans.Add(cl.ip, b, st.ver.banRules); ok {
				st.ban = cur
				if report {
					select {
					case e.banWake <- struct{}{}:
					default: // a sync is already due, or there is no admin
					}
				}
			} else {
				e.m.banDropped.Add(1)
				st.banDropped = true
			}
		}
		e.reject(st, kForbidden, reasonBlocked)
		return
	case "log":
		st.logged = true
	}
	// Allowlist and kill switch override bans as they override block.
	if !st.set.allowed() && !st.ver.c.Config.KillSwitch.Block {
		if b, ok := e.activeBan(cl.ip, st.ver, st.start.UnixMilli()); ok {
			st.ban = b
			e.m.banHits.Add(1)
			e.reject(st, kForbidden, reasonBanned)
			return
		}
	}
	// Step 5: per-replica backstop, before any costly work.
	if !e.backstop(st) {
		return
	}

	// Step 6: the edge answers CORS preflight when a policy applies; without
	// one, preflight is forwarded like any request.
	if st.cors != nil && isPreflight(r) {
		e.preflight(st, r)
		return
	}

	// Step 7: verify the token before anything reads its claims.
	if !e.authenticate(st, r) {
		return
	}

	// Step 8: shared rate limits, one Valkey round trip at most. A trusted
	// client uses no quota and no Valkey call.
	if !st.set.allowed() && !e.rateLimit(st) {
		return
	}

	// Step 10: proxy.
	e.proxy(st, r)
}

// isStream reports a WebSocket upgrade or an SSE request. The server
// canonicalizes header names, so map reads skip Header.Get's canonicalization.
func isStream(r *http.Request, accept string) bool {
	up, _ := first(r.Header["Upgrade"])
	return up != "" || strings.Contains(accept, "text/event-stream")
}

func identifyReason(err error) reason {
	switch {
	case errors.Is(err, errUntrustedPeer):
		return reasonUntrustedPeer
	case errors.Is(err, errIngressSecret):
		return reasonIngressSecret
	default: // errClientIPHeader
		return reasonClientIP
	}
}

// pin picks the config version for this request. During a canary the
// candidate serves a stable slice of clients until it expires.
func pin(ld *loaded, ip netip.Addr, now time.Time) (*version, string) {
	if ld.candidate != nil && now.Before(ld.snap.CanaryExpiresAt) && cohortOf(ip) < ld.snap.CanaryBasisPoints {
		return ld.candidate, "candidate"
	}
	return ld.active, "active"
}

// cohortOf hashes the client into 0..9999 with FNV-1a, which every replica
// computes identically. IPv6 hashes by /64, so one subscriber stays in one cohort.
func cohortOf(ip netip.Addr) int {
	b := ip.As16()
	n := 16
	if ip.Is6() {
		n = 8
	}
	h := uint64(14695981039346656037)
	for _, c := range b[:n] {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return int(h % 10000)
}

// requestID accepts X-Request-Id only from trusted peers and only in a safe
// character set, because templates embed it in JSON and HTML.
func requestID(r *http.Request, trusted bool) string {
	if v := r.Header.Get("X-Request-Id"); trusted && validRequestID(v) {
		return v
	}
	return newRequestID()
}

func newRequestID() string {
	var b [16]byte
	// Request IDs correlate logs; they are not secrets, so a fast PRNG fits.
	binary.BigEndian.PutUint64(b[:8], rand.Uint64()) //nolint:gosec // not a secret
	binary.BigEndian.PutUint64(b[8:], rand.Uint64()) //nolint:gosec // not a secret
	return hex.EncodeToString(b[:])
}

// requestIDChars is a byte table, so checking a trusted ID is one load per
// byte instead of a scan of the allowed set.
var requestIDChars = func() (t [256]bool) {
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") {
		t[c] = true
	}
	return t
}()

func validRequestID(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !requestIDChars[v[i]] {
			return false
		}
	}
	return true
}

func (e *Edge) reject(st *reqState, k kind, rsn reason) {
	e.m.rejected[rsn].Add(1)
	st.reason, st.rejected = rsn, true
	e.respond(st, k)
}

// respond writes an edge-generated response from the request's template.
// Every one carries Cache-Control: no-store.
func (e *Edge) respond(st *reqState, k kind) {
	ver := st.ver
	if ver == nil {
		if ld := e.store.load(); ld != nil {
			ver = ld.active
		}
	}
	if st.requestID == "" {
		// Shed at step 1, before the peer's trust was known.
		st.requestID = newRequestID()
	}
	h := st.sw.Header()
	v := make(headerValues, 0, 8)
	v.set(h, "Cache-Control", "no-store")
	v.set(h, "X-Request-Id", st.requestID)
	if k == kUnauthorized {
		// RFC 9110 §15.5.2 requires a challenge; RFC 6750 §3.1 adds the
		// error only when a token was presented.
		c := "Bearer"
		if st.auth == authInvalid {
			c = `Bearer error="invalid_token"`
		}
		v.set(h, "Www-Authenticate", c)
	}
	if k == kRateLimited || k == kUnavailable || k == kOverloaded {
		v.set(h, "Retry-After", strconv.Itoa(max(st.retry, 1)))
	}
	st.setRateLimitHeaders(h)
	st.setCORS(h)
	if ver == nil {
		// No snapshot yet, so no templates: plain text.
		h.Set("Content-Type", "text/plain; charset=utf-8")
		st.sw.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintln(&st.sw, http.StatusText(http.StatusServiceUnavailable))
		return
	}
	name := ver.c.Config.Global.Defaults.Responses[kindNames[k]]
	if st.resolved {
		name = st.set.responses[k]
	}
	tpl := ver.c.Config.Global.Responses[name]
	bodies := ver.c.Responses[name]
	b := bodies[0]
	if len(bodies) > 1 {
		// The body depends on Accept, so a cache in front must key on it
		// (RFC 9110 §12.5.5). Add keeps a Vary: Origin that CORS set; set
		// reuses v's backing array when there is none.
		if _, ok := h["Vary"]; ok {
			h.Add("Vary", "Accept")
		} else {
			v.set(h, "Vary", "Accept")
		}
		b = bodies[pickBody(st.accept, bodies)]
	}
	buf := e.pool.Get()
	defer e.pool.Put(buf)
	body := b.Template.Render(buf[:0], func(ph snapshot.Placeholder) string {
		switch ph.Name {
		case "retry_after":
			return strconv.Itoa(max(st.retry, 1))
		case "request_id":
			return st.requestID
		default: // status
			return strconv.Itoa(tpl.Status)
		}
	})
	v.set(h, "Content-Type", b.ContentType)
	v.set(h, "Content-Length", strconv.Itoa(len(body)))
	st.sw.WriteHeader(tpl.Status)
	_, _ = st.sw.Write(body)
}

// setRateLimitHeaders sets the RateLimit headers when a rule asked for them.
func (st *reqState) setRateLimitHeaders(h http.Header) {
	if len(st.rlPolicy) > 0 {
		v := make(headerValues, 0, 2)
		v.set(h, "Ratelimit-Policy", string(st.rlPolicy))
		v.set(h, "Ratelimit", string(st.rlState))
	}
}

// recoverPanic turns a handler panic into a 503 and a metric. The proxy's
// own ErrAbortHandler (a client gone mid-stream) is re-raised for net/http.
func (e *Edge) recoverPanic(st *reqState) {
	v := recover()
	if v == nil {
		return
	}
	if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
		panic(v)
	}
	e.log.Error("request panic recovered", "panic", fmt.Sprint(v), "stack", string(debug.Stack()), "request_id", st.requestID)
	if st.sw.status == 0 {
		e.reject(st, kUnavailable, reasonPanic)
	} else {
		e.m.rejected[reasonPanic].Add(1)
	}
}

func (e *Edge) finish(st *reqState, r *http.Request) {
	st.releaseBody()
	elapsed := e.now().Sub(st.start)
	status := st.sw.status
	e.m.codes[originOf(st.upstream)][codeSlot(status)].Add(1)
	if st.ver != nil {
		// A stream's latency is its time to headers: its lifetime would fill
		// the top bucket, which the guard's p99 signal reads.
		lat := elapsed
		if st.stream && st.upstream {
			lat = st.headersAt.Sub(st.start)
		}
		st.ver.stats.observe(status, st.upstream, lat, st.matched, st.hdrMatch)
		// Fields exist only once the config step ran; earlier sheds have none.
		if st.resolved {
			st.ver.stats.countSignals(st.fields.signalBits())
		}
		if st.resolved && st.set.block != "" {
			st.ver.stats.block(st.set.blockRule, st.reason == reasonBlocked)
		}
		if st.resolved && st.set.lifted != "" {
			st.ver.stats.lift(st.set.blockRule)
		}
	}
	action, by := actionOf(st), decidedBy(st)
	endSpan(st, r, action, by)
	e.alog.write(st, r, elapsed, action, by)
	if c := e.capture.Load(); c != nil {
		c.offer(e, st, r, elapsed, action, by)
	}
}

// statusWriter records the status and the body bytes written, for logs and
// stats. Every writer in this package calls WriteHeader before Write. Unwrap
// lets http.ResponseController reach the real writer for Flush and Hijack.
type statusWriter struct {
	http.ResponseWriter
	draining *atomic.Bool
	status   int
	bytes    int64
	// hijacked means the connection left net/http, so bytes would miss what
	// the proxy copies over it.
	hijacked bool
}

func (s *statusWriter) Write(b []byte) (int, error) {
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 && code >= 200 {
		s.status = code
		// The client then stops reusing this connection, so shutdown doesn't
		// close it under a new request. Not SetKeepAlivesEnabled(false): that
		// closes idle connections at once, which is the same race. A 101 is
		// written on the hijacked connection, so it never gets the header.
		if s.draining.Load() {
			s.Header().Set("Connection", "close")
		}
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Hijack records the 101 that ReverseProxy writes on the hijacked connection
// itself, without calling WriteHeader.
func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, b, err := http.NewResponseController(s.ResponseWriter).Hijack()
	if err == nil {
		s.status, s.hijacked = http.StatusSwitchingProtocols, true
	}
	return c, b, err
}
