package admin

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/propagation"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/jwks"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/tracing"
)

// sessionCookie uses the __Host- prefix: Secure, Path=/ and no Domain, so
// no other host can set or read it.
const sessionCookie = "__Host-edge_session"

// maxBody bounds every JSON request body; configs are at most 8 MB.
const maxBody = 10 << 20

// HTTP server limits. Variables so tests can shorten them.
var (
	// readTimeout bounds a slow request body. There is no WriteTimeout:
	// audit export streams its response.
	readTimeout = 30 * time.Second
	idleTimeout = 120 * time.Second
	// An unresponsive Postgres must not stall the flush loop or hold the replica
	// open at shutdown, so every stats and route flush gives up after flushTimeout.
	flushTimeout = 5 * time.Second
	// flushEvery is how often stats, the current minute included, are
	// written: the dashboard's delay after an edge's report.
	flushEvery = 10 * time.Second
)

// Server is the admin API.
type Server struct {
	cfg *Config
	db  *pgxpool.Pool
	// edgeDB serves edge snapshot polls, reports and their token lookups.
	// Its own pool, so UI work holding every db connection never delays a
	// publish or rollback reaching the edges.
	edgeDB *pgxpool.Pool
	log    *slog.Logger
	now    func() time.Time
	mux    *http.ServeMux
	// tracing is nil when tracing is off.
	tracing *tracing.Provider
	// ipListsResponse is the one encoded edge IP lists response held.
	ipListsResponse ipListsCache

	// Login throttles.
	pairLimit, userLimit, ipLimit, overflow *ratelimit.Local[string]
	changeLimit                             *ratelimit.Local[string] // password changes, per account

	replica string // this admin instance, for its stats rows
	gates   gateCache
	agg     *aggregator
	jwks    *jwks.Client
	// lists fetches IP lists, which are large, so it waits longer than jwks.
	lists *jwks.Client
	// alertClient sends anomalies to Alertmanager.
	alertClient *http.Client
	// guardEvery is the leader's guard tick, fixed until leadership changes.
	guardEvery atomic.Int64
	// The leader's incremental audit verification position.
	auditSeq int64
	auditMAC []byte
	known    *knownPeers

	// Observed routes: ingest slots, this replica's unflushed totals and
	// the route patterns, reloaded on every flush.
	ingest   chan struct{}
	routeAgg *routeAggregator
	// trafficAgg holds this replica's unflushed traffic by country.
	trafficAgg *trafficAggregator
	patterns   atomic.Pointer[[]routePattern]
	// captures holds the running live capture's requests, in memory only.
	captures captureStore

	met adminMetrics
	// mcpCalls counts each token's MCP calls in progress.
	mcpCalls inFlight
	// tools are the MCP tools this deployment offers: every tool but those
	// of unconfigured connectors. toolsSHA256 is their hash runs record.
	tools       []mcpTool
	toolsSHA256 [32]byte
	// connClient calls the connectors; connTimeout bounds each call.
	connClient  *http.Client
	connTimeout time.Duration
	// pastBusy is set while one search of past requests runs, and pastTimeout
	// bounds it.
	pastBusy    atomic.Bool
	pastTimeout time.Duration
	// oidcHTTP calls the sign-in providers: deployment config, so no SSRF
	// guard, but never a redirect. oidc holds them by id.
	oidcHTTP *http.Client
	oidc     map[string]*oidcProvider
	// oidcKey signs the oidc cookie. It is derived from the audit key, which
	// every replica holds outside Postgres, under its own label.
	oidcKey []byte

	// registered lists every route as "METHOD /path permission", so a test
	// can check the API reference against it.
	registered []string

	// afterBaseCheck, when set, runs after publish checks the draft's base
	// under the publish lock and before it publishes, so a test can try to
	// commit a revert in that gap.
	afterBaseCheck func()
}

// NewServer wires the API. db must connect as the runtime role.
func NewServer(cfg *Config, db *pgxpool.Pool, log *slog.Logger) *Server {
	s := &Server{
		cfg: cfg, db: db, edgeDB: db, log: log, now: time.Now, mux: http.NewServeMux(),
		pairLimit: ratelimit.NewLocalStore(100_000), userLimit: ratelimit.NewLocalStore(100_000), ipLimit: ratelimit.NewLocalStore(100_000),
		overflow: ratelimit.NewLocalStore(64), known: &knownPeers{m: map[string]time.Time{}}, changeLimit: ratelimit.NewLocalStore(100_000),
		// The start time keeps a restarted replica's rows apart from its
		// previous run's for the same minute; readers sum replicas.
		replica: cfg.Replica + "-" + strconv.FormatInt(time.Now().UnixNano(), 36), agg: &aggregator{m: map[aggKey]*minuteAgg{}}, jwks: jwks.NewClient(cfg.JWKSAllowedHosts, 5*time.Second, nil), lists: jwks.NewClient(cfg.JWKSAllowedHosts, ipListFetchTimeout, nil),
		ingest: make(chan struct{}, ingestSlots), captures: captureStore{slots: make(chan struct{}, captureSlots)}, routeAgg: newRouteAggregator(), trafficAgg: newTrafficAggregator(), alertClient: &http.Client{Timeout: 10 * time.Second},
	}
	s.tools = configuredTools(cfg)
	s.toolsSHA256 = toolsHash(s.tools)
	s.connClient = &http.Client{
		// A redirect is answered as an error, so a token never goes to a host
		// the deployment didn't name.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	s.connTimeout, s.pastTimeout = connCallTimeout, pastSearchTimeout
	s.oidcHTTP = &http.Client{
		Transport:     &capTransport{base: http.DefaultTransport.(*http.Transport).Clone()},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	s.oidc = map[string]*oidcProvider{}
	// A 32-byte SHA-256 output from a key LoadConfig checked; it cannot fail.
	s.oidcKey, _ = hkdf.Key(sha256.New, cfg.Audit.Keys[cfg.Audit.Current], nil, "edge-proxy oidc sign-in state", 32)
	for _, o := range cfg.OIDC {
		s.oidc[o.ID] = &oidcProvider{cfg: o}
	}
	s.routes()
	return s
}

// Handler rejects cross-origin browser writes (CSRF) with the stdlib check,
// which reads Sec-Fetch-Site and Origin.
func (s *Server) Handler() http.Handler {
	h := http.NewCrossOriginProtection().Handler(s.mux)
	if s.tracing == nil {
		return h
	}
	// otelhttp takes client.address from the client-written leftmost
	// X-Forwarded-For entry, and reads the route before the mux sets it:
	// both are set here, from the values audit and throttling use.
	traced := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		span := trace.SpanFromContext(r.Context())
		span.SetAttributes(attribute.String("client.address", s.peer(r)))
		// otelhttp records url.query with its values, and the OIDC callback's
		// code and state are credentials: keep the key names only.
		if r.URL.RawQuery != "" {
			q := r.URL.Query()
			for k := range q {
				q[k] = []string{"REDACTED"}
			}
			span.SetAttributes(attribute.String("url.query", q.Encode()))
		}
		h.ServeHTTP(w, r)
		if _, route, ok := strings.Cut(r.Pattern, " "); ok {
			span.SetAttributes(attribute.String("http.route", route))
		}
	})
	// Only the API people use is traced: /v1/ is edge and log-shipper
	// traffic every few seconds, and / serves the UI's files.
	return otelhttp.NewHandler(traced, "admin",
		otelhttp.WithTracerProvider(s.tracing.TracerProvider()),
		otelhttp.WithPropagators(propagation.TraceContext{}),
		otelhttp.WithFilter(func(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }),
		// As on the edge, only a trusted proxy's trace is joined; anyone
		// else's becomes a link on a new trace.
		otelhttp.WithPublicEndpointFn(func(r *http.Request) bool {
			ap, err := netip.ParseAddrPort(r.RemoteAddr)
			return err != nil || !s.trusted(ap.Addr().Unmap())
		}),
	)
}

// principal is who a request acts as.
type principal struct {
	actor    string // audit actor: "user:<name>", "token:<id>"
	userID   string // "" for edge service tokens
	username string
	perms    map[string]bool
	session  []byte // the session hash, when signed in with a cookie
}

func (p *principal) can(perm string) bool { return p.perms[perm] }

// problem is an RFC 9457 problem details response.
type problem struct {
	Status int          `json:"status"`
	Title  string       `json:"title"`
	Detail string       `json:"detail,omitempty"`
	Errors []expr.Issue `json:"errors,omitempty"`
	Tests  []TestResult `json:"test_results,omitempty"`
	// held names the check a live edge failed for a 409: schema or
	// deployment. Autopilot records it when it rejects a rule.
	held string
}

// Error includes the issues because the CLI has only this text to show.
func (p *problem) Error() string {
	s := p.Title + ": " + p.Detail
	if p.Errors != nil {
		if p.Detail != "" {
			s += "; "
		}
		s += expr.Issues(p.Errors).Error()
	}
	return s
}

func fail(status int, detail string) *problem {
	return &problem{Status: status, Title: http.StatusText(status), Detail: detail}
}

var (
	errUnauthenticated = fail(http.StatusUnauthorized, "sign in or send a valid token")
	errForbidden       = fail(http.StatusForbidden, "missing permission")
)

type handlerFunc func(w http.ResponseWriter, r *http.Request, p *principal) error

// handle registers an authenticated route that needs perm ("" for any
// signed-in principal).
func (s *Server) handle(pattern, perm string, h handlerFunc) {
	s.registered = append(s.registered, pattern+" "+perm)
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		db := s.db
		if perm == permEdge {
			db = s.edgeDB
		}
		p, err := s.authenticate(r, db)
		if err == nil && perm != "" && !p.can(perm) {
			err = errForbidden
		}
		if err == nil {
			err = h(w, r, p)
		}
		s.writeError(w, err)
	})
}

// public registers a route that needs no principal.
func (s *Server) public(pattern string, h func(w http.ResponseWriter, r *http.Request) error) {
	s.registered = append(s.registered, pattern+" public")
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { s.writeError(w, h(w, r)) })
}

func (s *Server) writeError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	p, ok := errors.AsType[*problem](err)
	if !ok {
		s.log.Error("admin request failed", "error", err.Error())
		p = fail(http.StatusInternalServerError, "")
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(v)
}

// readJSON decodes a request body strictly.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	return decodeOne(dec, v, "invalid JSON body")
}

// decodeOne decodes exactly one JSON value, as snapshot.Decode does: data
// after it is refused, and a body over its MaxBytesReader limit gets 413.
func decodeOne(dec *json.Decoder, v any, msg string) error {
	err := dec.Decode(v)
	if err == nil {
		if _, err = dec.Token(); errors.Is(err, io.EOF) {
			return nil
		}
		if err == nil {
			err = errors.New("unexpected data after the JSON value")
		}
	}
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return fail(http.StatusRequestEntityTooLarge, msg+": body is too large")
	}
	return fail(http.StatusBadRequest, msg+": "+err.Error())
}

// change runs fn and its audit row in one transaction: no change commits
// without its row.
func (s *Server) change(ctx context.Context, actor string, fn func(tx pgx.Tx) (admindb.Event, error)) error {
	return dbProblem(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		e, err := fn(tx)
		if err != nil {
			return err
		}
		e.Actor = actor
		return admindb.Audit(ctx, tx, s.cfg.Audit, s.now, e)
	}))
}

// dbProblem turns constraint violations into client errors: the database
// CHECKs and foreign keys are validation's last line.
func dbProblem(err error) error {
	pe, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return err
	}
	switch pe.Code {
	case "23505": // unique_violation
		return fail(http.StatusConflict, "already exists")
	case "23503": // foreign_key_violation
		return fail(http.StatusUnprocessableEntity, "refers to something that doesn't exist")
	case "23514", "22P02": // check_violation, invalid_text_representation
		return fail(http.StatusUnprocessableEntity, "invalid value: "+pe.ConstraintName)
	}
	return err
}

// newSecret returns a 256-bit random value for the client and its SHA-256
// for storage: a database leak can't be replayed.
func newSecret() (string, []byte) {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails (Go 1.24+)
	v := base64.RawURLEncoding.EncodeToString(b[:])
	h := sha256.Sum256([]byte(v))
	return v, h[:]
}

func hashSecret(v string) []byte {
	h := sha256.Sum256([]byte(v))
	return h[:]
}

// authenticate resolves an API token or a session cookie.
// db is the pool of the route being served.
func (s *Server) authenticate(r *http.Request, db *pgxpool.Pool) (*principal, error) {
	ctx := r.Context()
	now := s.now()
	if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return s.tokenPrincipal(ctx, db, hashSecret(v), now)
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, errUnauthenticated
	}
	h := hashSecret(c.Value)
	p := &principal{session: h}
	var lastSeen time.Time
	err = s.db.QueryRow(ctx, `SELECT u.id, u.username, s.last_seen_at FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND s.last_seen_at > $3 AND NOT u.disabled`,
		h, now, now.Add(-s.cfg.SessionIdle)).Scan(&p.userID, &p.username, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	// Writing on every request would serialize a busy session on its row.
	if now.Sub(lastSeen) > time.Minute {
		if _, err := s.db.Exec(ctx, "UPDATE sessions SET last_seen_at = $1 WHERE id_hash = $2", now, h); err != nil {
			return nil, err
		}
	}
	p.actor = "user:" + p.username
	p.perms, err = s.userPerms(ctx, p.userID)
	return p, err
}

// tokenPrincipal: edge tokens may only fetch snapshots and post reports, and
// the log shipper's token may only post access logs; user tokens get their
// scopes, limited to what the owner can do now.
func (s *Server) tokenPrincipal(ctx context.Context, db *pgxpool.Pool, h []byte, now time.Time) (*principal, error) {
	if s.cfg.EdgeToken != nil && subtle.ConstantTimeCompare(h, s.cfg.EdgeToken) == 1 {
		return &principal{actor: "deployment:edge", perms: map[string]bool{permEdge: true}}, nil
	}
	if s.cfg.LogToken != nil && subtle.ConstantTimeCompare(h, s.cfg.LogToken) == 1 {
		return &principal{actor: "deployment:log-shipper", perms: map[string]bool{permLogs: true}}, nil
	}
	if s.cfg.AutopilotToken != nil && subtle.ConstantTimeCompare(h, s.cfg.AutopilotToken) == 1 {
		return &principal{actor: "deployment:autopilot", perms: map[string]bool{permAutopilot: true}}, nil
	}
	var id, kind string
	var userID, username *string
	var scopes []string
	err := db.QueryRow(ctx, `SELECT t.id, t.kind, t.user_id, u.username, t.scopes FROM api_tokens t LEFT JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > $2) AND NOT coalesce(u.disabled, false)`,
		h, now).Scan(&id, &kind, &userID, &username, &scopes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	p := &principal{actor: "token:" + id, perms: map[string]bool{}}
	if kind == "edge" {
		p.perms[permEdge] = true
		return p, nil
	}
	p.userID, p.username = *userID, *username
	owner, err := s.userPerms(ctx, p.userID)
	for _, sc := range scopes {
		if owner[sc] {
			p.perms[sc] = true
		}
	}
	return p, err
}

// permEdge is held only by edge service tokens, permLogs only by the log
// shipper's token and permAutopilot only by the autopilot runner's token.
const (
	permEdge      = "edge"
	permLogs      = "logs.ingest"
	permAutopilot = "autopilot.agent"
)

func (s *Server) userPerms(ctx context.Context, userID string) (map[string]bool, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT p.permission FROM user_roles r JOIN role_permissions p ON p.role = r.role WHERE r.user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	perms, err := pgx.CollectRows(rows, pgx.RowTo[string])
	m := map[string]bool{}
	for _, p := range perms {
		m[p] = true
	}
	return m, err
}

// peer is the client for the login throttle and audit: the TCP peer, or,
// when that is one of ADMIN_TRUSTED_PROXIES, the rightmost X-Forwarded-For
// address none of them added. Entries further left are
// client-written and never read.
func (s *Server) peer(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	a := ap.Addr().Unmap()
	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	for s.trusted(a) && xff != "" {
		i := strings.LastIndexByte(xff, ',')
		next, err := netip.ParseAddr(strings.TrimSpace(xff[i+1:]))
		if err != nil {
			break // the proxy wrote something else: throttle the proxy
		}
		a, xff = next.Unmap(), xff[:max(i, 0)]
	}
	return a.String()
}

func (s *Server) trusted(a netip.Addr) bool {
	return slices.ContainsFunc(s.cfg.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Serve runs the API on l and /metrics on internal until ctx ends or a
// server fails. After ctx ends, admin keeps serving for DrainDelay. Both
// servers then stop and buffered stats are written.
func (s *Server) Serve(ctx context.Context, l, internal net.Listener) error {
	newServer := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       readTimeout,
			IdleTimeout:       idleTimeout,
			ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		}
	}
	srv, in := newServer(s.Handler()), newServer(s.internalHandler())
	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(l) }()
	go func() { errc <- in.Serve(internal) }()
	leadCtx, stopLead := context.WithCancel(ctx)
	defer stopLead()
	go s.lead(leadCtx, s.cfg.DatabaseURL)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	flushTick := time.NewTicker(flushEvery)
	defer flushTick.Stop()
	var serveErr error
	for running := true; running; {
		select {
		case serveErr = <-errc:
			running = false
		case now := <-tick.C:
			s.sweep(now)
		case now := <-flushTick.C:
			if err := s.flush(ctx, now); err != nil {
				s.log.Warn("stats flush", "error", err.Error())
			}
			if err := s.flushRoutes(ctx); err != nil {
				s.log.Warn("route flush", "error", err.Error())
			}
			if err := s.flushTraffic(ctx); err != nil {
				s.log.Warn("traffic flush", "error", err.Error())
			}
			if err := s.forgetCapture(ctx); err != nil {
				s.log.Warn("live capture clean-up", "error", err.Error())
			}
		case <-ctx.Done():
			running = false
		}
	}
	// Whatever routes to admin keeps sending new connections briefly after
	// SIGTERM, and a closed listener fails those edge polls. Skipped when a
	// server already failed: Serve is exiting on that error, not on a signal.
	if serveErr == nil {
		s.log.Info("draining", "delay", s.cfg.DrainDelay.String())
		time.Sleep(s.cfg.DrainDelay)
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := errors.Join(srv.Shutdown(sctx), in.Shutdown(sctx))
	// After Shutdown, so reports still in flight are included. Write what
	// this replica still holds; the next minute never comes.
	fctx, cancelFlush := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancelFlush()
	if ferr := s.flush(fctx, s.now().Add(time.Minute)); ferr != nil {
		s.log.Warn("stats flush at shutdown", "error", ferr.Error())
	}
	if ferr := s.flushRoutes(fctx); ferr != nil {
		s.log.Warn("route flush at shutdown", "error", ferr.Error())
	}
	if ferr := s.flushTraffic(fctx); ferr != nil {
		s.log.Warn("traffic flush at shutdown", "error", ferr.Error())
	}
	if err != nil {
		err = fmt.Errorf("shutdown: %w", err)
	}
	return errors.Join(serveErr, err)
}

// sweep drops expired throttle state so the tables don't fill.
func (s *Server) sweep(now time.Time) {
	for _, l := range []*ratelimit.Local[string]{s.pairLimit, s.userLimit, s.ipLimit, s.overflow, s.changeLimit} {
		l.Sweep(now.UnixMilli())
	}
	s.known.sweep(now)
}

// maxOIDCBody caps a provider response: go-oidc reads discovery and JWKS
// documents with no limit of its own.
const maxOIDCBody = 1 << 20

var errBodyTooLarge = errors.New("provider response is too large")

// capTransport fails a response body that runs past maxOIDCBody, rather than
// truncating it into something that might still parse.
type capTransport struct{ base http.RoundTripper }

func (t *capTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err == nil {
		resp.Body = &capBody{ReadCloser: resp.Body, left: maxOIDCBody}
	}
	return resp, err
}

type capBody struct {
	io.ReadCloser
	left int64
}

func (b *capBody) Read(p []byte) (int, error) {
	// One byte past the cap tells "exactly the cap" from "more".
	n, err := b.ReadCloser.Read(p[:min(int64(len(p)), b.left+1)])
	if b.left -= int64(n); b.left < 0 {
		return 0, errBodyTooLarge
	}
	return n, err
}
