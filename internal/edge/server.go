package edge

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/jwks"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/tracing"
)

// sweepEvery is how often expired rate-limit state is dropped. Tests shorten it.
var sweepEvery = 10 * time.Second

// valkeyWarmup bounds the Valkey warm-up before ready, on top of the dial
// timeout.
const valkeyWarmup = 2 * time.Second

// startupLoadTimeout bounds how long the first policy waits for the IP lists
// and bans. 100,000 bans and 500,000 list prefixes load in well under a second
// next to admin, so 5s leaves room for a slow network and for an admin that is
// restarting, and holds a new replica back only briefly when admin can't
// answer. Tests shorten it.
var startupLoadTimeout = 5 * time.Second

// startupRetry spaces attempts within startupLoadTimeout.
const startupRetry = 250 * time.Millisecond

// Server is one edge replica: the public proxy, the internal port and the
// background loops.
type Server struct {
	cfg      *Config
	log      *slog.Logger
	m        *metrics
	store    *store
	edge     *Edge
	poller   *poller
	reporter *reporter
	ipLists  *ipListPoller
	bans     *banSyncer
	alog     *accessLog
}

// New wires a replica from deployment config. Nothing starts until Run.
// tp is nil when tracing is off.
func New(cfg *Config, log *slog.Logger, tp *tracing.Provider) *Server {
	m := &metrics{tracing: tp}
	st := &store{}
	reg := newStatsRegistry()
	alog := newAccessLog(log, m, cfg.LogSampleRate, 4096, cfg.CDNHeaders)
	keys := newKeyStore(jwks.NewClient(cfg.JWKSAllowedHosts, jwksTimeout, jwksRoots), m, log)
	s := &Server{
		cfg: cfg, log: log, m: m, store: st, alog: alog,
		edge: &Edge{
			cfg: cfg, id: newIdentity(cfg), store: st, m: m, alog: alog, log: log,
			bodies: bodyBudget{max: defaultBodyBudget(memoryLimit())}, pool: newBufferPool(), now: time.Now, strip: sourceHeaders(cfg.Deployment()),
			penalties: ratelimit.NewPenalties(maxPenalties), bans: ratelimit.NewBans(maxBans), tokens: newTokenCache(cfg.TokenCacheSize),
			tracer: tp.Tracer("github.com/chrisleekr/edge-proxy/internal/edge"),
		},
	}
	m.bans = s.edge.bans
	s.edge.rp = s.edge.newReverseProxy()
	if cfg.Valkey != nil {
		// A dedicated client with its own short timeout.
		s.edge.valkey = ratelimit.NewValkey(*cfg.Valkey, cfg.ValkeyTimeout, log)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	s.poller = &poller{cfg: cfg, dep: cfg.Deployment(), client: client, store: st, reg: reg, keys: keys, m: m, log: log, now: time.Now, serving: make(chan struct{})}
	if cfg.AdminURL != nil {
		s.edge.banWake = make(chan struct{}, 1)
		s.bans = &banSyncer{p: s.poller, edge: s.edge, every: banSyncEvery, captures: capturer{p: s.poller, edge: s.edge, every: captureEvery}}
		s.ipLists = &ipListPoller{p: s.poller, edge: s.edge, every: ipListInterval}
		s.reporter = &reporter{
			url: cfg.AdminURL.JoinPath("v1", "edge", "report").String(), token: cfg.ServiceToken, instance: cfg.Instance, deployment: cfg.Deployment().Fingerprint(), upstream: cfg.Upstream.String(),
			interval: cfg.StatsInterval, client: client, reg: reg, store: st, m: m, log: log,
		}
	}
	return s
}

// cutAnswerWait bounds the wait for requests cut by shutdown to be answered.
const cutAnswerWait = time.Second

// Run serves until ctx ends, then shuts down: fail /readyz, wait
// DrainDelay so the LB stops sending, Shutdown within ShutdownTimeout, then
// cancel what remains (hijacked WebSockets, long streams).
func (s *Server) Run(ctx context.Context, public, internal net.Listener) error {
	bg, stopBg := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { s.alog.run(bg) })
	defer func() {
		stopBg()
		wg.Wait()
	}()

	errLog := slog.NewLogLogger(s.log.Handler(), slog.LevelWarn)
	in := &http.Server{Handler: s.internalMux(), ReadHeaderTimeout: s.cfg.ReadHeaderTimeout, IdleTimeout: s.cfg.IdleTimeout, ErrorLog: errLog}
	base, cancelBase := context.WithCancelCause(context.Background())
	defer cancelBase(errShutdown)
	pub := &http.Server{
		Handler:           s.edge,
		ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		IdleTimeout:       s.cfg.IdleTimeout,
		MaxHeaderBytes:    s.cfg.MaxHeaderBytes,
		// No WriteTimeout or ReadTimeout: they would cut SSE and long
		// uploads. The body read deadline is set per request instead.
		BaseContext: func(net.Listener) context.Context { return base },
		ErrorLog:    errLog,
	}
	errc := make(chan error, 2)
	go func() { errc <- in.Serve(internal) }()

	if v := s.edge.valkey; v != nil {
		// Warm the pool before ready, best effort: a failure here never
		// delays readiness beyond the dial timeout.
		warm, cancel := context.WithTimeout(ctx, valkeyWarmup)
		if err := v.Connect(warm); err != nil {
			s.log.Warn("valkey unavailable at start", "error", err.Error())
		}
		cancel()
		wg.Go(func() { v.Run(bg) })
	}
	wg.Go(func() { s.sweep(bg) })

	if s.cfg.AdminURL != nil {
		s.poller.prepare = func(live map[string]bool) { s.loadListsAndBans(ctx, live) }
	}
	// Livez answers while the first snapshot loads; readyz waits for it.
	s.poller.loadInitial(ctx)
	wg.Go(func() { s.poller.run(bg) })
	wg.Go(func() { s.poller.keys.run(bg) })
	if s.ipLists != nil {
		wg.Go(func() { s.onceServing(bg, s.ipLists.run) })
		wg.Go(func() { s.onceServing(bg, s.bans.run) })
		wg.Go(func() { s.reporter.run(bg) })
	}
	go func() { errc <- pub.Serve(public) }()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		s.log.Error("server stopped unexpectedly", "error", runErr.Error())
	}

	s.edge.draining.Store(true)
	// Give the LB time to see /readyz fail and stop sending. Skipped when a
	// listener already failed: there is no traffic to drain from it.
	if runErr == nil {
		s.log.Info("draining", "delay", s.cfg.DrainDelay.String())
		time.Sleep(s.cfg.DrainDelay)
	}
	sctx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
	defer cancel()
	if err := pub.Shutdown(sctx); err != nil {
		s.log.Warn("shutdown timed out; closing remaining connections", "error", err.Error())
	}
	// Ends hijacked connections: ReverseProxy closes the upstream side of an
	// upgrade when the request context is done.
	cancelBase(errShutdown)
	// Close would drop the cut requests before their handlers write the
	// answer and the access line.
	actx, cancelAnswer := context.WithTimeout(context.Background(), cutAnswerWait)
	defer cancelAnswer()
	_ = pub.Shutdown(actx)
	_ = pub.Close()
	_ = in.Close()
	if s.m.tracing != nil {
		s.flushTraces()
	}
	s.log.Info("stopped")
	return runErr
}

// loadListsAndBans fills the IP lists and bans before this replica takes
// traffic, or it would serve clients the replica it replaces refuses. It gives
// up after startupLoadTimeout: a new replica must start without them.
func (s *Server) loadListsAndBans(ctx context.Context, live map[string]bool) {
	ctx, cancel := context.WithTimeout(ctx, startupLoadTimeout)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		s.untilLoaded(ctx, "IP lists", func() (bool, error) { return false, s.ipLists.fetch(ctx) })
	})
	wg.Go(func() {
		s.untilLoaded(ctx, "bans", func() (bool, error) { return s.bans.sync(ctx, live) })
	})
	wg.Wait()
}

// untilLoaded repeats load until it succeeds with nothing more to fetch, or
// ctx ends.
func (s *Server) untilLoaded(ctx context.Context, what string, load func() (more bool, err error)) {
	for {
		more, err := false, errors.New("panic")
		guard(s.m, s.log, "startup load", func() { more, err = load() })
		if err == nil && !more {
			return
		}
		if err != nil && !pause(ctx, startupRetry, nil) {
			s.log.Warn("taking traffic before "+what+" loaded", "error", err.Error())
			return
		}
	}
}

// onceServing starts run when the first policy is served. Until then the
// startup load owns the lists and bans, and nothing reads them.
func (s *Server) onceServing(ctx context.Context, run func(context.Context)) {
	select {
	case <-ctx.Done():
	case <-s.poller.serving:
		run(ctx)
	}
}

// flushTraces exports buffered spans once the handlers that cancelBase
// ended have recorded theirs: http.Server waits for neither hijacked nor,
// after its timeout, active handlers. Waiting and flushing share one bound;
// the wait takes at most half, so a handler that never returns still leaves
// time to export the spans that ended.
func (s *Server) flushTraces() {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Tracing.ShutdownTimeout)
	defer cancel()
	waitUntil := time.Now().Add(s.cfg.Tracing.ShutdownTimeout / 2)
	for s.edge.active.Load() > 0 && time.Now().Before(waitUntil) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := s.m.tracing.Shutdown(ctx); err != nil {
		s.log.Warn("trace flush incomplete", "error", err.Error())
	}
}

// sweep drops expired rate-limit state off the request path.
func (s *Server) sweep(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			guard(s.m, s.log, "sweep", func() {
				s.edge.penalties.Sweep(now.UnixMilli())
				s.edge.bans.Sweep(now.UnixMilli())
				s.edge.tokens.sweep(now)
				if ld := s.store.load(); ld != nil {
					for _, v := range []*version{ld.active, ld.candidate} {
						if v != nil {
							v.sweep(now)
						}
					}
				}
			})
		}
	}
}

func (s *Server) ready() bool { return s.store.load() != nil && !s.edge.draining.Load() }

func (s *Server) internalMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		// Readiness never reflects dependency health.
		if !s.ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "not ready\n")
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		s.m.ready.Store(s.ready())
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.m.writeTo(w)
		s.poller.reg.writeTo(w)
	})
	return mux
}

// Main runs the edge binary: config from the environment, logs as JSON to
// out, until SIGTERM or SIGINT. It returns the process exit code.
func Main(ctx context.Context, getenv func(string) string, out io.Writer) int {
	log := slog.New(slog.NewJSONHandler(out, nil))
	cfg, err := LoadConfig(getenv)
	if err != nil {
		log.Error("invalid deployment config", "error", err.Error())
		return 2
	}
	tp, err := tracing.New(cfg.Tracing, cfg.Instance, log)
	if err != nil {
		log.Error("invalid deployment config", "error", err.Error())
		return 2
	}
	pub, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Error("listen failed", "addr", cfg.ListenAddr, "error", err.Error())
		return 1
	}
	in, err := net.Listen("tcp", cfg.InternalAddr)
	if err != nil {
		_ = pub.Close()
		log.Error("listen failed", "addr", cfg.InternalAddr, "error", err.Error())
		return 1
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	return exitCode(New(cfg, log, tp).Run(ctx, pub, in))
}

// exitCode is non-zero when Run stopped because a listener failed, so the
// orchestrator restarts the replica.
func exitCode(err error) int {
	if err != nil {
		return 1
	}
	return 0
}
