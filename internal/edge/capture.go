package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// A live capture shows a person what a draft rule would do with the requests
// arriving now. The live policy decides each request first; then, while a
// capture is on, a copy of the request may be handed to one background worker,
// which checks the draft and reports to admin. Traffic never waits for it.
const (
	// CaptureValid is the longest one answer of admin keeps a capture going, so
	// an edge that can't reach admin stops by itself.
	CaptureValid = 5 * time.Second
	// CaptureMax is the longest one capture runs, whoever keeps renewing it.
	CaptureMax = 2 * time.Hour
	// CaptureChecks is the most requests one edge checks in a second, and
	// captureKept how many of them only a request the live version of the rule
	// matched may use, so a busy site can't crowd out the rule's own matches.
	CaptureChecks = 200
	captureKept   = 150
	// captureQueue bounds the requests waiting for the worker.
	captureQueue = 128
	// captureWork is the processor time the worker uses in a second at most.
	captureWork = 20 * time.Millisecond
	// captureEvery is how often an edge reports.
	captureEvery = time.Second
	// captureSendTimeout bounds one report. The worker sends it, so nothing is
	// checked while a slow admin takes it.
	captureSendTimeout = 2 * time.Second
	// MaxCaptureExample bounds one example as JSON. A longer one is counted.
	MaxCaptureExample = 16 << 10
)

// CaptureOffer is admin's word, in a ban sync answer, that a capture is on.
type CaptureOffer struct {
	ID string `json:"id"`
	// ValidMS is how long the edge may go on without hearing it again, counted
	// from when it asked.
	ValidMS int64 `json:"valid_ms"`
}

// CaptureDraft is what an edge fetches once to join a capture: the whole draft
// policy and the rule in it that is being tested.
type CaptureDraft struct {
	Phase expr.Phase `json:"phase"`
	Rule  string     `json:"rule"`
	// LeftMS is the time left until the capture's latest end.
	LeftMS int64 `json:"left_ms"`
	// Config is decoded strictly: an edge that skipped a field it doesn't know
	// would show what a different rule does.
	Config json.RawMessage `json:"config"`
}

// CaptureCounts are totals since the edge joined.
type CaptureCounts struct {
	// Arrived counts every request that ended, Early those refused before any
	// rule ran, and Checked those the draft was checked on.
	Arrived int64 `json:"arrived"`
	Early   int64 `json:"early"`
	Checked int64 `json:"checked"`
	// Why the others were not checked: over the limit of checks a second, the
	// edge too busy, or the worker behind.
	OverLimit int64 `json:"over_limit"`
	Busy      int64 `json:"busy"`
	Behind    int64 `json:"behind"`
	// Live counts what the live version of the rule matched, and LiveChecked
	// those of them that were checked. They are checked first, so what is
	// checked is not an even sample of what arrived.
	Live        int64 `json:"live"`
	LiveChecked int64 `json:"live_checked"`

	Matched   int64 `json:"matched"`
	Unmatched int64 `json:"unmatched"`
	// Unknown can't be told, because the rule reads what the capture doesn't
	// keep, such as the body.
	Unknown int64 `json:"unknown"`

	// What the draft's access rules would do with the requests an access rule
	// matches, live or in the draft: refuse one that got through, stop refusing
	// one, or change nothing for one that was refused or went through. Untold
	// is one whose outcome depends on what can't be read, or on a check that
	// did not run.
	WouldBlock   int64 `json:"would_block"`
	Refused      int64 `json:"refused"`
	WouldUnblock int64 `json:"would_unblock"`
	Through      int64 `json:"through"`
	Untold       int64 `json:"untold"`
	// Unmatch counts requests the live version matches and the draft doesn't.
	Unmatch int64 `json:"unmatch"`

	// TooLong counts examples over MaxCaptureExample, which are not sent.
	TooLong int64 `json:"too_long"`
	// RuleNanos is the time spent on the rule over RuleRuns requests.
	RuleNanos int64 `json:"rule_nanos"`
	RuleRuns  int64 `json:"rule_runs"`
}

// CaptureReport is what an edge posts every second.
type CaptureReport struct {
	Instance string `json:"instance"`
	// Run is new each time an edge joins, so totals that start again at zero
	// are added to the earlier ones instead of replacing them.
	Run string `json:"run"`
	// Problem is why this edge checks nothing; "" while it does.
	Problem  string           `json:"problem,omitempty"`
	Counts   CaptureCounts    `json:"counts"`
	Examples []CaptureExample `json:"examples,omitempty"`
}

// captureJob is what a finished request leaves for the worker. The header and
// URL are the request's own: the edge changes only the outgoing copy, and
// net/http hands each request new ones. The body and the connection are never
// kept.
type captureJob struct {
	at      time.Time
	rec     accessRecord
	client  client
	header  http.Header
	url     *url.URL
	claims  map[string][]string
	loc     *localeResolver
	bots    *expr.IPSet
	lists   *expr.IPLists
	reason  reason
	refused bool
	trusted bool
	// hit is set when the live version of the tested rule matched.
	hit bool
	// noHeaders is set when the header rules did not run. A log line can't tell:
	// a body over the limit is refused before them when its length is declared,
	// and after them when it is not.
	noHeaders bool
}

// capture is one capture this edge joined. Requests touch only the atomics and
// the queue; everything else belongs to the worker.
type capture struct {
	id, run string
	phase   expr.Phase
	rule    string
	// base and until are the deadline: until is nanoseconds after base, so it
	// is compared on the monotonic clock.
	base  time.Time
	until atomic.Int64
	// lapsed is set when the capture ended because admin stopped confirming it,
	// so hearing of it again joins anew.
	lapsed atomic.Bool
	cancel context.CancelFunc
	// done is closed when its run has returned.
	done chan struct{}

	jobs chan captureJob
	// open and kept are the checks left in this second. Only the worker refills
	// them, so a worker that stops also stops the hand-over.
	open, kept                                     atomic.Int64
	arrived, early, live, overLimit, busy, dropped atomic.Int64

	worker captureWorker
}

// ends moves the deadline to at.
func (c *capture) ends(at time.Time) { c.until.Store(int64(at.Sub(c.base))) }

func (c *capture) over(now time.Time) bool { return now.Sub(c.base) >= time.Duration(c.until.Load()) }

// offer hands a finished request to the worker, or counts why it does not. It
// takes no lock and never waits.
func (c *capture) offer(e *Edge, st *reqState, r *http.Request, elapsed time.Duration, action, by string) {
	at := st.start.Add(elapsed)
	if c.over(at) {
		return
	}
	c.arrived.Add(1)
	if !st.resolved {
		c.early.Add(1)
		return
	}
	hit := c.hit(st)
	if hit {
		c.live.Add(1)
	}
	if e.m.inflight.Load() > int64(e.store.load().maxInflight/2) {
		c.busy.Add(1)
		return
	}
	if (!hit || !takeOne(&c.kept)) && !takeOne(&c.open) {
		c.overLimit.Add(1)
		return
	}
	select {
	case c.jobs <- captureJob{
		at: at, rec: e.alog.record(st, r, elapsed, action, by), client: st.client, header: r.Header, url: r.URL,
		claims: st.fields.claims, loc: st.fields.loc, bots: st.fields.bots, lists: st.fields.lists,
		reason: st.reason, refused: st.rejected, trusted: st.set.allowed(), hit: hit, noHeaders: st.hdrMatch == nil,
	}:
	default:
		c.dropped.Add(1)
	}
}

// takeOne takes one check if any is left. The first look keeps a spent limit to
// a read, so busy cores don't pass one cache line around.
func takeOne(n *atomic.Int64) bool { return n.Load() > 0 && n.Add(-1) >= 0 }

// hit reports whether the live version of the tested rule matched. For a
// rate-limit rule that means it was checked.
func (c *capture) hit(st *reqState) bool {
	cfg := st.ver.c.Config
	switch c.phase {
	case expr.PhaseRateLimit:
		return slices.ContainsFunc(st.rlIdx[:st.nRL], func(i int) bool { return cfg.RateLimitRules[i].ID == c.rule })
	case expr.PhaseRequestHeaders:
		return slices.ContainsFunc(st.hdrMatch, func(i int) bool { return cfg.RequestHeaderRules[i].ID == c.rule })
	}
	return slices.ContainsFunc(st.matched, func(i int) bool { return cfg.ConfigRules[i].ID == c.rule })
}

// capturer joins and leaves captures as admin's ban sync answers say.
type capturer struct {
	p     *poller
	edge  *Edge
	every time.Duration
	// cur is the last capture heard of, also after it ended here, so an edge
	// that can't check it doesn't join again and again. Only follow uses it.
	cur *capture
	// last is the done of the newest run, so runs never overlap: a compile
	// can't be cut short, and an old one must not replace a newer capture.
	last chan struct{}
	wg   sync.WaitGroup
}

// follow takes one ban sync answer, asked for at asked.
func (cp *capturer) follow(ctx context.Context, o *CaptureOffer, asked time.Time) {
	if o == nil {
		cp.leave()
		return
	}
	valid := asked.Add(min(time.Duration(o.ValidMS)*time.Millisecond, CaptureValid))
	if cp.cur != nil && cp.cur.id == o.ID {
		cp.cur.ends(valid)
		if !cp.cur.lapsed.Load() {
			return
		}
	}
	cp.leave()
	ctx, cancel := context.WithCancel(ctx)
	c := &capture{id: o.ID, run: rand.Text(), base: asked, cancel: cancel, done: make(chan struct{}), jobs: make(chan captureJob, captureQueue)}
	c.ends(valid)
	before := cp.last
	cp.cur, cp.last = c, c.done
	cp.wg.Go(func() {
		defer close(c.done)
		defer cancel()
		if before != nil {
			<-before
		}
		cp.run(ctx, c)
	})
}

// leave ends the current capture at once.
func (cp *capturer) leave() {
	if cp.cur == nil {
		return
	}
	cp.cur.cancel()
	cp.edge.capture.CompareAndSwap(cp.cur, nil)
	cp.cur = nil
}

// errCaptureGone is admin saying the capture has ended.
var errCaptureGone = errors.New("the capture has ended")

// run fetches the draft, compiles it and serves the capture until it ends.
func (cp *capturer) run(ctx context.Context, c *capture) {
	defer cp.edge.capture.CompareAndSwap(c, nil)
	asked := cp.edge.now()
	d, err := cp.fetch(ctx, c)
	if err != nil {
		// Heard of again, it is tried again.
		c.lapsed.Store(!errors.Is(err, errCaptureGone))
		cp.p.log.Warn("live capture not joined", "capture", c.id, "error", err.Error())
		return
	}
	c.phase, c.rule = d.Phase, d.Rule
	latest := asked.Add(min(time.Duration(d.LeftMS)*time.Millisecond, CaptureMax))
	cp.try(c, "This edge could not prepare the draft.", func() { c.worker.problem = c.prepare(d, cp.p.dep, cp.edge.alog) })
	if c.worker.problem == "" {
		c.refill(cp.p.store.load())
		cp.edge.capture.Store(c)
	}
	cp.p.log.Info("live capture started", "capture", c.id, "rule", c.rule, "problem", c.worker.problem)
	defer cp.p.log.Info("live capture ended", "capture", c.id)
	cp.serve(ctx, c, latest)
}

// try runs one step of the worker. A panic ends the checks on this edge, not
// the process, and the page is told.
func (cp *capturer) try(c *capture, problem string, f func()) {
	ok := false
	guard(cp.p.m, cp.p.log, "live capture", func() { f(); ok = true })
	if !ok {
		c.worker.problem = problem
		cp.edge.capture.CompareAndSwap(c, nil)
		c.drain()
	}
}

// drain lets go of the requests still waiting, and takes no more.
func (c *capture) drain() {
	c.open.Store(0)
	c.kept.Store(0)
	for {
		select {
		case <-c.jobs:
		default:
			return
		}
	}
}

// serve checks what requests hand over and reports once a second, also when
// there is nothing to check, so admin knows which edges take part.
func (cp *capturer) serve(ctx context.Context, c *capture, latest time.Time) {
	t := time.NewTicker(cp.every)
	defer t.Stop()
	w := &c.worker
	// The last capture is remembered after it ends; its policy and requests
	// are not.
	defer func() {
		c.drain()
		*w = captureWorker{}
	}()
	for {
		jobs := c.jobs
		if w.spent >= captureWork {
			// Nothing more this second, and nothing more handed over.
			c.open.Store(0)
			c.kept.Store(0)
			jobs = nil
		}
		select {
		case <-ctx.Done():
			return
		case j := <-jobs:
			start := time.Now()
			cp.try(c, "The check failed on this edge.", func() { c.check(j) })
			w.spent += time.Since(start)
		case <-t.C:
			now := cp.edge.now()
			if !now.Before(latest) {
				return
			}
			if c.over(now) {
				c.lapsed.Store(true)
				return
			}
			if w.problem == "" {
				c.refill(cp.p.store.load())
			}
			if errors.Is(cp.report(ctx, c), errCaptureGone) {
				return
			}
		}
	}
}

// refill starts a new second. While the live policy has the rule, most checks
// are kept for the requests it matched; a new rule has none to keep them for.
func (c *capture) refill(ld *loaded) {
	kept := int64(0)
	if hasRule(ld.active.c.Config, c.phase, c.rule) {
		kept = captureKept
	}
	c.kept.Store(kept)
	c.open.Store(CaptureChecks - kept)
	c.worker.spent, c.worker.sent = 0, [numCaptureClasses]int{}
}

func hasRule(c *snapshot.Config, phase expr.Phase, id string) bool {
	switch phase {
	case expr.PhaseRateLimit:
		return slices.ContainsFunc(c.RateLimitRules, func(r snapshot.RateLimitRule) bool { return r.ID == id })
	case expr.PhaseRequestHeaders:
		return slices.ContainsFunc(c.RequestHeaderRules, func(r snapshot.HeaderRule) bool { return r.ID == id })
	}
	return slices.ContainsFunc(c.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID == id })
}

func (cp *capturer) request(ctx context.Context, method, id, suffix string, body io.Reader) (*http.Response, error) {
	// AdminURL was validated at startup, so the request can't fail to build.
	req, _ := http.NewRequestWithContext(ctx, method, cp.p.cfg.AdminURL.JoinPath("v1", "capture", url.PathEscape(id), url.PathEscape(suffix)).String(), body)
	req.Header.Set("Authorization", "Bearer "+cp.p.cfg.ServiceToken)
	req.Header.Set("Content-Type", "application/json")
	// A new connection each time: with two admin replicas, each then gets a
	// share of every edge's examples.
	req.Close = true
	resp, err := cp.p.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}
	_ = resp.Body.Close()
	// Only 410 is final. A 404 is an admin replica from before live captures,
	// while admin is being updated.
	if resp.StatusCode == http.StatusGone {
		return nil, errCaptureGone
	}
	return nil, fmt.Errorf("admin answered %d", resp.StatusCode)
}

func (cp *capturer) fetch(ctx context.Context, c *capture) (d CaptureDraft, err error) {
	resp, err := cp.request(ctx, http.MethodGet, c.id, "", nil)
	if err != nil {
		return d, err
	}
	defer func() { _ = resp.Body.Close() }()
	return d, json.NewDecoder(io.LimitReader(resp.Body, snapshot.MaxEnvelopeBytes)).Decode(&d)
}

// report posts the totals and the examples since the last report. A report
// admin doesn't take loses its examples, never counts.
func (cp *capturer) report(ctx context.Context, c *capture) error {
	rep := CaptureReport{Instance: cp.p.cfg.Instance, Run: c.run, Problem: c.worker.problem, Counts: c.counts(), Examples: c.worker.examples}
	c.worker.examples = nil
	b, _ := json.Marshal(rep) // only marshalable fields
	ctx, cancel := context.WithTimeout(ctx, captureSendTimeout)
	defer cancel()
	resp, err := cp.request(ctx, http.MethodPost, c.id, "results", bytes.NewReader(b))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c *capture) counts() CaptureCounts {
	n := c.worker.counts
	n.Arrived, n.Early, n.Live = c.arrived.Load(), c.early.Load(), c.live.Load()
	n.OverLimit, n.Busy, n.Behind = c.overLimit.Load(), c.busy.Load(), c.dropped.Load()
	return n
}
