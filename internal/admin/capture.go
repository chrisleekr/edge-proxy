package admin

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// A live capture checks a draft rule on requests as they arrive at the edges,
// for the one page that is open on it. Edges learn of it in the ban sync and
// stop when they no longer hear of it. The database clock decides when it is
// over, so replicas agree.
const (
	// captureLease is how long a capture outlives the page's last request.
	captureLease = 10 * time.Second
	// captureSlots bounds the edge reports taken at once. The rest are refused:
	// an edge then drops its examples and keeps its totals.
	captureSlots = 4
	// maxCaptureReport fits the examples an edge sends in a second.
	maxCaptureReport = 256 << 10
	// maxCaptureProblem cuts why an edge can't check the draft.
	maxCaptureProblem = 1024
	// maxCaptureBytes bounds the requests held in memory.
	maxCaptureBytes = 4 << 20
	// captureFresh: an edge that reported within it is checking.
	captureFresh = "5 seconds"
	// captureOn is a capture the edges may run. It never runs next to a canary:
	// edges hold two policies then, and a third could be too much memory.
	captureOn = "ended_at IS NULL AND lease_ends > now() AND ends_at > now() AND NOT EXISTS (SELECT 1 FROM canary)"
)

// captureKeeps is how many of the newest requests are held of each class.
var captureKeeps = map[string]int{"change": 100, "match": 100, "no_match": 50, "unknown": 50}

// pageReasons are why a page says it stops.
var pageReasons = []string{"stopped", "page_gone", "background"}

func (s *Server) captureRoutes() {
	s.handle("GET /api/capture", "config.read", s.getCapture)
	s.handle("POST /api/capture", "config.publish", seesTraffic(s.startCapture))
	s.handle("POST /api/capture/{id}/results", "config.publish", seesTraffic(s.captureResults))
	s.handle("POST /api/capture/{id}/stop", "config.publish", s.stopCapture)
	s.handle("GET /v1/capture/{id}", permEdge, s.captureDraft)
	s.handle("POST /v1/capture/{id}/results", permEdge, s.takeCaptureReport)
}

// seesTraffic also asks for stats.read: a capture shows visitors' requests,
// which a token that may only publish has no business reading.
func seesTraffic(h handlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, p *principal) error {
		if !p.can("stats.read") {
			return errForbidden
		}
		return h(w, r, p)
	}
}

// captureStore holds the requests of the running capture that edges sent to
// this replica.
type captureStore struct {
	slots chan struct{}

	mu   sync.Mutex
	id   string
	seq  int64
	held map[string][]heldExample
	size int
}

type heldExample struct {
	Seq     int64           `json:"seq"`
	Edge    string          `json:"edge"`
	Example json.RawMessage `json:"example"`
}

// add keeps an example of capture id, and drops the oldest over the limits.
func (c *captureStore) add(id, instance, class string, example []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.id != id {
		c.id, c.held, c.size = id, map[string][]heldExample{}, 0
	}
	c.seq++
	c.held[class] = append(c.held[class], heldExample{c.seq, instance, example})
	c.size += len(example)
	if len(c.held[class]) > captureKeeps[class] {
		c.drop(class)
	}
	for c.size > maxCaptureBytes {
		// The class that holds the most gives way, so a flood of one kind
		// doesn't push out the few of another.
		most, bytes := "", -1
		for k, held := range c.held {
			n := 0
			for _, h := range held {
				n += len(h.Example)
			}
			if n > bytes {
				most, bytes = k, n
			}
		}
		c.drop(most)
	}
}

func (c *captureStore) drop(class string) {
	c.size -= len(c.held[class][0].Example)
	c.held[class] = slices.Delete(c.held[class], 0, 1)
}

// since is what capture id got after seq, in order.
func (c *captureStore) since(id string, seq int64) []heldExample {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []heldExample{}
	if c.id != id {
		return out
	}
	for _, held := range c.held {
		for _, h := range held {
			if h.Seq > seq {
				out = append(out, h)
			}
		}
	}
	slices.SortFunc(out, func(a, b heldExample) int { return cmp.Compare(a.Seq, b.Seq) })
	return out
}

// forget drops everything held, unless it belongs to capture keep.
func (c *captureStore) forget(keep string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.id != keep {
		c.id, c.held, c.size = "", nil, 0
	}
}

// captureOffer is what a ban sync answer says about a running capture. A
// failure here only means no edge joins: it never fails the ban sync.
func (s *Server) captureOffer(ctx context.Context) *edge.CaptureOffer {
	// An edge gives a ban sync 5 seconds, so a table that is locked must not
	// take them.
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var o edge.CaptureOffer
	err := s.edgeDB.QueryRow(ctx, "SELECT id, floor(extract(epoch FROM least(lease_ends, ends_at) - now()) * 1000)::bigint FROM live_captures WHERE "+captureOn).Scan(&o.ID, &o.ValidMS)
	if err == nil {
		return &o
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		s.log.Warn("live capture not offered", "error", err.Error())
	}
	return nil
}

// errCaptureOver answers an edge with 410: a 404 is what a replica from before
// captures says, and an edge tries again after that one.
var errCaptureOver = fail(http.StatusGone, "the capture has ended")

// captureDraft serves GET /v1/capture/{id}.
func (s *Server) captureDraft(w http.ResponseWriter, r *http.Request, _ *principal) error {
	var d edge.CaptureDraft
	var draft string
	err := s.edgeDB.QueryRow(r.Context(), "SELECT phase, rule, floor(extract(epoch FROM ends_at - now()) * 1000)::bigint, draft FROM live_captures WHERE id = $1 AND "+captureOn,
		r.PathValue("id")).Scan(&d.Phase, &d.Rule, &d.LeftMS, &draft)
	if errors.Is(err, pgx.ErrNoRows) {
		return errCaptureOver
	}
	if err != nil {
		return err
	}
	d.Config = json.RawMessage(draft)
	return writeJSON(w, http.StatusOK, d)
}

// takeCaptureReport serves POST /v1/capture/{id}/results.
func (s *Server) takeCaptureReport(w http.ResponseWriter, r *http.Request, _ *principal) error {
	select {
	case s.captures.slots <- struct{}{}:
		defer func() { <-s.captures.slots }()
	default:
		return fail(http.StatusTooManyRequests, "busy; the next report has the totals")
	}
	// Counts and examples are kept as they were sent: a newer edge may add to
	// them, and the page shows what it knows.
	var in struct {
		Instance string            `json:"instance"`
		Run      string            `json:"run"`
		Problem  string            `json:"problem"`
		Counts   map[string]int64  `json:"counts"`
		Examples []json.RawMessage `json:"examples"`
	}
	if err := decodeOne(json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCaptureReport)), &in, "invalid capture report"); err != nil {
		return err
	}
	for name, v := range map[string]string{"instance": in.Instance, "run": in.Run} {
		if v == "" || len(v) > 128 || strings.ContainsRune(v, 0) {
			return fail(http.StatusUnprocessableEntity, name+" must be 1 to 128 characters, without NUL")
		}
	}
	if in.Counts == nil || len(in.Counts) > 64 {
		return fail(http.StatusUnprocessableEntity, "counts must have 1 to 64 entries")
	}
	// Postgres text holds neither NUL nor half a character.
	if len(in.Problem) > maxCaptureProblem {
		in.Problem = in.Problem[:maxCaptureProblem]
	}
	in.Problem = strings.ToValidUTF8(strings.ReplaceAll(in.Problem, "\x00", ""), "")
	classes := make([]string, len(in.Examples))
	for i, e := range in.Examples {
		var x struct {
			Class string `json:"class"`
		}
		if err := json.Unmarshal(e, &x); err != nil || captureKeeps[x.Class] == 0 || len(e) > edge.MaxCaptureExample {
			return fail(http.StatusUnprocessableEntity, fmt.Sprintf("examples[%d] has no known class or is over %d bytes", i, edge.MaxCaptureExample))
		}
		classes[i] = x.Class
	}
	id := r.PathValue("id")
	tag, err := s.edgeDB.Exec(r.Context(), `INSERT INTO live_capture_edges (capture, instance, run, problem, counts)
		SELECT id, $2, $3, $4, $5 FROM live_captures WHERE id = $1 AND `+captureOn+`
		ON CONFLICT (capture, instance, run) DO UPDATE SET problem = EXCLUDED.problem, counts = EXCLUDED.counts, reported_at = now()`,
		id, in.Instance, in.Run, in.Problem, in.Counts)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errCaptureOver
	}
	for i, e := range in.Examples {
		s.captures.add(id, in.Instance, classes[i], e)
	}
	return writeJSON(w, http.StatusOK, struct{}{})
}

// captureRow is one capture as people see it.
type captureRow struct {
	ID        string     `json:"id"`
	By        string     `json:"by"`
	Phase     expr.Phase `json:"phase"`
	Rule      string     `json:"rule"`
	StartedAt time.Time  `json:"started_at"`
	EndsAt    time.Time  `json:"ends_at"`
}

const captureCols = "id, username, phase, rule, started_at, ends_at"

func scanCapture(row pgx.Row) (*captureRow, error) {
	var c captureRow
	err := row.Scan(&c.ID, &c.By, &c.Phase, &c.Rule, &c.StartedAt, &c.EndsAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

// getCapture says who runs a capture now, so the next person can ask them or
// take over.
func (s *Server) getCapture(w http.ResponseWriter, r *http.Request, _ *principal) error {
	c, err := scanCapture(s.db.QueryRow(r.Context(), "SELECT "+captureCols+" FROM live_captures WHERE "+captureOn))
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"capture": c})
}

// startCapture serves POST /api/capture.
func (s *Server) startCapture(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Config *snapshot.Config `json:"config"`
		Phase  expr.Phase       `json:"phase"`
		Rule   string           `json:"rule"`
		// TakeOver is the capture of another person or page that this one ends.
		TakeOver string `json:"take_over"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	compiled, adopted, conditions, err := s.testedDraft(ctx, in.Config, in.Phase, in.Rule)
	if err != nil {
		return err
	}
	active, err := s.activeConfig(ctx, s.db)
	if err != nil {
		return err
	}
	if active == nil {
		return fail(http.StatusConflict, "nothing is published yet, so no edge serves traffic")
	}
	draft, err := json.Marshal(compiled.Config)
	if err != nil {
		return err
	}
	// Neither is compiled: compiling reads an older schema as the current one,
	// which would show as changes nobody made.
	changes := semanticDiff(active, withOverlay(in.Config, active, adopted, s.now()))
	var c *captureRow
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// First, as every transaction that starts or ends a capture does, so
		// two of them never wait for each other.
		if err := admindb.LockAudit(ctx, tx); err != nil {
			return err
		}
		if can, err := loadCanary(ctx, tx); err != nil {
			return err
		} else if can != nil {
			return fail(http.StatusConflict, "a canary is running; finish or stop it first")
		}
		running, err := scanCapture(tx.QueryRow(ctx, "SELECT "+captureCols+" FROM live_captures WHERE "+captureOn))
		if err != nil {
			return err
		}
		if running != nil {
			if in.TakeOver != running.ID {
				return fail(http.StatusConflict, fmt.Sprintf("%s is testing rule %s; only one test runs at a time", running.By, running.Rule))
			}
			if err := s.endCapture(ctx, tx, "taken_over", p.actor, p.username); err != nil {
				return err
			}
		} else if err := s.endOver(ctx, tx); err != nil {
			return err
		}
		c, err = scanCapture(tx.QueryRow(ctx, `INSERT INTO live_captures (id, user_id, username, phase, rule, draft, lease_ends, ends_at)
			VALUES ($1, $2, $3, $4, $5, $6, now() + $7::interval, now() + $8::interval) RETURNING `+captureCols,
			rand.Text(), p.userID, p.username, in.Phase, in.Rule, string(draft), captureLease, edge.CaptureMax))
		if err != nil {
			return err
		}
		return admindb.Audit(ctx, tx, s.cfg.Audit, s.now, admindb.Event{Actor: p.actor, Action: "capture.start", Target: "rule " + in.Rule,
			Details: map[string]any{"capture": c.ID, "phase": in.Phase, "live_version": active.Version, "changes": changes}})
	})
	if err != nil {
		return dbProblem(err)
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"capture": c, "conditions": conditions, "new_rule": isNewRule(active, in.Phase, in.Rule)})
}

// isNewRule reports that live has no rule with this ID, so a test compares the
// rule with nothing. live is nil when nothing is published.
func isNewRule(live *snapshot.Config, phase expr.Phase, rule string) bool {
	if live == nil {
		return true
	}
	_, ok := ruleExpression(live, phase, rule)
	return !ok
}

// testedDraft compiles the draft policy a test runs, and words the conditions
// of the rule it is about. adopted are the autopilot rules the saved draft has
// copies of.
func (s *Server) testedDraft(ctx context.Context, c *snapshot.Config, phase expr.Phase, rule string) (compiled *snapshot.Compiled, adopted, conditions []string, err error) {
	if c == nil {
		return nil, nil, nil, fail(http.StatusUnprocessableEntity, "config is required")
	}
	d, err := s.loadDraft(ctx, s.db, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if d != nil {
		adopted = d.Adopted
	}
	// As for a publish: with autopilot's live rules, which count towards the
	// rule limits.
	compiled, _, err = s.validateDraft(ctx, s.db, c, nil, adopted)
	if err != nil {
		return nil, nil, nil, err
	}
	node, ok := ruleExpression(compiled.Config, phase, rule)
	if !ok {
		return nil, nil, nil, fail(http.StatusUnprocessableEntity, fmt.Sprintf("the draft has no rule %q in phase %q", rule, phase))
	}
	return compiled, adopted, conditionTexts(node, compiled.Config.Global.Lists), nil
}

func ruleExpression(c *snapshot.Config, phase expr.Phase, id string) (n expr.Node, ok bool) {
	switch phase {
	case expr.PhaseConfig:
		for _, r := range c.ConfigRules {
			if r.ID == id {
				return r.Expression, true
			}
		}
	case expr.PhaseRateLimit:
		for _, r := range c.RateLimitRules {
			if r.ID == id {
				return r.Expression, true
			}
		}
	case expr.PhaseRequestHeaders:
		for _, r := range c.RequestHeaderRules {
			if r.ID == id {
				return r.Expression, true
			}
		}
	}
	return n, false
}

// conditionTexts words each condition of a rule, in the order the edges number
// them.
func conditionTexts(n expr.Node, lists map[string]expr.ValueList) []string {
	out := []string{}
	for _, c := range expr.NewExplainer(n, lists).Conditions() {
		text := expr.Render(c.Node)
		if d, ok := describeLeaf(c.Node, lists); ok {
			text = d.Text
		}
		out = append(out, text)
	}
	return out
}

// captureEdge is one edge as the page shows it.
type captureEdge struct {
	Instance string `json:"instance"`
	Checking bool   `json:"checking"`
	Problem  string `json:"problem,omitempty"`
}

// captureResults serves the open page: it renews the lease and answers with
// what is new. The page sends the last example it has of each replica, because
// the examples are held by the replica that got them.
func (s *Server) captureResults(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Seen map[string]int64 `json:"seen"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	ctx, id := r.Context(), r.PathValue("id")
	tag, err := s.db.Exec(ctx, "UPDATE live_captures SET lease_ends = now() + $3::interval WHERE id = $1 AND user_id = $2 AND "+captureOn, id, p.userID, captureLease)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if err := s.endOverCapture(ctx); err != nil {
			return err
		}
		return s.captureEnded(ctx, w, id, p)
	}
	edges, counts, err := s.captureEdges(ctx, s.db, id)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"replica": s.replica, "edges": edges, "counts": counts, "examples": s.captures.since(id, in.Seen[s.replica])})
}

// captureEnded tells the page that ran a capture why it ended.
func (s *Server) captureEnded(ctx context.Context, w http.ResponseWriter, id string, p *principal) error {
	var reason, by string
	err := s.db.QueryRow(ctx, "SELECT end_reason, ended_by FROM live_captures WHERE id = $1 AND user_id = $2 AND ended_at IS NOT NULL", id, p.userID).Scan(&reason, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(http.StatusNotFound, "no such capture of yours")
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"ended": map[string]string{"reason": reason, "by": by}})
}

// captureEdges lists the edges that are up or took part, and adds up what they
// counted.
func (s *Server) captureEdges(ctx context.Context, q querier, id string) ([]captureEdge, map[string]int64, error) {
	counts, edges := map[string]int64{}, []captureEdge{}
	at := map[string]int{}
	rows, err := q.Query(ctx, "SELECT instance FROM fleet WHERE last_seen > $1 ORDER BY instance", s.now().Add(-fleetWindow))
	if err != nil {
		return nil, nil, err
	}
	var e captureEdge
	if _, err := pgx.ForEachRow(rows, []any{&e.Instance}, func() error {
		at[e.Instance] = len(edges)
		edges = append(edges, e)
		return nil
	}); err != nil {
		return nil, nil, err
	}
	rows, err = q.Query(ctx, "SELECT instance, problem, reported_at > now() - interval '"+captureFresh+"', counts FROM live_capture_edges WHERE capture = $1 ORDER BY reported_at", id)
	if err != nil {
		return nil, nil, err
	}
	var fresh bool
	var c map[string]int64
	_, err = pgx.ForEachRow(rows, []any{&e.Instance, &e.Problem, &fresh, &c}, func() error {
		for k, n := range c {
			counts[k] += n
		}
		c = nil
		if !fresh {
			return nil
		}
		i, ok := at[e.Instance]
		if !ok {
			i = len(edges)
			at[e.Instance] = i
			edges = append(edges, captureEdge{})
		}
		e.Checking = e.Problem == ""
		edges[i] = e
		return nil
	})
	return edges, counts, err
}

// stopCapture serves POST /api/capture/{id}/stop. A page that is closing sends
// it too, as a courtesy: the lease is the guarantee.
func (s *Server) stopCapture(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if !slices.Contains(pageReasons, in.Reason) {
		return fail(http.StatusUnprocessableEntity, "reason must be one of "+strings.Join(pageReasons, ", "))
	}
	ctx, id := r.Context(), r.PathValue("id")
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := admindb.LockAudit(ctx, tx); err != nil {
			return err
		}
		var mine bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM live_captures WHERE id = $1 AND user_id = $2 AND ended_at IS NULL)", id, p.userID).Scan(&mine); err != nil || !mine {
			return err
		}
		return s.endCapture(ctx, tx, in.Reason, p.actor, p.username)
	})
	if err == nil {
		err = s.forgetCapture(ctx)
	}
	if err != nil {
		return err
	}
	return s.captureEnded(ctx, w, id, p)
}

// endOverCapture ends a capture whose page is gone, whose time is up or that a
// canary replaced, and deletes those that ended an hour ago. The leader runs
// it, and the page's own request.
func (s *Server) endOverCapture(ctx context.Context) error {
	if _, err := s.db.Exec(ctx, "DELETE FROM live_captures WHERE ended_at < now() - interval '1 hour'"); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var over bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM live_captures WHERE ended_at IS NULL AND NOT ("+captureOn+"))").Scan(&over); err != nil || !over {
			return err
		}
		if err := admindb.LockAudit(ctx, tx); err != nil {
			return err
		}
		return s.endOver(ctx, tx)
	})
}

// endOver ends a capture that is over but not ended yet. The caller holds the
// audit lock.
func (s *Server) endOver(ctx context.Context, tx pgx.Tx) error {
	var reason string
	err := tx.QueryRow(ctx, `SELECT CASE WHEN EXISTS (SELECT 1 FROM canary) THEN 'canary' WHEN ends_at <= now() THEN 'time_limit' ELSE 'page_gone' END
		FROM live_captures WHERE ended_at IS NULL AND NOT (`+captureOn+")").Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.endCapture(ctx, tx, reason, "system:capture", "")
}

// endCapture ends the running capture and writes its audit row. The caller
// holds the audit lock, so exactly one row is written.
func (s *Server) endCapture(ctx context.Context, tx pgx.Tx, reason, actor, by string) error {
	var id, rule string
	var seconds int64
	if err := tx.QueryRow(ctx, `UPDATE live_captures SET ended_at = now(), end_reason = $1, ended_by = $2, draft = NULL WHERE ended_at IS NULL
		RETURNING id, rule, extract(epoch FROM now() - started_at)::bigint`, reason, by).Scan(&id, &rule, &seconds); err != nil {
		return err
	}
	_, counts, err := s.captureEdges(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM live_capture_edges"); err != nil {
		return err
	}
	return admindb.Audit(ctx, tx, s.cfg.Audit, s.now, admindb.Event{Actor: actor, Action: "capture.stop", Target: "rule " + rule,
		Details: map[string]any{"capture": id, "reason": reason, "seconds": seconds, "counts": counts}})
}

// forgetCapture drops the requests this replica holds once their capture is no
// longer on, whichever replica ended it.
func (s *Server) forgetCapture(ctx context.Context) error {
	// It runs in the loop that flushes stats, which must not wait for a hung
	// Postgres.
	ctx, cancel := context.WithTimeout(ctx, flushTimeout)
	defer cancel()
	var id string
	err := s.db.QueryRow(ctx, "SELECT id FROM live_captures WHERE "+captureOn).Scan(&id)
	// Also when Postgres does not answer: no page can renew its lease then, and
	// visitors' requests must not stay for as long as that lasts.
	s.captures.forget(id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}
