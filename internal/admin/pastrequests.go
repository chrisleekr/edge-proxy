package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// maxPastedLines bounds one paste of access lines.
const maxPastedLines = 100

func (s *Server) pastRequestRoutes() {
	s.handle("GET /api/past-requests", "config.read", s.pastRequestSources)
	s.handle("POST /api/past-requests", "config.publish", seesTraffic(s.checkPastRequests))
}

// pastAnswer is what a draft rule would have done with past requests. Nothing
// of it is stored.
type pastAnswer struct {
	Conditions []string `json:"conditions"`
	// NewRule is set when the live policy has no rule with this ID.
	NewRule bool `json:"new_rule"`
	// Checked are the lines the rule was checked on. Early counts requests
	// refused before any rule ran, NoQuery those of the checked lines that had a
	// query and don't hold it, and Unusable what is no access line.
	Checked  int64 `json:"checked"`
	Early    int64 `json:"early"`
	NoQuery  int64 `json:"no_query"`
	Unusable int64 `json:"unusable"`
	TooLong  int64 `json:"too_long"`
	// Counts has the names of a live capture's counts. They are lines.
	Counts   map[string]int64      `json:"counts"`
	Examples []edge.CaptureExample `json:"examples"`
	// Log is what was searched, absent for pasted lines. Estimates are the
	// requests behind Counts, when lines stand for more than one.
	Log       *pastLog          `json:"log,omitempty"`
	Estimates map[string]figure `json:"estimates,omitempty"`
}

// pastRequestSources serves GET /api/past-requests: the settings a search in
// Datadog still needs, none when it can be used.
func (s *Server) pastRequestSources(w http.ResponseWriter, _ *http.Request, _ *principal) error {
	missing := []string{}
	if s.cfg.Datadog.API == "" {
		missing = append(missing, "DATADOG_SITE", "DATADOG_API_KEY_FILE", "DATADOG_APP_KEY_FILE")
	}
	if s.cfg.Datadog.EdgeLogs == "" {
		missing = append(missing, "DATADOG_EDGE_LOGS_QUERY")
	}
	return writeJSON(w, http.StatusOK, map[string]any{"missing": missing})
}

// checkPastRequests serves POST /api/past-requests.
func (s *Server) checkPastRequests(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Config *snapshot.Config `json:"config"`
		Phase  expr.Phase       `json:"phase"`
		Rule   string           `json:"rule"`
		// Lines are access lines as text, one to a line. Without them the last
		// Hours are searched, or From to To.
		Lines string     `json:"lines"`
		Hours int        `json:"hours"`
		From  *time.Time `json:"from"`
		To    *time.Time `json:"to"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	searched := in.Hours != 0 || in.From != nil || in.To != nil
	var search *pastSearch
	if searched {
		l, err := s.pastRange(in.Hours, in.From, in.To)
		if err != nil {
			return err
		}
		if in.Lines != "" {
			return fail(http.StatusUnprocessableEntity, "give lines, or hours, or from and to")
		}
		search = &pastSearch{phase: in.Phase, rule: in.Rule, log: l}
	}
	var lines []string
	for l := range strings.Lines(in.Lines) {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if !searched && (len(lines) == 0 || len(lines) > maxPastedLines) {
		return fail(http.StatusUnprocessableEntity, fmt.Sprintf("paste 1 to %d log lines, each on a line of its own", maxPastedLines))
	}
	// A hung Postgres must not hold the one search there is at a time.
	ctx, cancel := context.WithTimeout(r.Context(), s.pastTimeout+flushTimeout)
	defer cancel()
	draft, _, conditions, err := s.testedDraft(ctx, in.Config, in.Phase, in.Rule)
	if err != nil {
		return err
	}
	live, err := s.activeConfig(ctx, s.db)
	if err != nil {
		return err
	}
	var loadErr error
	check, problem := edge.NewLineCheck(draft, in.Phase, in.Rule, s.pastVersions(ctx, &loadErr))
	if problem != "" {
		return fail(http.StatusUnprocessableEntity, problem)
	}
	if search != nil {
		search.check, search.draft, search.live = check, draft.Config, live
		if err := s.searchPast(ctx, p, search); err != nil {
			return err
		}
	}
	for _, l := range lines {
		check.Check([]byte(l), time.Time{})
	}
	if loadErr != nil {
		return loadErr
	}
	a := pastResult(check.Result(), conditions)
	a.NewRule = isNewRule(live, in.Phase, in.Rule)
	if search != nil {
		a.Log = &search.log
		if l := search.log; l.Rate > 0 && !l.Partial && (l.Check == logComplete || l.Check == logTooFew) {
			a.Estimates = pastEstimates(check.Result(), l.Rate)
		}
	}
	return writeJSON(w, http.StatusOK, a)
}

// pastRange is the range to search. It ends a few minutes ago.
func (s *Server) pastRange(hours int, from, to *time.Time) (l pastLog, err error) {
	if s.cfg.Datadog.EdgeLogs == "" {
		return l, fail(http.StatusConflict, "admin has no access to the logs in Datadog; set DATADOG_SITE, its keys and DATADOG_EDGE_LOGS_QUERY")
	}
	end := s.now().Add(-pastSettles).Truncate(time.Minute)
	switch {
	case from == nil && to == nil && hours >= 1 && hours <= pastMaxHours:
		return pastLog{From: end.Add(-time.Duration(hours) * time.Hour), To: end}, nil
	case hours == 0 && from != nil && to != nil && from.Before(*to) && !to.After(end) && to.Sub(*from) <= pastMaxHours*time.Hour:
		return pastLog{From: *from, To: *to}, nil
	}
	return l, fail(http.StatusUnprocessableEntity, fmt.Sprintf("give hours from 1 to %d, or from and to at most that far apart and %s ago", pastMaxHours, pastSettles))
}

// searchPast runs one search and records who read visitors' requests.
func (s *Server) searchPast(ctx context.Context, p *principal, search *pastSearch) error {
	if !s.pastBusy.CompareAndSwap(false, true) {
		return fail(http.StatusConflict, "another search is running; try again in a few seconds")
	}
	defer s.pastBusy.Store(false)
	ctx, cancel := context.WithTimeout(ctx, s.pastTimeout)
	defer cancel()
	readErr := s.readPast(ctx, search)
	// Also when the person has left: the lines were read for them.
	actx, cancelAudit := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancelAudit()
	err := pgx.BeginFunc(actx, s.db, func(tx pgx.Tx) error {
		return admindb.Audit(actx, tx, s.cfg.Audit, s.now, admindb.Event{Actor: p.actor, Action: "past_requests.search", Target: "rule " + search.rule,
			Details: map[string]any{"phase": search.phase, "from": search.log.From, "to": search.log.To, "lines": search.log.Lines}})
	})
	if err = errors.Join(readErr, err); err != nil {
		return err
	}
	return s.weighPast(ctx, search)
}

func pastEstimates(res edge.LineResult, rate float64) map[string]figure {
	w, n := pastCounts(res.Written), pastCounts(res.Sampled)
	out := map[string]figure{}
	for k := range w {
		out[k] = estimate(w[k], n[k], rate)
	}
	return out
}

func pastCounts(c edge.CaptureCounts) map[string]int64 {
	return map[string]int64{"matched": c.Matched, "unmatched": c.Unmatched, "unknown": c.Unknown, "unmatch": c.Unmatch,
		"would_block": c.WouldBlock, "refused": c.Refused, "would_unblock": c.WouldUnblock, "through": c.Through, "untold": c.Untold}
}

// pastVersions compiles the stored versions lines were decided by. One that is
// not here, or no longer valid in this deployment, is nil. A failed query ends
// up in failed: without the version an answer could be wrong, not only missing.
func (s *Server) pastVersions(ctx context.Context, failed *error) func(int64) *snapshot.Compiled {
	return func(v int64) *snapshot.Compiled {
		vr, err := s.loadVersion(ctx, s.db, v)
		if p, ok := errors.AsType[*problem](err); ok && p.Status == http.StatusNotFound {
			return nil
		}
		if err != nil {
			*failed = err
			return nil
		}
		c, _, errs := snapshot.Compile(&vr.Config, s.cfg.Deployment)
		if errs != nil {
			return nil
		}
		return c
	}
}

func pastResult(res edge.LineResult, conditions []string) pastAnswer {
	a := pastAnswer{Conditions: conditions, Early: res.Early, NoQuery: res.NoQuery, Unusable: res.Unusable, Examples: res.Examples}
	if a.Examples == nil {
		a.Examples = []edge.CaptureExample{}
	}
	w, n := res.Written, res.Sampled
	a.Checked, a.TooLong = w.Checked+n.Checked, w.TooLong+n.TooLong
	a.Counts = pastCounts(w)
	for k, v := range pastCounts(n) {
		a.Counts[k] += v
	}
	return a
}
