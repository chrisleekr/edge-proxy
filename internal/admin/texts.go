package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// Limits on what a person writes about a rule or a value list, in characters.
const (
	maxHeadline   = 120
	maxWhy        = 500
	maxListGroups = 50
	maxHeading    = 60
	maxAbout      = 200
)

// ruleTexts is what a person wrote about a rule.
type ruleTexts struct {
	Headline string `json:"headline"`
	Why      string `json:"why"`
}

// listTexts gives the entries of a value list their meaning, by group.
type listTexts struct {
	Groups []listGroup `json:"groups"`
}

type listGroup struct {
	Heading string   `json:"heading"`
	About   string   `json:"about"`
	Values  []string `json:"values"`
}

// savedText is a stored text with who wrote it.
type savedText[T any] struct {
	Body      T         `json:"body"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
	Revision  int64     `json:"revision"`
}

func (s *Server) textRoutes() {
	s.handle("GET /api/texts", "config.read", s.getTexts)
	s.handle("PUT /api/rules/{id}/texts", "config.write", s.putRuleTexts)
	s.handle("PUT /api/lists/{name}/texts", "config.write", s.putListTexts)
}

func (s *Server) getTexts(w http.ResponseWriter, r *http.Request, _ *principal) error {
	rules, err := textsOf[ruleTexts](r.Context(), s.db, "rule")
	if err != nil {
		return err
	}
	lists, err := textsOf[listTexts](r.Context(), s.db, "list")
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "lists": lists})
}

func textsOf[T any](ctx context.Context, q querier, kind string) (map[string]savedText[T], error) {
	rows, err := q.Query(ctx, "SELECT name, body, updated_by, updated_at, revision FROM policy_texts WHERE kind = $1", kind)
	if err != nil {
		return nil, err
	}
	out := map[string]savedText[T]{}
	var name string
	var t savedText[T]
	_, err = pgx.ForEachRow(rows, []any{&name, &t.Body, &t.UpdatedBy, &t.UpdatedAt, &t.Revision}, func() error {
		out[name] = t
		t = savedText[T]{}
		return nil
	})
	return out, err
}

// textProblem says what is wrong with s as a text of at most limit characters.
func textProblem(s string, limit int, lines bool) string {
	if lines {
		s = strings.ReplaceAll(s, "\n", " ")
	}
	switch {
	case utf8.RuneCountInString(s) > limit:
		return fmt.Sprintf("must be at most %d characters", limit)
	case expr.HasControl(s):
		return "contains control characters"
	}
	return ""
}

func (s *Server) putRuleTexts(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		ruleTexts
		Revision int64 `json:"revision"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	t := ruleTexts{Headline: strings.TrimSpace(in.Headline), Why: strings.TrimSpace(in.Why)}
	return s.putTexts(w, r, p, "rule", id, in.Revision, t, func(configs []*snapshot.Config) (bool, []expr.Issue) {
		var errs []expr.Issue
		addProblem(&errs, "headline", textProblem(t.Headline, maxHeadline, false))
		addProblem(&errs, "why", textProblem(t.Why, maxWhy, true))
		for _, c := range configs {
			if hasRule(c, id) {
				return true, errs
			}
		}
		return false, nil
	})
}

func (s *Server) putListTexts(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		listTexts
		Revision int64 `json:"revision"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	t := listTexts{Groups: []listGroup{}}
	for _, g := range in.Groups {
		t.Groups = append(t.Groups, listGroup{Heading: strings.TrimSpace(g.Heading), About: strings.TrimSpace(g.About), Values: orEmpty(g.Values)})
	}
	return s.putTexts(w, r, p, "list", name, in.Revision, t, func(configs []*snapshot.Config) (bool, []expr.Issue) {
		known := false
		holds := map[string]bool{}
		for _, c := range configs {
			if l, ok := c.Global.Lists[name]; ok {
				known = true
				for _, v := range l.Values {
					holds[v] = true
				}
			}
		}
		var errs []expr.Issue
		if len(t.Groups) > maxListGroups {
			addProblem(&errs, "groups", fmt.Sprintf("must be at most %d groups", maxListGroups))
			return known, errs
		}
		for i, g := range t.Groups {
			at := fmt.Sprintf("groups[%d]", i)
			if g.Heading == "" {
				addProblem(&errs, at+".heading", "must not be empty")
			}
			addProblem(&errs, at+".heading", textProblem(g.Heading, maxHeading, false))
			addProblem(&errs, at+".about", textProblem(g.About, maxAbout, false))
		}
		if len(errs) > 0 {
			return known, errs
		}
		// One problem per group, and only once the headings they quote are
		// known to be short: a request can repeat an entry a million times.
		in := map[string]int{} // the group an entry is in
		for i, g := range t.Groups {
			for _, v := range g.Values {
				msg := ""
				if first, dup := in[v]; dup {
					msg = fmt.Sprintf("%q is already under %s", v, quote(t.Groups[first].Heading))
				} else if !holds[v] {
					msg = fmt.Sprintf("%q is not in the list", v)
				}
				if msg != "" {
					addProblem(&errs, fmt.Sprintf("groups[%d].values", i), msg)
					break
				}
				in[v] = i
			}
		}
		return known, errs
	})
}

func addProblem(errs *[]expr.Issue, path, msg string) {
	if msg != "" {
		*errs = append(*errs, expr.Issue{Path: path, Msg: msg})
	}
}

func hasRule(c *snapshot.Config, id string) bool {
	for _, rules := range rulesOf(c) {
		for _, x := range rules {
			if x.id == id {
				return true
			}
		}
	}
	return false
}

// putTexts stores body for a rule or a list that is in the draft or live, if
// nobody saved it since revision. check gets the draft and the live version.
func (s *Server) putTexts(w http.ResponseWriter, r *http.Request, p *principal, kind, name string, revision int64, body any, check func([]*snapshot.Config) (bool, []expr.Issue)) error {
	ctx := r.Context()
	var saved int64
	err := s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		var configs []*snapshot.Config
		// Locked, so a draft save that renames name either copies this text or
		// is seen here: a text saved in between would stay on the old name.
		d, err := s.loadDraft(ctx, tx, true)
		if err != nil {
			return admindb.Event{}, err
		}
		if d != nil {
			configs = append(configs, &d.Config)
		}
		active, err := s.activeConfig(ctx, tx)
		if err != nil {
			return admindb.Event{}, err
		}
		if active != nil {
			configs = append(configs, active)
		}
		known, errs := check(configs)
		if !known {
			return admindb.Event{}, fail(http.StatusNotFound, fmt.Sprintf("no %s %s in the draft or the live version", kind, name))
		}
		if errs != nil {
			return admindb.Event{}, &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid text", Errors: errs}
		}
		var before any
		err = tx.QueryRow(ctx, "SELECT body FROM policy_texts WHERE kind = $1 AND name = $2 FOR UPDATE", kind, name).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return admindb.Event{}, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO policy_texts AS t (kind, name, body, updated_by, updated_at, revision) VALUES ($1, $2, $3, $4, $5, 1)
			ON CONFLICT (kind, name) DO UPDATE SET body = $3, updated_by = $4, updated_at = $5, revision = t.revision + 1 WHERE t.revision = $6
			RETURNING revision`, kind, name, body, p.actor, s.now(), revision).Scan(&saved)
		if errors.Is(err, pgx.ErrNoRows) {
			return admindb.Event{}, fail(http.StatusConflict, "somebody else saved this while you were editing")
		}
		return admindb.Event{Action: kind + ".texts", Target: kind + " " + name, Details: map[string]any{"before": before, "after": body}}, err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]int64{"revision": saved})
}

// rename is a rule or a list that has a new name in a draft being saved.
type rename struct {
	Kind string `json:"kind"`
	From string `json:"from"`
	To   string `json:"to"`
}

// blankTexts is each kind's text with nothing written.
var blankTexts = map[string]any{"rule": ruleTexts{}, "list": listTexts{Groups: []listGroup{}}}

func hasNamed(c *snapshot.Config, kind, name string) bool {
	if kind == "list" {
		_, ok := c.Global.Lists[name]
		return ok
	}
	return kind == "rule" && hasRule(c, name)
}

// copyTexts gives what people wrote about a rule or list of the draft was to
// its new name in c, and returns what it changed for the audit row. The old
// name keeps its texts: it is live until the draft is published, and a revert
// brings it back. A new name loses the text of whoever had it before, even
// when nothing was written about the one that takes it.
func (s *Server) copyTexts(ctx context.Context, tx pgx.Tx, actor string, renames []rename, was, c *snapshot.Config) ([]map[string]any, error) {
	if len(renames) > maxNotes {
		return nil, fail(http.StatusUnprocessableEntity, fmt.Sprintf("renamed must hold at most %d names", maxNotes))
	}
	var out []map[string]any
	var kinds, froms, tos []string
	var blanks []any
	// From the last, which has the name now when several took it in turn. A
	// name is copied once, so a repeated rename can't fill the audit row.
	seen := map[[3]string]bool{}
	for _, n := range slices.Backward(renames) {
		if !hasNamed(was, n.Kind, n.From) || !hasNamed(c, n.Kind, n.To) || n.From == n.To {
			// Made since the last save, so it never had the text kept under its
			// first name, or the rename did not reach the draft being saved.
			continue
		}
		from, to := [3]string{n.Kind, "from", n.From}, [3]string{n.Kind, "to", n.To}
		if seen[from] || seen[to] {
			continue
		}
		seen[from], seen[to] = true, true
		var before any
		err := tx.QueryRow(ctx, "SELECT body FROM policy_texts WHERE kind = $1 AND name = $2 FOR UPDATE", n.Kind, n.To).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		kinds, froms, tos, blanks = append(kinds, n.Kind), append(froms, n.From), append(tos, n.To), append(blanks, blankTexts[n.Kind])
		out = append(out, map[string]any{"kind": n.Kind, "from": n.From, "to": n.To, "before": before})
	}
	// In one statement, which reads every text before it replaces any: a name
	// can be given up by one rule and taken by another.
	rows, err := tx.Query(ctx, `INSERT INTO policy_texts AS t (kind, name, body, updated_by, updated_at, revision)
		SELECT n.kind, n.new, COALESCE(p.body, n.blank), COALESCE(p.updated_by, $5), COALESCE(p.updated_at, $6), 1
		FROM unnest($1::text[], $2::text[], $3::text[], $4::jsonb[]) AS n (kind, old, new, blank)
		LEFT JOIN policy_texts p ON p.kind = n.kind AND p.name = n.old
		LEFT JOIN policy_texts t ON t.kind = n.kind AND t.name = n.new
		WHERE p.name IS NOT NULL OR t.body <> n.blank
		ON CONFLICT (kind, name) DO UPDATE SET body = EXCLUDED.body, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at, revision = t.revision + 1
		RETURNING kind, name, body`, kinds, froms, tos, blanks, actor, s.now())
	if err != nil {
		return nil, err
	}
	after := map[[2]string]any{}
	var kind, name string
	var body any
	if _, err := pgx.ForEachRow(rows, []any{&kind, &name, &body}, func() error {
		after[[2]string{kind, name}] = body
		return nil
	}); err != nil {
		return nil, err
	}
	// Nobody wrote anything about the rest, under either name.
	return slices.DeleteFunc(out, func(m map[string]any) bool {
		m["after"] = after[[2]string{m["kind"].(string), m["to"].(string)}]
		return m["after"] == nil
	}), nil
}
