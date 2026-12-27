package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

const (
	// ipListEvery is the leader's check for due sources.
	ipListEvery = time.Minute
	// ipListRetry is how long after an attempt a source is fetched again.
	ipListRetry = time.Hour
	// ipListMaxBytes bounds one downloaded list.
	ipListMaxBytes = 32 << 20
	// ipListFetchTimeout covers a large list on a slow link.
	ipListFetchTimeout = time.Minute
	// maxIPLists bounds the lists: an edge set holds at most this many.
	maxIPLists = expr.MaxIPLists
	// banLifts bounds the lifts one edge response carries (the edge sets no
	// limit; a lift is about 45 bytes), so a bulk lift inside one poll
	// interval is not cut. Only edges from before POST /v1/bans need them, and
	// those hold no ban over a day, so older ones are not sent.
	banLifts    = 10_000
	banLiftSent = snapshot.MaxDayBan
	// banLiftKeep is as long as a ban can run: an edge cut off that long may
	// still report a ban from before the lift, which must come back lifted.
	banLiftKeep = snapshot.MaxBan
	// banLiftShown is how long a lifted ban stays on the Banned IPs list:
	// edges apply a lift on their next ban sync, about a second, and those from
	// before POST /v1/bans on their next list poll, about a minute.
	banLiftShown = 5 * time.Minute
	// maxBansListed bounds GET /api/bans.
	maxBansListed = 500
	// Bounds on the text of a reported ban, in characters. The edge cuts host
	// and path by bytes, so a cut may add a replacement character.
	maxBanRule, maxBanHost, maxBanPath = 200, 255, 128
	// banEndedKeep is how long an ended ban nobody lifted is kept.
	banEndedKeep = 7 * 24 * time.Hour
	// maxBanSpan bounds a reported ban's length: the longest a rule can set.
	maxBanSpan = snapshot.MaxBan
	// banPage bounds the bans one sync answer carries.
	banPage = 2000
	// banClockSkew is how far past now a ban may start, for an edge whose clock
	// runs ahead. Every edge would enforce such a ban at once, but a lift can't
	// end it before it starts, so this is short.
	banClockSkew = 5 * time.Minute
)

func (s *Server) ipListRoutes() {
	s.handle("GET /api/ip-lists", "stats.read", s.listIPLists)
	s.handle("GET /api/ip-lists/lookup", "stats.read", s.lookupIPLists)
	s.handle("GET /api/ip-lists/{id}/entries", "stats.read", s.typedEntries)
	s.handle("POST /api/ip-lists", "ip_lists.manage", s.addIPList)
	s.handle("PATCH /api/ip-lists/{id}", "ip_lists.manage", s.setIPList)
	s.handle("DELETE /api/ip-lists/{id}", "ip_lists.manage", s.removeIPList)
	s.handle("POST /api/ip-lists/{id}/refresh", "ip_lists.manage", s.refreshIPList)
	s.handle("GET /api/bans", "stats.read", s.listBans)
	s.handle("POST /api/bans/lift", "ip_lists.manage", s.liftBan)
	s.handle("POST /v1/bans", permEdge, s.syncBans)
	s.handle("GET /v1/ip-lists", permEdge, s.serveIPLists)
	// Edges from before the rename poll this path, so an admin-first rollout keeps their lists and ban lifts.
	s.handle("GET /v1/denylist", permEdge, s.serveIPLists)
}

// parseList reads a downloaded IP list: JSON when the body starts with { or [
// (crawler and cloud range files name their prefixes under different keys, so
// every string value that is an address or range counts, at any depth; object
// keys are not read and other values are ignored), else plain text, one IP or
// CIDR per line with text after the first space, tab, comma, ; or # ignored.
// A leading byte order mark is dropped. JSON is streamed because a body can be
// 32 MiB. A bare IP becomes a /32 or /128. Entries wider than
// /16 (IPv4) or /32 (IPv6), or /8 and /16 on a wide list, are skipped and
// counted: one wide entry must not turn a whole list into noise or an outage.
// A 4-in-6 entry is skipped too. The result is canonical, in plain text order
// (which prefixDiff relies on) and unique. A list with no usable entry, or
// JSON that does not decode, is an error: it is an HTML page, a cut download
// or another mistake, and the last good set must stay.
func parseList(b []byte, wide bool) (out []string, skipped int, err error) {
	min4, min6 := widest(wide)
	add := func(cand string, counted bool) {
		cidr := cand
		a, perr := netip.ParseAddr(cand)
		if perr == nil {
			cidr = cand + "/" + strconv.Itoa(a.BitLen())
		}
		p, perr := netip.ParsePrefix(cidr)
		if perr != nil || p.Addr().Is4In6() || p.Addr().Is4() && p.Bits() < min4 || p.Addr().Is6() && p.Bits() < min6 {
			if counted || perr == nil {
				skipped++
			}
			return
		}
		out = append(out, p.Masked().String())
	}
	// A file saved with a byte order mark would otherwise lose its first line.
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if t := bytes.TrimSpace(b); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		dec := json.NewDecoder(bytes.NewReader(t))
		// Numbers are never addresses, and a valid one too big for a float64
		// must not fail the list.
		dec.UseNumber()
		// Token returns object keys as strings too, so track for each open
		// container whether it is an object, and whether the next string in
		// it is a key: in an object, tokens alternate key and value.
		var inObj []bool
		key := false
		obj := func() bool { return len(inObj) > 0 && inObj[len(inObj)-1] }
		for {
			tok, terr := dec.Token()
			if terr != nil {
				return nil, skipped, errors.New("the list is not valid JSON")
			}
			switch v := tok.(type) {
			case json.Delim:
				if v == '{' || v == '[' {
					inObj = append(inObj, v == '{')
					key = v == '{'
				} else {
					inObj = inObj[:len(inObj)-1]
					key = obj()
				}
			case string:
				if !key {
					add(v, false)
				}
				key = !key && obj()
			default:
				key = obj()
			}
			if len(inObj) == 0 {
				break
			}
		}
		// One JSON text is one value, so a second value after it is not a list
		// but a stream, possibly cut between values.
		if _, terr := dec.Token(); terr != io.EOF {
			return nil, skipped, errors.New("the list is not valid JSON")
		}
	} else {
		s := string(b)
		for len(s) > 0 {
			var line string
			line, s, _ = strings.Cut(s, "\n")
			if i := strings.IndexAny(line, " \t;#,"); i >= 0 {
				line = line[:i]
			}
			if line = strings.TrimSpace(line); line != "" {
				add(line, true)
			}
		}
	}
	if len(out) == 0 {
		return nil, skipped, errors.New("the list has no IP address or CIDR range in it")
	}
	slices.Sort(out)
	return slices.Compact(out), skipped, nil
}

// widest returns the shortest IPv4 and IPv6 prefix lengths a list accepts,
// so downloaded and typed lists share one width rule.
func widest(wide bool) (min4, min6 int) {
	if wide {
		return 8, 16
	}
	return 16, 32
}

// maxTypedEntries bounds a typed list: a person writes it, and the edges
// take 500,000 entries across every list.
const maxTypedEntries = 10_000

// maxTypedIssues bounds the line problems one save reports.
const maxTypedIssues = 50

// parseTyped reads addresses typed in admin. A download skips what it can't
// use; a typed line is a person's intent, so every line must be an address
// or a CIDR range with no host bits set, within the width limit, not 4-in-6
// and not repeated, or nothing is saved. Blank lines are ignored. The result
// is canonical and in plain text order, as prefixDiff expects.
func parseTyped(text string, wide bool) ([]string, []expr.Issue) {
	min4, min6 := widest(wide)
	var out []string
	var issues []expr.Issue
	more := 0
	bad := func(line int, format string, args ...any) {
		// A pasted file of junk would otherwise build a response as large as
		// the request; the first lines are enough to show what is wrong.
		if len(issues) == maxTypedIssues {
			more++
			return
		}
		issues = append(issues, expr.Issue{Path: "entries", Msg: fmt.Sprintf("line %d: ", line) + fmt.Sprintf(format, args...)})
	}
	seen := map[netip.Prefix]int{}
	for i, line := range strings.Split(text, "\n") {
		n, s := i+1, strings.TrimSpace(line)
		if s == "" {
			continue
		}
		var p netip.Prefix
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Zone() != "" {
				bad(n, "%s has a zone; client IPs never do", s)
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		} else if p, err = netip.ParsePrefix(s); err != nil {
			bad(n, "%q is not an IP address or CIDR range", s)
			continue
		} else if p != p.Masked() {
			bad(n, "%s has host bits set; did you mean %s?", s, p.Masked())
			continue
		}
		switch {
		case p.Addr().Is4In6():
			bad(n, "%s is IPv4 written as IPv6; write it as a.b.c.d", s)
		case p.Addr().Is4() && p.Bits() < min4, p.Addr().Is6() && p.Bits() < min6:
			bad(n, "%s is wider than /%d (IPv4) or /%d (IPv6); tick \"Allows ranges up to /8\" if you mean it", s, min4, min6)
		case seen[p] > 0:
			bad(n, "%s repeats line %d", s, seen[p])
		default:
			seen[p] = n
			out = append(out, p.String())
		}
	}
	switch {
	case more > 0:
		return nil, append(issues, expr.Issue{Path: "entries", Msg: fmt.Sprintf("and %d more lines have problems", more)})
	case len(issues) > 0:
		return nil, issues
	case len(out) == 0:
		return nil, []expr.Issue{{Path: "entries", Msg: "needs at least one address"}}
	case len(out) > maxTypedEntries:
		return nil, []expr.Issue{{Path: "entries", Msg: fmt.Sprintf("has %d entries; at most %d are allowed", len(out), maxTypedEntries)}}
	}
	slices.Sort(out)
	return out, nil
}

// typedEntries returns a typed list's addresses, one per line, so the edit
// form can show them. A downloaded list is too big and is not edited here.
func (s *Server) typedEntries(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := sourceID(r)
	if err != nil {
		return err
	}
	var text string
	err = s.db.QueryRow(r.Context(), "SELECT s.prefixes FROM ip_lists l JOIN ip_list_sets s ON s.source_id = l.id WHERE l.id = $1 AND l.url IS NULL", id).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(http.StatusNotFound, "no such typed list")
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"entries": text})
}

// ipListLoop fetches due sources every ipListEvery until ctx ends. It
// runs apart from the other leader jobs: a slow list must not delay a guard
// rollback.
func (s *Server) ipListLoop(ctx context.Context, job func(jobKind, func(context.Context) error)) {
	t := time.NewTicker(ipListEvery)
	defer t.Stop()
	for {
		job(jobIPLists, s.refreshIPLists)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refreshIPLists fetches each enabled downloaded source (typed lists have no
// URL and are never fetched) that was never attempted,
// was last attempted over ipListRetry ago or was cleared by Refresh. One
// after another, so at most one list is in memory. A failed fetch keeps the
// last good set and is recorded in the source's status; only a Postgres
// failure is returned, after the other sources are done.
func (s *Server) refreshIPLists(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT d.id, d.url, d.wide FROM ip_lists d LEFT JOIN ip_list_status st ON st.source_id = d.id
		WHERE d.enabled AND d.url IS NOT NULL AND (st.last_attempt_at IS NULL OR st.last_attempt_at < $1) ORDER BY d.id`, s.now().Add(-ipListRetry))
	if err != nil {
		return err
	}
	type due struct {
		ID   int64
		URL  string
		Wide bool
	}
	todo, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return err
	}
	var failed []error
	for _, d := range todo {
		if ctx.Err() != nil {
			break
		}
		var skipped int
		list, err := s.fetchIPList(ctx, d.URL)
		if err == nil {
			var prefixes []string
			if prefixes, skipped, err = parseList(list, d.Wide); err == nil {
				if err = s.storeIPList(ctx, d.ID, d.URL, d.Wide, prefixes); err != nil {
					// Postgres failed, not the source: its status stays as it was.
					failed = append(failed, fmt.Errorf("ip list %s: %w", d.URL, err))
					continue
				}
			}
		}
		if err != nil {
			s.log.Warn("ip list fetch failed; keeping the last good set", "source", d.URL, "error", err.Error())
		}
		if err := s.recordIPList(ctx, d.ID, d.URL, d.Wide, skipped, err); err != nil {
			failed = append(failed, fmt.Errorf("ip list %s: %w", d.URL, err))
		}
	}
	return errors.Join(failed...)
}

func (s *Server) fetchIPList(ctx context.Context, url string) ([]byte, error) {
	return s.lists.FetchMax(ctx, url, ipListMaxBytes)
}

// storeIPList writes a changed list and audits it. An unchanged one writes
// nothing, so the edge ETag and the audit log stay still. A source removed
// while it was fetched, or whose url or wide changed since, is skipped: the
// download no longer applies, and FOR SHARE waits for a concurrent edit.
func (s *Server) storeIPList(ctx context.Context, id int64, url string, wide bool, prefixes []string) error {
	var stored *string
	err := s.db.QueryRow(ctx, "SELECT prefixes FROM ip_list_sets WHERE source_id = $1", id).Scan(&stored)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	text := strings.Join(prefixes, "\n")
	if stored != nil && *stored == text {
		return nil
	}
	err = s.change(ctx, "system:ip_list", func(tx pgx.Tx) (admindb.Event, error) {
		tag, err := tx.Exec(ctx, `INSERT INTO ip_list_sets (source_id, fetched_at, entries, prefixes)
			SELECT id, $2, $3, $4 FROM ip_lists WHERE id = $1 AND url = $5 AND wide = $6 FOR SHARE
			ON CONFLICT (source_id) DO UPDATE SET fetched_at = $2, entries = $3, prefixes = $4`, id, s.now(), len(prefixes), text, url, wide)
		if err != nil {
			return admindb.Event{}, err
		}
		if tag.RowsAffected() == 0 {
			return admindb.Event{}, errNoAudit
		}
		var old []string
		if stored != nil {
			old = strings.Split(*stored, "\n")
		}
		added, removed := prefixDiff(old, prefixes)
		return admindb.Event{Action: "ip_list.changed", Target: url, Details: map[string]any{
			"entries": len(prefixes), "first": stored == nil, "added": added, "removed": removed,
		}}, nil
	})
	if errors.Is(err, errNoAudit) {
		return nil
	}
	return err
}

// recordIPList stores one attempt: a success resets the failures in a row. An
// attempt at a url or wide the list no longer has is not recorded, so the
// edit's cleared last_attempt_at stands and the new source is fetched next tick.
func (s *Server) recordIPList(ctx context.Context, id int64, url string, wide bool, skipped int, failed error) error {
	now := s.now()
	if failed == nil {
		_, err := s.db.Exec(ctx, `INSERT INTO ip_list_status (source_id, last_attempt_at, last_success_at, failures, last_error, skipped)
			SELECT id, $2, $2, 0, NULL, $3 FROM ip_lists WHERE id = $1 AND url = $4 AND wide = $5 FOR SHARE
			ON CONFLICT (source_id) DO UPDATE SET last_attempt_at = $2, last_success_at = $2, failures = 0, last_error = NULL, skipped = $3`, id, now, skipped, url, wide)
		return err
	}
	_, err := s.db.Exec(ctx, `INSERT INTO ip_list_status (source_id, last_attempt_at, failures, last_error)
		SELECT id, $2, 1, $3 FROM ip_lists WHERE id = $1 AND url = $4 AND wide = $5 FOR SHARE
		ON CONFLICT (source_id) DO UPDATE SET last_attempt_at = $2, failures = ip_list_status.failures + 1, last_error = $3`, id, now, boundErr(failed), url, wide)
	return err
}

type ipListView struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// URL is "" for a list typed in admin, which is never downloaded.
	URL           string     `json:"url"`
	Enabled       bool       `json:"enabled"`
	Wide          bool       `json:"wide"`
	AddedBy       string     `json:"added_by"`
	AddedAt       time.Time  `json:"added_at"`
	Entries       int        `json:"entries"`
	FetchedAt     *time.Time `json:"fetched_at"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	Failures      int        `json:"failures"`
	LastError     string     `json:"last_error"`
	// Skipped counts entries of the last fetch that were not usable.
	Skipped int `json:"skipped"`
	// UsedBy names the rules of the draft, the active version and a canary
	// candidate that compare client.ip_lists with this list.
	UsedBy []string `json:"used_by" db:"-"`
}

func (s *Server) listIPLists(w http.ResponseWriter, r *http.Request, _ *principal) error {
	rows, err := s.db.Query(r.Context(), `SELECT d.id, d.name, COALESCE(d.url, ''), d.enabled, d.wide, d.added_by, d.added_at, COALESCE(s.entries, 0), s.fetched_at,
		st.last_attempt_at, st.last_success_at, COALESCE(st.failures, 0), COALESCE(st.last_error, ''), COALESCE(st.skipped, 0)
		FROM ip_lists d LEFT JOIN ip_list_sets s ON s.source_id = d.id LEFT JOIN ip_list_status st ON st.source_id = d.id ORDER BY d.enabled DESC, d.name`)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ipListView])
	if err != nil {
		return err
	}
	uses, err := s.listUses(r.Context(), s.db)
	if err != nil {
		return err
	}
	for i := range list {
		list[i].UsedBy = orEmpty(uses[list[i].Name])
	}
	return writeJSON(w, http.StatusOK, orEmpty(list))
}

func (s *Server) addIPList(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Name    string  `json:"name"`
		URL     string  `json:"url"`
		Wide    bool    `json:"wide"`
		Entries *string `json:"entries"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if !expr.ValidListName(in.Name) {
		return invalidList("name", errListName)
	}
	var typed []string
	switch {
	case in.Entries != nil && in.URL != "":
		return invalidList("url", "give a URL or addresses, not both")
	case in.Entries != nil:
		var issues []expr.Issue
		if typed, issues = parseTyped(*in.Entries, in.Wide); issues != nil {
			return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid list", Errors: issues}
		}
	case !validSourceURL(in.URL):
		return invalidList("url", fmt.Sprintf(errListURL, snapshot.MaxBotSourceLen))
	}
	ctx := r.Context()
	var id int64
	err := s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		// Serializes adds, so the cap cannot race.
		if _, err := tx.Exec(ctx, "LOCK TABLE ip_lists IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return admindb.Event{}, err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM ip_lists").Scan(&n); err != nil {
			return admindb.Event{}, err
		}
		if n >= maxIPLists {
			return admindb.Event{}, fail(http.StatusUnprocessableEntity, fmt.Sprintf("There are %d lists already; remove one first.", maxIPLists))
		}
		if err := tx.QueryRow(ctx, "INSERT INTO ip_lists (name, url, wide, added_by, added_at) VALUES ($1, NULLIF($2, ''), $3, $4, $5) RETURNING id", in.Name, in.URL, in.Wide, p.actor, s.now()).Scan(&id); err != nil {
			return admindb.Event{}, err
		}
		if typed != nil {
			if err := writeTypedSet(ctx, tx, id, typed, s.now()); err != nil {
				return admindb.Event{}, err
			}
		}
		details := map[string]any{"name": in.Name, "wide": in.Wide, "entries": len(typed)}
		if typed != nil {
			// The audit row is the only record of a typed list's first entries.
			details["added"] = typed
		}
		return admindb.Event{Action: "ip_list.added", Target: cmp.Or(in.URL, in.Name), Details: details}, nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": in.Name, "url": in.URL})
}

const (
	errListName = "must be 1 to 63 lowercase letters, digits and hyphens, not starting with a hyphen"
	errListURL  = "must be an https address of at most %d characters, with no query, credentials or fragment"
)

// invalidList is the 422 every list check returns.
func invalidList(path, msg string) error {
	return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid list", Errors: []expr.Issue{{Path: path, Msg: msg}}}
}

// sourceID reads the {id} of a list route; no list has an id that is not a
// positive number.
func sourceID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, fail(http.StatusNotFound, "no such list")
	}
	return id, nil
}

func (s *Server) setIPList(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := sourceID(r)
	if err != nil {
		return err
	}
	var in struct {
		Enabled *bool   `json:"enabled"`
		Name    *string `json:"name"`
		URL     *string `json:"url"`
		Wide    *bool   `json:"wide"`
		Entries *string `json:"entries"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if in.Enabled == nil && in.Name == nil && in.URL == nil && in.Wide == nil && in.Entries == nil {
		return invalidList("enabled", "send at least one of enabled, name, url, wide or entries")
	}
	ctx := r.Context()
	err = s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		// A rename takes publishTx's locks, in its order and before the list row,
		// so a save or publish adding a rule that names the old name cannot commit
		// between the use check and the rename.
		if in.Name != nil {
			if _, err := tx.Exec(ctx, "SELECT 1 FROM config_draft FOR UPDATE"); err != nil {
				return admindb.Event{}, err
			}
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", publishLock); err != nil {
				return admindb.Event{}, err
			}
		}
		var cur struct {
			Name    string
			URL     *string
			Enabled bool
			Wide    bool
		}
		err := tx.QueryRow(ctx, "SELECT name, url, enabled, wide FROM ip_lists WHERE id = $1 FOR UPDATE", id).Scan(&cur.Name, &cur.URL, &cur.Enabled, &cur.Wide)
		if errors.Is(err, pgx.ErrNoRows) {
			return admindb.Event{}, fail(http.StatusNotFound, "no such list")
		}
		if err != nil {
			return admindb.Event{}, err
		}
		next := cur
		changes := map[string]any{}
		set := func(key string, from, to any) {
			if from != to {
				changes[key] = map[string]any{"from": from, "to": to}
			}
		}
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
			set("enabled", cur.Enabled, next.Enabled)
		}
		if in.Wide != nil {
			next.Wide = *in.Wide
			set("wide", cur.Wide, next.Wide)
		}
		if in.Name != nil {
			if !expr.ValidListName(*in.Name) {
				return admindb.Event{}, invalidList("name", errListName)
			}
			next.Name = *in.Name
			set("name", cur.Name, next.Name)
		}
		switch {
		case in.URL != nil && cur.URL == nil, in.Entries != nil && cur.URL != nil:
			return admindb.Event{}, invalidList("url", "a list keeps its source: remove it and add it again to switch between a URL and typed addresses")
		case in.URL != nil:
			if !validSourceURL(*in.URL) {
				return admindb.Event{}, invalidList("url", fmt.Sprintf(errListURL, snapshot.MaxBotSourceLen))
			}
			next.URL = in.URL
			set("url", *cur.URL, *next.URL)
		}
		if next.Name != cur.Name {
			uses, err := s.listUses(ctx, tx)
			if err != nil {
				return admindb.Event{}, err
			}
			if u := uses[cur.Name]; len(u) > 0 {
				return admindb.Event{}, fail(http.StatusConflict, fmt.Sprintf("Rules use %q: %s. Change them first: after a rename they would match no one.", cur.Name, strings.Join(u, ", ")))
			}
		}
		// A typed list is checked again on a wide change: narrowing can make an
		// entry too wide.
		if cur.URL == nil && (in.Entries != nil || next.Wide != cur.Wide) {
			var storedText string
			if err := tx.QueryRow(ctx, "SELECT prefixes FROM ip_list_sets WHERE source_id = $1", id).Scan(&storedText); err != nil {
				return admindb.Event{}, err
			}
			text := storedText
			if in.Entries != nil {
				text = *in.Entries
			}
			typed, issues := parseTyped(text, next.Wide)
			if issues != nil {
				return admindb.Event{}, &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid list", Errors: issues}
			}
			stored := strings.Split(storedText, "\n")
			if added, removed := typedDiff(stored, typed); len(added)+len(removed) > 0 {
				if err := writeTypedSet(ctx, tx, id, typed, s.now()); err != nil {
					return admindb.Event{}, err
				}
				changes["entries"] = map[string]any{"count": len(typed), "added": added, "removed": removed}
			}
		}
		if len(changes) == 0 {
			return admindb.Event{}, errNoAudit
		}
		if _, err := tx.Exec(ctx, "UPDATE ip_lists SET name = $2, url = $3, enabled = $4, wide = $5 WHERE id = $1", id, next.Name, next.URL, next.Enabled, next.Wide); err != nil {
			return admindb.Event{}, err
		}
		// A new address or a narrower width means the stored set no longer
		// applies: drop it so old data stops being served at once, rather than
		// until a download succeeds. Widening only adds ranges, so it keeps the set.
		if cur.URL != nil && (changes["url"] != nil || cur.Wide && !next.Wide) {
			var cleared int
			err := tx.QueryRow(ctx, "DELETE FROM ip_list_sets WHERE source_id = $1 RETURNING entries", id).Scan(&cleared)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return admindb.Event{}, err
			}
			if err == nil {
				changes["entries_cleared"] = cleared
			}
		}
		// A new address or width means the last download no longer applies:
		// clearing the attempt makes it due on the leader's next check.
		if cur.URL != nil && (changes["url"] != nil || changes["wide"] != nil) {
			if _, err := tx.Exec(ctx, "UPDATE ip_list_status SET last_attempt_at = NULL WHERE source_id = $1", id); err != nil {
				return admindb.Event{}, err
			}
		}
		action := "ip_list.updated"
		if len(changes) == 1 && changes["enabled"] != nil {
			action = map[bool]string{true: "ip_list.enabled", false: "ip_list.disabled"}[next.Enabled]
		}
		// Same target as the list's other events: its URL, or its name when typed.
		return admindb.Event{Action: action, Target: cmp.Or(deref(next.URL), next.Name), Details: changes}, nil
	})
	if err != nil && !errors.Is(err, errNoAudit) {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// allowListNames returns the names a rule requires through positive
// client.ip_lists eq or in conditions, at the top level of its "and" or in
// non-negated "and" subgroups. A name under "or", a negation or not_in only
// narrows or widens the match, so it does not decide who is allowed.
func allowListNames(g expr.Node) (names []string) {
	if g.Not || g.Combinator != "and" {
		return nil
	}
	for _, r := range g.Rules {
		switch {
		case r.IsGroup():
			names = append(names, allowListNames(r)...)
		case r.Field == expr.IPListsField && r.Operator == "eq":
			names = append(names, r.Value.One)
		case r.Field == expr.IPListsField && r.Operator == "in":
			names = append(names, r.Value.List...)
		}
	}
	return names
}

// typedDiff returns every entry only in typed and only in stored, both in
// plain text order. Unlike prefixDiff it is not cut at auditPrefixes: a typed
// list has at most maxTypedEntries and its audit row is the only record of it.
func typedDiff(stored, typed []string) (added, removed []string) {
	added, removed = []string{}, []string{}
	for _, p := range typed {
		if _, ok := slices.BinarySearch(stored, p); !ok {
			added = append(added, p)
		}
	}
	for _, p := range stored {
		if _, ok := slices.BinarySearch(typed, p); !ok {
			removed = append(removed, p)
		}
	}
	return added, removed
}

// writeTypedSet stores a typed list's entries in the transaction of the
// change, so the edge ETag moves with the change that caused it.
func writeTypedSet(ctx context.Context, tx pgx.Tx, id int64, typed []string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO ip_list_sets (source_id, fetched_at, entries, prefixes) VALUES ($1, $2, $3, $4)
		ON CONFLICT (source_id) DO UPDATE SET fetched_at = $2, entries = $3, prefixes = $4`, id, now, len(typed), strings.Join(typed, "\n"))
	return err
}

// listUses says which rules compare client.ip_lists with each list name, as
// "rule <id> (<where>, ...)": the draft, the active version and a canary
// candidate. A rule in several of them is named once, since an unchanged
// draft holds every rule of the active version. Names are matched as written,
// so renaming a list they name would make them match no one. Older versions
// are not checked: reverting to one warns about the name.
func (s *Server) listUses(ctx context.Context, q querier) (map[string][]string, error) {
	type use struct {
		id    string
		where []string
	}
	byName := map[string][]use{}
	add := func(where string, c *snapshot.Config) {
		rule := func(id string, only snapshot.Config) {
			for _, name := range snapshot.IPListNames(&only) {
				us := byName[name]
				if i := slices.IndexFunc(us, func(u use) bool { return u.id == id }); i >= 0 {
					us[i].where = append(us[i].where, where)
				} else {
					byName[name] = append(us, use{id, []string{where}})
				}
			}
		}
		for i, r := range c.ConfigRules {
			rule(r.ID, snapshot.Config{ConfigRules: c.ConfigRules[i : i+1]})
		}
		for i, r := range c.RateLimitRules {
			rule(r.ID, snapshot.Config{RateLimitRules: c.RateLimitRules[i : i+1]})
		}
		for i, r := range c.RequestHeaderRules {
			rule(r.ID, snapshot.Config{RequestHeaderRules: c.RequestHeaderRules[i : i+1]})
		}
	}
	d, err := s.loadDraft(ctx, q, false)
	if err != nil {
		return nil, err
	}
	if d != nil {
		add("the draft", &d.Config)
	}
	active, err := s.activeConfig(ctx, q)
	if err != nil {
		return nil, err
	}
	if active != nil {
		add("the active version", active)
	}
	cr, err := loadCanary(ctx, q)
	if err != nil {
		return nil, err
	}
	if cr != nil {
		v, err := s.loadVersion(ctx, q, cr.Version)
		if err != nil {
			return nil, err
		}
		add(fmt.Sprintf("canary version %d", cr.Version), &v.Config)
	}
	uses := make(map[string][]string, len(byName))
	for name, us := range byName {
		for _, u := range us {
			uses[name] = append(uses[name], fmt.Sprintf("rule %s (%s)", u.id, strings.Join(u.where, ", ")))
		}
	}
	return uses, nil
}

func (s *Server) removeIPList(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := sourceID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	err = s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		var url string
		err := tx.QueryRow(ctx, "DELETE FROM ip_lists WHERE id = $1 RETURNING COALESCE(url, name)", id).Scan(&url)
		if errors.Is(err, pgx.ErrNoRows) {
			return admindb.Event{}, fail(http.StatusNotFound, "no such list")
		}
		return admindb.Event{Action: "ip_list.removed", Target: url}, err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// refreshIPList makes a downloaded source due: the leader fetches it on its next
// check, every minute once any download in progress ends. Fetch status is telemetry, so it writes no audit row.
func (s *Server) refreshIPList(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := sourceID(r)
	if err != nil {
		return err
	}
	var typed bool
	err = s.db.QueryRow(r.Context(), "SELECT url IS NULL FROM ip_lists WHERE id = $1", id).Scan(&typed)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(http.StatusNotFound, "no such list")
	}
	if err != nil {
		return err
	}
	if typed {
		return invalidList("id", "a list typed in admin has nothing to download")
	}
	if _, err := s.db.Exec(r.Context(), "UPDATE ip_list_status SET last_attempt_at = NULL WHERE source_id = $1", id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// lookupIPLists says which enabled lists hold an address. It scans the
// stored text of each list in turn: an admin action, on no request path.
func (s *Server) lookupIPLists(w http.ResponseWriter, r *http.Request, _ *principal) error {
	ip, err := netip.ParseAddr(strings.TrimSpace(r.URL.Query().Get("ip")))
	if err != nil {
		return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid address", Errors: []expr.Issue{{Path: "ip", Msg: "must be an IPv4 or IPv6 address"}}}
	}
	ip = ip.Unmap()
	ctx := r.Context()
	type src struct {
		ID   int64
		Name string
		URL  string
	}
	type hit struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		URL    string `json:"url"`
		Prefix string `json:"prefix"`
	}
	hits := []hit{}
	// One snapshot, so a list turned off or removed between the reads cannot
	// be half seen. Lists are still read one at a time to bound memory.
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT d.id, d.name, COALESCE(d.url, '') FROM ip_lists d JOIN ip_list_sets s ON s.source_id = d.id WHERE d.enabled ORDER BY d.name")
		if err != nil {
			return err
		}
		srcs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[src])
		if err != nil {
			return err
		}
		for _, d := range srcs {
			var text string
			if err := tx.QueryRow(ctx, "SELECT prefixes FROM ip_list_sets WHERE source_id = $1", d.ID).Scan(&text); err != nil {
				return err
			}
			for line := range strings.Lines(text) {
				// Stored prefixes were written by parseList, so they parse.
				if p, err := netip.ParsePrefix(strings.TrimSpace(line)); err == nil && p.Contains(ip) {
					hits = append(hits, hit{d.ID, d.Name, d.URL, p.String()})
					break
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, hits)
}

type banView struct {
	IP        string    `json:"ip"`
	Rule      string    `json:"rule"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	StartedAt time.Time `json:"started_at"`
	EndsAt    time.Time `json:"ends_at"`
	Edge      string    `json:"edge"`
	// LiftPending is set after a lift, until edges have had time to apply it.
	LiftPending bool `json:"lift_pending"`
}

// listBans returns the bans still running on any edge, and those lifted a
// moment ago, newest first.
func (s *Server) listBans(w http.ResponseWriter, r *http.Request, _ *principal) error {
	now := s.now()
	rows, err := s.db.Query(r.Context(), `SELECT ip, rule, host, path, started_at, ends_at, replica, lifted_at IS NOT NULL FROM bans
		WHERE ends_at > $1 AND (lifted_at IS NULL OR lifted_at > $2) ORDER BY started_at DESC, ip, replica LIMIT $3`, now, now.Add(-banLiftShown), maxBansListed)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[banView])
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, orEmpty(list))
}

// liftBan ends a ban on every edge. The address is masked as the edges key
// bans, so an IPv6 address lifts its whole /64.
func (s *Server) liftBan(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		IP string `json:"ip"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil {
		return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid address", Errors: []expr.Issue{{Path: "ip", Msg: "must be an IPv4 or IPv6 address"}}}
	}
	key := ratelimit.BanKey(ip.Unmap()).String()
	ctx := r.Context()
	err = s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		// Serializes lifts, so ids commit in order: the ETag is max(id), and a
		// lower id committing after a higher one would leave edges on a 304.
		if _, err := tx.Exec(ctx, "LOCK TABLE ban_lifts IN EXCLUSIVE MODE"); err != nil {
			return admindb.Event{}, err
		}
		// The audit lock comes before bans, so waiting for it never holds a
		// table every edge's sync writes.
		if err := admindb.LockAudit(ctx, tx); err != nil {
			return admindb.Event{}, err
		}
		if err := lockBans(ctx, tx); err != nil {
			return admindb.Event{}, err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "INSERT INTO ban_lifts (ip, lifted_at, actor) VALUES ($1, $2, $3)", key, now, p.actor); err != nil {
			return admindb.Event{}, err
		}
		_, err := tx.Exec(ctx, "UPDATE bans SET lifted_at = $2, seq = nextval('bans_seq_seq') WHERE ip = $1 AND started_at < $2 AND ends_at > $2", key, now)
		return admindb.Event{Action: "ban.lifted", Target: key}, err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// lockBans makes writers of bans take turns, so seq values commit in order: an
// edge that has read up to one never misses a lower one committed later.
func lockBans(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "LOCK TABLE bans IN SHARE ROW EXCLUSIVE MODE")
	return err
}

// recordBans upserts an edge's reported bans: a renewal updates the row. A
// ban is marked lifted by the latest lift of its address after the ban
// started, whether the lift came before or after this report. A report never
// replaces a row whose ban started later, so a late report of an earlier ban
// is ignored; reports with the same start apply in arrival order. Every write
// takes a new seq, which is how edges learn of it.
func (s *Server) recordBans(ctx context.Context, replica string, bans []edge.BanReport) error {
	if len(bans) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, s.edgeDB, func(tx pgx.Tx) error {
		if err := lockBans(ctx, tx); err != nil {
			return err
		}
		var b pgx.Batch
		for _, x := range bans {
			b.Queue(`INSERT INTO bans (replica, ip, rule, host, path, started_at, ends_at, lifted_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, (SELECT max(lifted_at) FROM ban_lifts WHERE ip = $2 AND lifted_at > $6))
				ON CONFLICT (replica, ip) DO UPDATE SET rule = $3, host = $4, path = $5, started_at = $6, ends_at = $7,
					lifted_at = (SELECT max(lifted_at) FROM ban_lifts WHERE ip = $2 AND lifted_at > $6), seq = EXCLUDED.seq
				WHERE bans.started_at <= EXCLUDED.started_at`,
				replica, x.IP, x.Rule, x.Host, x.Path, time.UnixMilli(x.Start), time.UnixMilli(x.End))
		}
		return tx.SendBatch(ctx, &b).Close()
	})
}

// syncBans serves POST /v1/bans: it stores the bans an edge set and answers
// with those any edge set, or a person lifted, since the edge's cursor.
func (s *Server) syncBans(w http.ResponseWriter, r *http.Request, _ *principal) error {
	ctx := r.Context()
	var in edge.BanSync
	if err := decodeOne(json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReport)), &in, "invalid ban sync"); err != nil {
		return err
	}
	if in.Instance == "" || len(in.Instance) > 128 || strings.ContainsRune(in.Instance, 0) {
		return fail(http.StatusUnprocessableEntity, "instance must be 1 to 128 characters, without NUL")
	}
	bans, err := s.shareable(in.Instance, in.Bans)
	if err != nil {
		return err
	}
	if err := s.recordBans(ctx, in.Instance, bans); err != nil {
		return err
	}
	var last int64
	if err := s.edgeDB.QueryRow(ctx, "SELECT COALESCE(max(seq), 0) FROM bans").Scan(&last); err != nil {
		return err
	}
	out := edge.BanSyncAnswer{Cursor: last, Bans: []edge.SharedBan{}}
	// Past the end means a restored database: start over, or the edge would
	// miss every ban until seq caught up.
	from := in.Cursor
	if from > last {
		from = 0
	}
	if from == last {
		return writeJSON(w, http.StatusOK, out)
	}
	// The latest lift of the address goes with a ban that started after it too:
	// such a ban takes the lifted one's row, and an edge that missed the lift
	// still holds the lifted ban, even after the later one has ended.
	rows, err := s.edgeDB.Query(ctx, `SELECT seq, ip, rule, host, path, floor(extract(epoch FROM started_at) * 1000)::bigint,
		floor(extract(epoch FROM ends_at) * 1000)::bigint, COALESCE(ceil(extract(epoch FROM (SELECT max(l.lifted_at) FROM ban_lifts l WHERE l.ip = bans.ip)) * 1000), 0)::bigint
		FROM bans WHERE seq > $1 AND (ends_at > $2 OR EXISTS (SELECT FROM ban_lifts l WHERE l.ip = bans.ip)) ORDER BY seq LIMIT $3`, from, s.now(), banPage)
	if err != nil {
		return err
	}
	var seq int64
	var b edge.SharedBan
	if _, err := pgx.ForEachRow(rows, []any{&seq, &b.IP, &b.Rule, &b.Host, &b.Path, &b.Start, &b.End, &b.Lifted}, func() error {
		out.Bans = append(out.Bans, b)
		return nil
	}); err != nil {
		return err
	}
	// A full page ends at its last row. Otherwise every row up to last was
	// read or has ended, and a row past last is one written since.
	out.More = len(out.Bans) == banPage
	out.Cursor = max(seq, last)
	if out.More {
		out.Cursor = seq
	}
	return writeJSON(w, http.StatusOK, out)
}

// shareable returns the reported bans every edge should enforce, and logs one
// warning for the rest. A ban no edge should share is skipped alone: refusing
// the request would also drop the good bans and the traffic counts sent with
// it. The edge that set it still enforces it.
func (s *Server) shareable(replica string, bans []edge.BanReport) ([]edge.BanReport, error) {
	if len(bans) > edge.MaxBanReports {
		return nil, fail(http.StatusUnprocessableEntity, fmt.Sprintf("bans must be at most %d", edge.MaxBanReports))
	}
	now, reason := s.now(), ""
	keep := make([]edge.BanReport, 0, len(bans))
	for _, b := range bans {
		if why := banFault(b, now); why != "" {
			reason = why
			continue
		}
		keep = append(keep, b)
	}
	if n := len(bans) - len(keep); n > 0 {
		s.log.Warn("skipped bans an edge reported; only that edge enforces them", "edge", replica, "skipped", n, "reason", reason)
	}
	return keep, nil
}

// banFault says why no other edge should enforce b, or "". The latest start
// bounds the end too: a far future time breaks the JSON of GET /api/bans and
// outlives retention.
func banFault(b edge.BanReport, now time.Time) string {
	ip, err := netip.ParseAddr(b.IP)
	switch {
	// Compared as text, because a lift finds the row by the key's text.
	case err != nil || ratelimit.BanKey(ip).String() != b.IP || ip.Is4In6():
		return "its address is not one an edge bans by"
	case !textFits(b.Rule, maxBanRule) || !textFits(b.Host, maxBanHost) || !textFits(b.Path, maxBanPath):
		return "its text is too long or holds NUL"
	case b.Start <= 0 || b.End < b.Start || b.End-b.Start > maxBanSpan.Milliseconds():
		return "it lasts over " + spanText(maxBanSpan) + " or ends before it starts"
	case b.Start > now.Add(banClockSkew).UnixMilli():
		return fmt.Sprintf("it starts more than %d minutes from now", int(banClockSkew.Minutes()))
	}
	return ""
}

// spanText writes d, whole minutes, in its largest whole unit: "30 days".
func spanText(d time.Duration) string {
	for _, u := range []struct {
		d    time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if n := d / u.d; n > 0 && d%u.d == 0 {
			if n == 1 {
				return "1 " + u.name
			}
			return fmt.Sprintf("%d %ss", n, u.name)
		}
	}
	return d.String()
}

// textFits says whether s has at most n characters and no NUL, which
// Postgres text refuses.
func textFits(s string, n int) bool {
	return utf8.RuneCountInString(s) <= n && !strings.ContainsRune(s, 0)
}

// ipListState is everything the edge response reads except the lifts'
// ages, in one cheap row. Row versions change on every write.
const ipListState = `SELECT format('%s|%s|%s',
	(SELECT string_agg(concat_ws(',', id, enabled, xmin), ';' ORDER BY id) FROM ip_lists),
	(SELECT string_agg(concat_ws(',', source_id, xmin), ';' ORDER BY source_id) FROM ip_list_sets),
	(SELECT COALESCE(max(id), 0) FROM ban_lifts))`

// ipListTag is the ETag of the response.
func ipListTag(ctx context.Context, q querier) (string, error) {
	var state string
	if err := q.QueryRow(ctx, ipListState).Scan(&state); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(state))
	return `"` + hex.EncodeToString(sum[:16]) + `"`, nil
}

// ipListsCache holds the encoded response for one ETag. Every edge that
// misses the tag would otherwise read every list and encode up to tens of MB
// itself, so admin memory would grow with the fleet. One entry bounds it, and
// mu makes concurrent misses for the same tag build once.
type ipListsCache struct {
	mu   sync.Mutex
	tag  string
	body []byte
}

// serveIPLists serves GET /v1/ip-lists: the enabled lists by name, and the lifts
// of the last day. Separate from the snapshot, so list churn never makes
// edges recompile their config.
func (s *Server) serveIPLists(w http.ResponseWriter, r *http.Request, _ *principal) error {
	ctx := r.Context()
	tag, err := ipListTag(ctx, s.edgeDB)
	if err != nil {
		return err
	}
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	c := &s.ipListsResponse
	c.mu.Lock()
	// The tag is read again inside the transaction, so the body always
	// matches the tag it is served with, even if the state changed since the
	// first read. A body already built for that tag is kept.
	err = pgx.BeginTxFunc(ctx, s.edgeDB, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		if tag, err = ipListTag(ctx, tx); err != nil || tag == c.tag {
			return err
		}
		var out edge.IPListsResponse
		if out.Lists, out.Dropped, err = servedLists(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT ip, ceil(extract(epoch FROM lifted_at) * 1000)::bigint FROM ban_lifts WHERE lifted_at > $1 ORDER BY id DESC LIMIT $2", s.now().Add(-banLiftSent), banLifts)
		if err != nil {
			return err
		}
		if out.Lifts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[edge.BanLift]); err != nil {
			return err
		}
		// Empty slices, so the body says [] and not null.
		out.Lists, out.Dropped, out.Lifts = orEmpty(out.Lists), orEmpty(out.Dropped), orEmpty(out.Lifts)
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(out); err != nil {
			return err
		}
		c.tag, c.body = tag, buf.Bytes()
		return nil
	})
	body := c.body
	c.mu.Unlock()
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("ETag", tag)
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(body)
	return err
}

// servedLists returns the enabled, fetched lists, typed ones first and then
// in the order they were added, whole: past edge.MaxIPListPrefixes a list is left out entirely
// and named in dropped_lists, since part of a list would match less than its name.
func servedLists(ctx context.Context, q querier) (out []edge.IPList, dropped []string, err error) {
	// Typed lists first: a person wrote them, they are at most maxTypedEntries
	// each, and a typed allowlist must not be the one left out at the cap.
	rows, err := q.Query(ctx, "SELECT d.id, d.name, s.entries FROM ip_lists d JOIN ip_list_sets s ON s.source_id = d.id WHERE d.enabled ORDER BY d.url IS NOT NULL, d.id")
	if err != nil {
		return nil, nil, err
	}
	type src struct {
		ID      int64
		Name    string
		Entries int
	}
	srcs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[src])
	if err != nil {
		return nil, nil, err
	}
	total := 0
	for _, x := range srcs {
		if total+x.Entries > edge.MaxIPListPrefixes {
			dropped = append(dropped, x.Name)
			continue
		}
		var text string
		if err := q.QueryRow(ctx, "SELECT prefixes FROM ip_list_sets WHERE source_id = $1", x.ID).Scan(&text); err != nil {
			return nil, nil, err
		}
		total += x.Entries
		out = append(out, edge.IPList{Name: x.Name, Prefixes: strings.Split(text, "\n")})
	}
	return out, dropped, nil
}

// ipListWarnings warns once for each list name a rule of c compares
// client.ip_lists with that matches no one: the list does not exist, is off,
// is not downloaded yet or is left out of the edge response for passing the
// entry cap. Off matters most, since the defaults ship off and an exclusion
// naming an off list excludes nobody. A rule reading client.denylisted is
// warned about always: it matches every list that is on, monitors included.
// Whether lists exist is admin state, not config, so Compile stays pure and
// this is only a warning.
func (s *Server) ipListWarnings(ctx context.Context, q querier, c *snapshot.Config) ([]expr.Issue, error) {
	if !snapshot.ReadsField(c, expr.IPListsField) && !snapshot.ReadsField(c, expr.DenylistedField) {
		return nil, nil
	}
	rows, err := q.Query(ctx, "SELECT d.name, d.enabled, s.entries, d.url IS NOT NULL FROM ip_lists d LEFT JOIN ip_list_sets s ON s.source_id = d.id ORDER BY d.url IS NOT NULL, d.id")
	if err != nil {
		return nil, err
	}
	type state struct {
		Name       string
		Enabled    bool
		Entries    *int
		Downloaded bool
	}
	states, err := pgx.CollectRows(rows, pgx.RowToStructByPos[state])
	if err != nil {
		return nil, err
	}
	// The same cut as servedLists: a list that would pass the cap is left out.
	const (
		off = iota
		leftOut
		on
	)
	have := map[string]int{}
	downloaded := map[string]bool{}
	anyOn := false
	total := 0
	for _, x := range states {
		downloaded[x.Name] = x.Downloaded
		switch {
		case !x.Enabled || x.Entries == nil:
			have[x.Name] = off
		case total+*x.Entries > edge.MaxIPListPrefixes:
			have[x.Name] = leftOut
		default:
			total += *x.Entries
			have[x.Name], anyOn = on, true
		}
	}
	var out []expr.Issue
	warn := func(path string, c *snapshot.Config) {
		if snapshot.ReadsField(c, expr.DenylistedField) {
			msg := "reads client.denylisted, which matches every IP list that is on, including provider, crawler and monitor lists. Name the lists with client.ip_lists."
			if !anyOn {
				msg = "reads client.denylisted, but no IP list is on and downloaded, so it matches no one. Turn one on in IP lists."
			}
			out = append(out, expr.Issue{Path: path, Msg: msg})
		}
		for _, name := range snapshot.IPListNames(c) {
			switch st, ok := have[name]; {
			case !ok:
				out = append(out, expr.Issue{Path: path, Msg: fmt.Sprintf("names IP list %q, which does not exist, so it matches no one.", name)})
			case st == off:
				out = append(out, expr.Issue{Path: path, Msg: fmt.Sprintf("names IP list %q, which is off or not downloaded yet, so it matches no one until you turn it on in IP lists.", name)})
			case st == leftOut:
				out = append(out, expr.Issue{Path: path, Msg: fmt.Sprintf("names IP list %q, which is on but left out because the lists that are on pass 500,000 entries, so it matches no one.", name)})
			}
		}
	}
	for i := range c.ConfigRules {
		one := &snapshot.Config{ConfigRules: c.ConfigRules[i : i+1]}
		path := fmt.Sprintf("config.config_rules[%d].expression", i)
		warn(path, one)
		if c.ConfigRules[i].Settings.Allow {
			for _, name := range allowListNames(expr.Normalize(c.ConfigRules[i].Expression)) {
				if downloaded[name] {
					out = append(out, expr.Issue{Path: path, Msg: fmt.Sprintf("always-allow rule %s names %q, a downloaded list: whoever publishes its address decides who skips blocks, bans and rate limits. Type the addresses in a list instead.", c.ConfigRules[i].ID, name)})
				}
			}
		}
	}
	for i := range c.RateLimitRules {
		warn(fmt.Sprintf("config.rate_limit_rules[%d].expression", i), &snapshot.Config{RateLimitRules: c.RateLimitRules[i : i+1]})
	}
	for i := range c.RequestHeaderRules {
		warn(fmt.Sprintf("config.request_header_rules[%d].expression", i), &snapshot.Config{RequestHeaderRules: c.RequestHeaderRules[i : i+1]})
	}
	return out, nil
}
