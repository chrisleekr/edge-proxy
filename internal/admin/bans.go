package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

const (
	minManualBan = time.Minute
	// maxBanReason matches the column's CHECK, in characters.
	maxBanReason = 200
	// bansPerPage is one page of GET /api/bans.
	bansPerPage = 100
	// maxBanEdges bounds the per-edge rows of one ban's details.
	maxBanEdges = 50
)

func (s *Server) banRoutes() {
	s.handle("GET /api/bans", "stats.read", s.listBans)
	s.handle("GET /api/bans/{ip}", "stats.read", s.getBan)
	s.handle("POST /api/bans", "ip_lists.manage", s.createBan)
	s.handle("PATCH /api/bans", "ip_lists.manage", s.updateBan)
	s.handle("POST /api/bans/lift", "ip_lists.manage", s.liftBan)
	s.handle("GET /api/settings/bans", "config.read", s.getBanSettings)
	s.handle("PUT /api/settings/bans", "settings.manage", s.putBanSettings)
}

// BanSettings limits the bans people set. They are checked when a ban is set
// or changed, so lowering one leaves the bans that run alone. Edges check only
// the fixed ceilings, edge.MaxManualBan and edge.MaxManualBans.
type BanSettings struct {
	// MaxLength is the longest from now. Addresses change hands, so a block for
	// good belongs in an IP list.
	MaxLength snapshot.Duration `json:"max_length"`
	// MaxRunning is the most at once.
	MaxRunning int `json:"max_running"`
}

func (b BanSettings) problems() (errs []expr.Issue) {
	if d := time.Duration(b.MaxLength); d < minManualBan || d > edge.MaxManualBan || d%time.Minute != 0 {
		errs = append(errs, expr.Issue{Path: "max_length", Msg: "must be whole minutes, from 1 minute to " + spanText(edge.MaxManualBan)})
	}
	if b.MaxRunning < 1 || b.MaxRunning > edge.MaxManualBans {
		errs = append(errs, expr.Issue{Path: "max_running", Msg: fmt.Sprintf("must be from 1 to %d", edge.MaxManualBans)})
	}
	return errs
}

func loadBanSettings(ctx context.Context, q querier) (BanSettings, error) {
	b := BanSettings{MaxLength: snapshot.Duration(30 * 24 * time.Hour), MaxRunning: 1000}
	var v []byte
	err := q.QueryRow(ctx, "SELECT value FROM settings WHERE key = 'bans'").Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(v, &b)
}

func (s *Server) getBanSettings(w http.ResponseWriter, r *http.Request, _ *principal) error {
	b, err := loadBanSettings(r.Context(), s.db)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, b)
}

func (s *Server) putBanSettings(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in BanSettings
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if errs := in.problems(); errs != nil {
		return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid ban settings", Errors: errs}
	}
	ctx := r.Context()
	err := s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		before, err := loadBanSettings(ctx, tx)
		if err != nil {
			return admindb.Event{}, err
		}
		_, err = tx.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('bans', $1, $2)
			ON CONFLICT (key) DO UPDATE SET value = $1, updated_at = $2`, in, s.now())
		return admindb.Event{Action: "settings.bans", Details: map[string]any{"before": before, "after": in}}, err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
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

// banView is one banned address, however many edges reported it.
type banView struct {
	IP string `json:"ip"` // the ban key: IPv4, or the first address of an IPv6 /64
	// State is in_force, not_in_force (running, but the policy lets the client
	// through), lifting (lifted a moment ago) or ended.
	State string `json:"state"`
	// WhyNot is set with not_in_force: no_policy, kill_switch, allowlisted,
	// rule_gone or rule_no_ban, or exempt for
	// allowlisted to those who can't read the policy.
	WhyNot string `json:"why_not,omitempty"`
	// Only is active or canary when a canary runs and one version enforces it.
	Only   string    `json:"only,omitempty"`
	LastAt time.Time `json:"last_at"` // last tripped, or set by a person
	EndsAt time.Time `json:"ends_at"`
	// Trap is the reported ban the edges enforce, or the closest to it.
	Trap *trapBan `json:"trap"`
	// Manual is a person's ban, left out when it ended and a rule's runs.
	Manual *manualBan `json:"manual"`
}

// trapBan is a ban a rule set, with the request that last tripped it. The
// client chose Host, Path and UserAgent.
type trapBan struct {
	Edge      string     `json:"edge"`
	Rule      string     `json:"rule"`
	Host      string     `json:"host"`
	Path      string     `json:"path"`
	Country   string     `json:"country"`
	ASN       int64      `json:"asn"`
	UserAgent string     `json:"user_agent"`
	TrippedAt time.Time  `json:"tripped_at"`
	EndsAt    time.Time  `json:"ends_at"`
	LiftedAt  *time.Time `json:"lifted_at"`
	InForce   bool       `json:"in_force"`
	// RunAt is when this ban started; Times is how often a rule banned the
	// address since FirstAt.
	RunAt   time.Time `json:"run_at"`
	FirstAt time.Time `json:"first_at"`
	Times   int       `json:"times"`
}

// manualBan is a ban a person set.
type manualBan struct {
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedBy *string    `json:"updated_by"`
	UpdatedAt *time.Time `json:"updated_at"`
	EndsAt    time.Time  `json:"ends_at"`
}

// banPolicy is what decides whether the edges enforce a ban, for the active
// version and a canary.
type banPolicy struct {
	active, canary *snapshot.Config // nil when there is none
	canaryVersion  int64
}

func (s *Server) loadBanPolicy(ctx context.Context, q querier) (p banPolicy, err error) {
	if p.active, err = s.activeConfig(ctx, q); err != nil {
		return p, err
	}
	c, err := loadCanary(ctx, q)
	if err != nil || c == nil {
		return p, err
	}
	v, err := s.loadVersion(ctx, q, c.Version)
	if err != nil {
		return p, err
	}
	p.canary, p.canaryVersion = &v.Config, c.Version
	return p, nil
}

// enforcedBy returns, for one version, the rules that set bans, the ranges it
// never bans, and whether it enforces bans at all.
func enforcedBy(c *snapshot.Config) (rules, exempt []string, on bool) {
	rules, exempt = []string{}, []string{}
	if c == nil {
		return rules, exempt, false
	}
	for _, r := range c.ConfigRules {
		if r.Settings.Ban != nil {
			rules = append(rules, r.ID)
		}
	}
	for _, e := range c.Global.ClientAllowlist {
		if p, ok := clientPrefix(e); ok {
			exempt = append(exempt, p.String())
		}
	}
	return rules, exempt, !c.KillSwitch.Block
}

// whyNot says why no version enforces b, by the active one.
func (p banPolicy) whyNot(b *banView) string {
	switch {
	case p.active == nil:
		return "no_policy"
	case p.active.KillSwitch.Block:
		return "kill_switch"
	}
	_, exempt, _ := enforcedBy(p.active)
	net := banNet(b.IP)
	if slices.ContainsFunc(exempt, func(e string) bool {
		x := netip.MustParsePrefix(e)
		return x.Bits() <= net.Bits() && x.Contains(net.Addr())
	}) {
		return "allowlisted"
	}
	if b.Trap != nil && slices.ContainsFunc(p.active.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID == b.Trap.Rule }) {
		return "rule_no_ban"
	}
	return "rule_gone"
}

// clientPrefix parses an address or range from a policy as the edge does:
// IPv4 written in IPv6 form is IPv4.
func clientPrefix(s string) (netip.Prefix, bool) {
	p, ok := subjectPrefix(s)
	if a := p.Addr(); ok && a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p, ok
}

// banNet is what a ban on key covers: one IPv4 address or an IPv6 /64.
func banNet(key string) netip.Prefix {
	ip := netip.MustParseAddr(key)
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64)
	}
	return netip.PrefixFrom(ip, 32)
}

// bansSQL lists banned addresses, one row each. It alone decides a ban's
// state, so a filter, the list and a ban's details can't disagree. An address
// can have a row per edge; the one shown is the running one an edge keeps
// after it imports them all (ratelimit.Bans.Import): one whose rule sets bans in
// the active version, enforced or not, then the one that ends last. With none
// running it is the one that ended last, by its lift if it had one. What ended
// over a week ago is left out: the rows of a lifted address stay stored as
// long as the lift, for edges that have not heard of it.
// $1 now, $2 and $3 the active version's ban rules and exempt ranges, $4 and
// $5 the canary's, $6 and $7 whether each enforces bans, $8 the oldest lift
// still shown, $9 the oldest end. The first %s limits the rows of bans, the
// second those of manual_bans.
const bansSQL = `WITH t AS (
	SELECT DISTINCT ON (ip) * FROM (
		SELECT *, ends_at > $1 AND lifted_at IS NULL AS running, COALESCE(ends_at > $1 AND lifted_at > $8, false) AS lifting, least(ends_at, lifted_at) AS ended_at,
			$6 AND rule = ANY($2::text[]) AND NOT net <<= ANY($3::inet[]) AS act, $7 AND rule = ANY($4::text[]) AND NOT net <<= ANY($5::inet[]) AS can
		FROM (SELECT *, CASE family(ip::inet) WHEN 6 THEN set_masklen(ip::inet, 64) ELSE ip::inet END AS net FROM bans %[1]s) b
	) b ORDER BY ip, running DESC, lifting DESC, running AND rule = ANY($2::text[]) DESC, ended_at DESC
), m AS (
	SELECT *, ends_at > $1 AS running, $6 AND NOT net <<= ANY($3::inet[]) AS act, $7 AND NOT net <<= ANY($5::inet[]) AS can
	FROM (SELECT *, CASE family(ip::inet) WHEN 6 THEN set_masklen(ip::inet, 64) ELSE ip::inet END AS net FROM manual_bans %[2]s) b
), j AS (
	SELECT COALESCE(t.ip, m.ip) AS ip, greatest(t.started_at, m.created_at) AS last_at, t, m, t.rule, m.reason,
		COALESCE(t.running, false) OR COALESCE(m.running, false) AS running,
		COALESCE(t.running AND t.act, false) OR COALESCE(m.running AND m.act, false) AS act,
		COALESCE(t.running AND t.can, false) OR COALESCE(m.running AND m.can, false) AS can,
		COALESCE(t.lifting, false)
			OR COALESCE(m.ends_at > $8 AND EXISTS (SELECT FROM ban_lifts l WHERE l.ip = m.ip AND l.lifted_at = m.ends_at), false) AS lifting,
		COALESCE(
			greatest(CASE WHEN t.running AND (t.act OR t.can) THEN t.ends_at END, CASE WHEN m.running AND (m.act OR m.can) THEN m.ends_at END),
			greatest(CASE WHEN t.running THEN t.ends_at END, CASE WHEN m.running THEN m.ends_at END),
			greatest(t.ended_at, m.ends_at)) AS ends_at
	FROM t FULL JOIN m ON m.ip = t.ip
), a AS (
	SELECT *, CASE WHEN act OR can THEN 'in_force' WHEN running THEN 'not_in_force' WHEN lifting THEN 'lifting' ELSE 'ended' END AS state FROM j WHERE running OR ends_at > $9
)
SELECT ip, state, act, can, last_at, ends_at,
	CASE WHEN (t).ip IS NOT NULL THEN jsonb_build_object('edge', (t).replica, 'rule', (t).rule, 'host', (t).host, 'path', (t).path, 'country', (t).country, 'asn', (t).asn,
		'user_agent', (t).user_agent, 'tripped_at', (t).started_at, 'ends_at', (t).ends_at, 'lifted_at', (t).lifted_at, 'in_force', (t).running AND ((t).act OR (t).can),
		'run_at', COALESCE((t).run_at, (t).started_at), 'first_at', COALESCE((t).first_at, (t).started_at), 'times', (t).times) END,
	CASE WHEN (m).ip IS NOT NULL AND ((m).running OR NOT running) THEN jsonb_build_object('reason', (m).reason, 'created_by', (m).created_by, 'created_at', (m).created_at,
		'updated_by', (m).updated_by, 'updated_at', (m).updated_at, 'ends_at', (m).ends_at) END
FROM a `

// queryBans runs bansSQL. traps and people limit the rows read and rest is
// what follows the select; args are theirs, from $10.
func (s *Server) queryBans(ctx context.Context, q querier, p banPolicy, traps, people, rest string, args ...any) ([]banView, error) {
	now := s.now()
	ar, ae, aon := enforcedBy(p.active)
	cr, ce, con := enforcedBy(p.canary)
	rows, err := q.Query(ctx, fmt.Sprintf(bansSQL, traps, people)+rest, append([]any{now, ar, ae, cr, ce, aon, con, now.Add(-banLiftShown), now.Add(-banEndedKeep)}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (banView, error) {
		var b banView
		var act, can bool
		if err := r.Scan(&b.IP, &b.State, &act, &can, &b.LastAt, &b.EndsAt, &b.Trap, &b.Manual); err != nil {
			return b, err
		}
		switch {
		case b.State == "not_in_force":
			b.WhyNot = p.whyNot(&b)
		case p.canary != nil && act != can && act:
			b.Only = "active"
		case p.canary != nil && act != can:
			b.Only = "canary"
		}
		return b, nil
	})
}

// listBans pages banned addresses, newest first: those running or lifted a
// moment ago, or with state one kind only. q matches an address exactly, else
// part of an address, a rule or a reason. before is the last row's last_at and
// ip, joined with a comma.
func (s *Server) listBans(w http.ResponseWriter, r *http.Request, who *principal) error {
	v := r.URL.Query()
	state, by, q := v.Get("state"), v.Get("by"), strings.ToLower(strings.TrimSpace(v.Get("q")))
	if !slices.Contains([]string{"", "in_force", "not_in_force", "ended"}, state) {
		return fail(http.StatusBadRequest, "state must be in_force, not_in_force or ended")
	}
	if !slices.Contains([]string{"", "rule", "person"}, by) {
		return fail(http.StatusBadRequest, "by must be rule or person")
	}
	if !textFits(q, maxBanRule) {
		return fail(http.StatusBadRequest, fmt.Sprintf("q must be at most %d characters", maxBanRule))
	}
	// Newer than any ban, so the first page starts at the top.
	beforeAt, beforeIP := s.now().Add(24*time.Hour), ""
	if b := v.Get("before"); b != "" {
		at, ip, _ := strings.Cut(b, ",")
		t, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return fail(http.StatusBadRequest, "before must be an RFC 3339 time and an address, joined with a comma")
		}
		beforeAt, beforeIP = t, ip
	}
	p, err := s.loadBanPolicy(r.Context(), s.db)
	if err != nil {
		return err
	}
	traps, people, exact := "", "", ""
	if ip, err := netip.ParseAddr(q); err == nil {
		exact, q = ratelimit.BanKey(ip.Unmap().WithZone("")).String(), ""
		traps = "WHERE ip = $15"
		people = traps
	} else if state != "ended" {
		// Clients decide how many ended bans there are, so they are not read. A
		// person's ban keeps the ended one that explains it.
		traps = "WHERE ends_at > $1 OR ip = ANY(ARRAY(SELECT ip FROM manual_bans WHERE ends_at > $8))"
	}
	list, err := s.queryBans(r.Context(), s.db, p, traps, people, `WHERE (last_at < $10 OR last_at = $10 AND ip > $11) AND CASE $12 WHEN '' THEN state <> 'ended' ELSE state = $12 END
		AND CASE $13 WHEN '' THEN true WHEN 'person' THEN (m).ip IS NOT NULL AND ((m).running OR NOT running) ELSE (t).ip IS NOT NULL AND ((t).running OR NOT running) END
		AND ($14 = '' OR strpos(lower(concat_ws(' ', ip, rule, reason)), $14) > 0) AND $15::text IS NOT NULL
		ORDER BY last_at DESC, ip LIMIT `+strconv.Itoa(bansPerPage), beforeAt, beforeIP, state, by, q, exact)
	if err != nil {
		return err
	}
	for i := range list {
		list[i].hidePolicy(who)
	}
	return writeJSON(w, http.StatusOK, orEmpty(list))
}

// hidePolicy names what lets the client through only to who can read the
// policy, as the details do.
func (b *banView) hidePolicy(who *principal) {
	if b.WhyNot == "allowlisted" && !who.can("config.read") {
		b.WhyNot = "exempt"
	}
}

// banDetails is what helps a person decide about one address, banned or not.
type banDetails struct {
	IP  string   `json:"ip"`
	Ban *banView `json:"ban"` // null when nothing is known, or it ended over a week ago
	// Exempt says what makes the edges let the address through whatever ban it
	// has, and refuses a new one.
	Exempt []string `json:"exempt"`
	// Own is whether it is the reader's address, which they can't ban.
	Own bool `json:"own"`
	// Lists are the IP lists in use that hold the address, or part of its /64.
	Lists []listHit `json:"lists"`
	// Crawlers are the verified crawler range lists that hold it.
	Crawlers []string  `json:"crawlers"`
	Edges    []trapBan `json:"edges"` // every edge's report, last tripped first
	// MaxLength is the longest ban a person can set now, for the form.
	MaxLength snapshot.Duration `json:"max_length"`
}

func (s *Server) getBan(w http.ResponseWriter, r *http.Request, who *principal) error {
	key, err := banKey(r.PathValue("ip"))
	if err != nil {
		return err
	}
	ctx := r.Context()
	d := banDetails{IP: key}
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		p, err := s.loadBanPolicy(ctx, tx)
		if err != nil {
			return err
		}
		if d.Ban, err = s.banOf(ctx, tx, p, key); err != nil {
			return err
		}
		if d.Ban != nil {
			d.Ban.hidePolicy(who)
		}
		if err := s.about(ctx, tx, r, who, p, &d); err != nil {
			return err
		}
		set, err := loadBanSettings(ctx, tx)
		if err != nil {
			return err
		}
		d.MaxLength = set.MaxLength
		rows, err := tx.Query(ctx, `SELECT replica, rule, host, path, country, asn, user_agent, started_at, ends_at, lifted_at, false,
			COALESCE(run_at, started_at), COALESCE(first_at, started_at), times FROM bans WHERE ip = $1 ORDER BY started_at DESC, replica LIMIT $2`, key, maxBanEdges)
		if err != nil {
			return err
		}
		d.Edges, err = pgx.CollectRows(rows, pgx.RowToStructByPos[trapBan])
		return err
	})
	if err != nil {
		return err
	}
	d.Edges = orEmpty(d.Edges)
	return writeJSON(w, http.StatusOK, d)
}

// banOf returns the ban on key, or nil.
func (s *Server) banOf(ctx context.Context, q querier, p banPolicy, key string) (*banView, error) {
	list, err := s.queryBans(ctx, q, p, "WHERE ip = $10", "WHERE ip = $10", "", key)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// about fills in who the address may be, what exempts it and whether it is
// the reader's own.
func (s *Server) about(ctx context.Context, q querier, r *http.Request, who *principal, p banPolicy, d *banDetails) error {
	net := banNet(d.IP)
	var err error
	if d.Lists, err = listsHolding(ctx, q, net); err != nil {
		return err
	}
	uses, err := s.listUses(ctx, q)
	if err != nil {
		return err
	}
	c := clientFacts{net: net, lists: map[string]tri{}}
	for i, l := range d.Lists {
		d.Lists[i].UsedBy = orEmpty(uses[l.Name])
		c.lists[l.Name] = maybe
		if l.whole {
			c.lists[l.Name] = always
		}
	}
	d.Lists, d.Crawlers = orEmpty(d.Lists), []string{}
	rows, err := q.Query(ctx, "SELECT source_url, prefixes FROM verified_bot_sets ORDER BY source_url")
	if err != nil {
		return err
	}
	var src string
	var prefixes []string
	if _, err := pgx.ForEachRow(rows, []any{&src, &prefixes}, func() error {
		if in := c.within(prefixes); in != never {
			d.Crawlers, c.crawler = append(d.Crawlers, src), max(c.crawler, in)
		}
		return nil
	}); err != nil {
		return err
	}
	d.Exempt = []string{}
	add := func(cfg *snapshot.Config, where string) {
		if cfg == nil {
			return
		}
		for _, e := range cfg.Global.ClientAllowlist {
			if c.within([]string{e}) != never {
				d.Exempt = append(d.Exempt, fmt.Sprintf("entry %s of the trusted client allowlist (%s)", e, where))
			}
		}
		for _, x := range cfg.ConfigRules {
			if x.Settings.Allow && c.matches(expr.Normalize(x.Expression)) != never {
				d.Exempt = append(d.Exempt, fmt.Sprintf("always-allow rule %s (%s)", x.ID, where))
			}
		}
	}
	add(p.active, "the active version")
	add(p.canary, fmt.Sprintf("canary version %d", p.canaryVersion))
	// Which ranges skip enforcement is policy, and this answers for any address.
	if len(d.Exempt) > 0 && !who.can("config.read") {
		d.Exempt = []string{"a part of the policy your role can't read"}
	}
	own, err := banKey(s.peer(r))
	d.Own = err == nil && own == d.IP
	return nil
}

// tri is whether requests from an address match a condition. maybe covers
// what the address does not decide, such as a path, and an IPv6 /64 of which
// only part matches. Ordered, so "and" is min and "or" is max.
type tri int

const (
	never tri = iota
	maybe
	always
)

// clientFacts is what is known of a client from its address alone.
type clientFacts struct {
	net     netip.Prefix
	lists   map[string]tri // the IP lists that hold it
	crawler tri
}

// within says whether the address is in any of values, addresses or ranges.
func (c clientFacts) within(values []string) tri {
	in := never
	for _, v := range values {
		if p, ok := clientPrefix(v); ok && p.Overlaps(c.net) {
			in = max(in, maybe)
			if p.Bits() <= c.net.Bits() {
				return always
			}
		}
	}
	return in
}

// matches evaluates a normalized expression. Only fields the address does not
// decide can name a value list.
func (c clientFacts) matches(n expr.Node) tri {
	if n.IsGroup() {
		out := always
		if n.Combinator == "or" {
			out = never
		}
		for _, r := range n.Rules {
			if n.Combinator == "or" {
				out = max(out, c.matches(r))
			} else {
				out = min(out, c.matches(r))
			}
		}
		if n.Not {
			out = always - out
		}
		return out
	}
	values := n.Value.List
	if !n.Value.IsList {
		values = []string{n.Value.One}
	}
	var in tri
	switch n.Field {
	case "ip.src":
		in = c.within(values)
	case expr.IPListsField:
		for _, v := range values {
			in = max(in, c.lists[v])
		}
	case expr.VerifiedBotField:
		in = c.crawler
	default:
		return maybe
	}
	switch n.Operator {
	case "eq", "in", "is_true":
		return in
	case "ne", "not_in", "is_false":
		return always - in
	}
	return maybe
}

// banKey parses an address a person gave and masks it as the edges key bans.
func banKey(s string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", invalidBan("ip", "must be an IPv4 or IPv6 address")
	}
	return ratelimit.BanKey(ip.Unmap().WithZone("")).String(), nil
}

func invalidBan(path, msg string) error {
	return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid ban", Errors: []expr.Issue{{Path: path, Msg: msg}}}
}

func banReason(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || !textFits(s, maxBanReason) {
		return "", invalidBan("reason", fmt.Sprintf("must be 1 to %d characters", maxBanReason))
	}
	return s, nil
}

// bannable refuses an address the edges let through whatever ban it has, and
// the person's own. Lists and policy can change right after, which is safe:
// the edges check exemptions on every request.
func (s *Server) bannable(r *http.Request, who *principal, key string) error {
	d := banDetails{IP: key}
	err := pgx.BeginTxFunc(r.Context(), s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		p, err := s.loadBanPolicy(r.Context(), tx)
		if err != nil {
			return err
		}
		return s.about(r.Context(), tx, r, who, p, &d)
	})
	if err != nil {
		return err
	}
	if d.Own {
		return invalidBan("ip", "can't be banned: it is the address you are using now")
	}
	if len(d.Exempt) > 0 {
		return invalidBan("ip", "can't be banned: it matches "+strings.Join(d.Exempt, ", "))
	}
	return nil
}

// lockForBan takes, in the one order every writer uses, the locks for a change
// to a manual ban, and with lift to the trap bans too. The audit lock comes
// before bans, so waiting for it never holds a table every edge's sync writes.
func lockForBan(ctx context.Context, tx pgx.Tx, lift bool) error {
	if lift {
		// Serializes lifts, so ids commit in order: the ETag is max(id), and a
		// lower id committing after a higher one would leave edges on a 304.
		if _, err := tx.Exec(ctx, "LOCK TABLE ban_lifts IN EXCLUSIVE MODE"); err != nil {
			return err
		}
	}
	// Serializes people's changes, so the cap cannot race.
	if _, err := tx.Exec(ctx, "LOCK TABLE manual_bans IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	if err := admindb.LockAudit(ctx, tx); err != nil || !lift {
		return err
	}
	return lockBans(ctx, tx)
}

// liftTraps ends every ban a rule set on key before now, including one an
// edge has not reported yet.
func liftTraps(ctx context.Context, tx pgx.Tx, key, actor string, now time.Time) error {
	if _, err := tx.Exec(ctx, "INSERT INTO ban_lifts (ip, lifted_at, actor) VALUES ($1, $2, $3)", key, now, actor); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE bans SET lifted_at = $2, seq = nextval('bans_seq_seq') WHERE ip = $1 AND started_at < $2 AND ends_at > $2", key, now)
	return err
}

// setManual writes a new manual ban over an ended one, unless most run already.
func setManual(ctx context.Context, tx pgx.Tx, most int, key, reason, actor string, now, end time.Time) error {
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM manual_bans WHERE ends_at > $1", now).Scan(&n); err != nil {
		return err
	}
	if n >= most {
		return fail(http.StatusUnprocessableEntity, fmt.Sprintf("%d bans set by people are running, and the limit in Settings is %d. Lift some, raise the limit, or put the addresses in an IP list that a blocking rule uses.", n, most))
	}
	_, err := tx.Exec(ctx, `INSERT INTO manual_bans (ip, reason, created_by, created_at, ends_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (ip) DO UPDATE SET reason = $2, created_by = $3, created_at = $4, ends_at = $5, updated_by = NULL, updated_at = NULL`, key, reason, actor, now, end)
	return err
}

// banChange says when the ban ends as Duration, from now, or as EndsAt.
type banChange struct {
	IP       string     `json:"ip"`
	Duration string     `json:"duration,omitempty"`
	EndsAt   *time.Time `json:"ends_at,omitempty"`
	Reason   string     `json:"reason"`
}

// setsEnd is whether the change gives an end, which an edit may leave out.
func (c banChange) setsEnd() bool { return c.Duration != "" || c.EndsAt != nil }

// end returns when the ban ends, no later than longest from now.
func (c banChange) end(now time.Time, longest snapshot.Duration) (time.Time, error) {
	path, end := "duration", time.Time{}
	switch {
	case c.Duration != "" && c.EndsAt != nil:
		return end, invalidBan("ends_at", "can't be set together with duration")
	case c.EndsAt != nil:
		path, end = "ends_at", *c.EndsAt
	default:
		// Text that is no duration leaves the end at now, which is refused.
		d, _ := time.ParseDuration(c.Duration)
		end = now.Add(d)
	}
	if end.Before(now.Add(minManualBan)) || end.After(now.Add(time.Duration(longest))) {
		return end, invalidBan(path, "must be from 1 minute to "+spanText(time.Duration(longest))+" from now, the limit in Settings; to block an address for good, use an IP list")
	}
	return end, nil
}

// createBan bans an address on every edge for a time, with no rule.
func (s *Server) createBan(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in banChange
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	key, err := banKey(in.IP)
	if err != nil {
		return err
	}
	reason, err := banReason(in.Reason)
	if err != nil {
		return err
	}
	if err := s.bannable(r, p, key); err != nil {
		return err
	}
	ctx := r.Context()
	var end time.Time
	err = s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		if err := lockForBan(ctx, tx, false); err != nil {
			return admindb.Event{}, err
		}
		set, err := loadBanSettings(ctx, tx)
		if err != nil {
			return admindb.Event{}, err
		}
		now := s.now()
		if end, err = in.end(now, set.MaxLength); err != nil {
			return admindb.Event{}, err
		}
		pol, err := s.loadBanPolicy(ctx, tx)
		if err != nil {
			return admindb.Event{}, err
		}
		b, err := s.banOf(ctx, tx, pol, key)
		if err != nil {
			return admindb.Event{}, err
		}
		if b != nil && (b.State == "in_force" || b.Manual != nil && b.Manual.EndsAt.After(now)) {
			return admindb.Event{}, fail(http.StatusConflict, key+" is already banned; change that ban instead")
		}
		return admindb.Event{Action: "ban.created", Target: key, Details: map[string]any{"reason": reason, "ends_at": end}}, setManual(ctx, tx, set.MaxRunning, key, reason, p.actor, now, end)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"ip": key, "ends_at": end})
}

// manualBanSchema tells an edge that enforces bans people set: the first
// release that does is also the first to read this config schema.
const manualBanSchema = snapshot.LongBanSchema

// checkManualBans refuses to put a person's ban in place of a rule's while a
// live edge would apply the lift and ignore the ban.
func (s *Server) checkManualBans(ctx context.Context, q querier) error {
	instance, _, err := s.edgeBelow(ctx, q, manualBanSchema)
	if err != nil || instance == "" {
		return err
	}
	return fail(http.StatusConflict, fmt.Sprintf("edge %s is too old for bans set by people: it would let this client through instead of taking the new end. Upgrade every edge first. The rule's ban stays as it is; you can still lift it.", instance))
}

var errNoBan = fail(http.StatusNotFound, "this address has no ban in force to change")

// updateBan changes when a ban ends, its reason, or both. An exempt address is
// not refused as in createBan: the exemption may cover only some requests, and
// the edges honour it whatever the end. A
// new end is the only one: a rule's ban on the address is lifted in the same
// transaction, so it can be shortened, and a renewal already on its way does
// not bring it back.
func (s *Server) updateBan(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in banChange
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	key, err := banKey(in.IP)
	if err != nil {
		return err
	}
	reason, err := banReason(in.Reason)
	if err != nil {
		return err
	}
	newEnd := in.setsEnd()
	ctx := r.Context()
	var end time.Time
	err = s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		e := admindb.Event{Action: "ban.updated", Target: key}
		if err := lockForBan(ctx, tx, newEnd); err != nil {
			return e, err
		}
		set, err := loadBanSettings(ctx, tx)
		if err != nil {
			return e, err
		}
		now := s.now()
		if newEnd {
			if end, err = in.end(now, set.MaxLength); err != nil {
				return e, err
			}
		}
		pol, err := s.loadBanPolicy(ctx, tx)
		if err != nil {
			return e, err
		}
		b, err := s.banOf(ctx, tx, pol, key)
		if err != nil {
			return e, err
		}
		if newEnd && b != nil && b.Trap != nil && b.Trap.InForce {
			if err := s.checkManualBans(ctx, tx); err != nil {
				return e, err
			}
		}
		before := map[string]any{}
		switch {
		case b != nil && b.Manual != nil && b.Manual.EndsAt.After(now):
			before["reason"], before["ends_at"] = b.Manual.Reason, b.Manual.EndsAt
			if !newEnd {
				end = b.Manual.EndsAt
			}
			_, err = tx.Exec(ctx, "UPDATE manual_bans SET reason = $2, ends_at = $3, updated_by = $4, updated_at = $5 WHERE ip = $1", key, reason, end, p.actor, now)
		case b == nil || b.State != "in_force":
			return e, errNoBan
		case !newEnd:
			return e, invalidBan("duration", "is required: a rule set this ban, so its reason can't change alone")
		default:
			before["rule"], before["ends_at"] = b.Trap.Rule, b.Trap.EndsAt
			err = setManual(ctx, tx, set.MaxRunning, key, reason, p.actor, now, end)
		}
		if err == nil && newEnd {
			err = liftTraps(ctx, tx, key, p.actor, now)
		}
		e.Details = map[string]any{"before": before, "after": map[string]any{"reason": reason, "ends_at": end}}
		return e, err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"ip": key, "ends_at": end})
}

// liftBan ends every ban on an address on every edge, a rule's and a
// person's. An IPv6 address lifts its whole /64.
func (s *Server) liftBan(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		IP string `json:"ip"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	key, err := banKey(in.IP)
	if err != nil {
		return err
	}
	ctx := r.Context()
	err = s.change(ctx, p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		e := admindb.Event{Action: "ban.lifted", Target: key}
		if err := lockForBan(ctx, tx, true); err != nil {
			return e, err
		}
		var reason, by string
		var end time.Time
		now := s.now()
		// Ended at the lift, not deleted, so the page can say it was lifted.
		switch err := tx.QueryRow(ctx, `UPDATE manual_bans m SET ends_at = $2, updated_by = $3, updated_at = $2 FROM manual_bans old
			WHERE m.ip = $1 AND old.ip = m.ip AND m.ends_at > $2 RETURNING m.reason, m.created_by, old.ends_at`, key, now, p.actor).Scan(&reason, &by, &end); {
		case err == nil:
			e.Details = map[string]any{"reason": reason, "created_by": by, "ends_at": end}
		case !errors.Is(err, pgx.ErrNoRows):
			return e, err
		}
		return e, liftTraps(ctx, tx, key, p.actor, now)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// manualSince returns the running bans people set, or nil when tag says the
// edge holds exactly these. The tag is a hash of what is sent, so it stays
// right after a database restore and when a ban ends.
func (s *Server) manualSince(ctx context.Context, tag string) (*edge.ManualBans, error) {
	rows, err := s.edgeDB.Query(ctx, `SELECT ip, floor(extract(epoch FROM created_at) * 1000)::bigint, floor(extract(epoch FROM ends_at) * 1000)::bigint
		FROM manual_bans WHERE ends_at > $1 ORDER BY ip`, s.now())
	if err != nil {
		return nil, err
	}
	bans, err := pgx.CollectRows(rows, pgx.RowToStructByPos[edge.ManualBan])
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	for _, b := range bans {
		_, _ = fmt.Fprintln(h, b.IP, b.Start, b.End)
	}
	now := hex.EncodeToString(h.Sum(nil)[:16])
	if now == tag {
		return nil, nil
	}
	return &edge.ManualBans{Tag: now, Bans: orEmpty(bans)}, nil
}
