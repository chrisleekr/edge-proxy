package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

func trapRule() snapshot.ConfigRule {
	return snapshot.ConfigRule{ID: "trap", Expression: mustParse(`starts_with(http.request.uri.path, "/wp-")`), Settings: snapshot.Settings{Block: new("block"), Ban: new(snapshot.Duration(time.Hour))}}
}

// publishes puts testConfig with the given change live, or on a canary.
func publishes(t *testing.T, pub *client, canary bool, change func(*snapshot.Config)) {
	t.Helper()
	c := testConfig()
	c.ConfigRules = append(c.ConfigRules, trapRule())
	if change != nil {
		change(c)
	}
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	in := map[string]any{"message": "test"}
	if canary {
		in["canary_percent"] = 5
	}
	status(t, pub.do("POST", "/api/publish", in, "If-Match", pub.revision()), 201)
}

// banHarness is admin with a trap rule live, a signed-in publisher and an edge.
func banHarness(t *testing.T) (*harness, *client, *client) {
	t.Helper()
	h := newHarness(t)
	h.user("root", "admin")
	h.user("pub", "publisher")
	root, pub := h.signedIn("root"), h.signedIn("pub")
	e := h.client()
	e.token = h.edgeToken(root)
	publishes(t, pub, false, nil)
	return h, pub, e
}

func details(t *testing.T, c *client, ip string) banDetails {
	t.Helper()
	return decode[banDetails](t, c.do("GET", "/api/bans/"+url.PathEscape(ip), nil))
}

// lastAudit is the newest audit row's action, target and details.
func (h *harness) lastAudit() (action, target, actor string, details map[string]any) {
	h.t.Helper()
	var b []byte
	if err := h.db.QueryRow(h.t.Context(), "SELECT action, target, actor, details FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&action, &target, &actor, &b); err != nil {
		h.t.Fatal(err)
	}
	if err := json.Unmarshal(b, &details); err != nil {
		h.t.Fatal(err)
	}
	return action, target, actor, details
}

// A person bans an address for a time with a reason: it is listed as in force
// with who did it, sent to the edges and audited. A second ban is refused, as
// it would hide the first. An IPv6 address is banned as its /64.
func TestAPersonBansAnAddress(t *testing.T) {
	h, pub, e := banHarness(t)
	now := h.now()
	resp := pub.do("POST", "/api/bans", banChange{IP: " 2001:db8:1:2:3:4:5:6 ", Duration: "24h", Reason: " card testing "})
	status(t, resp, http.StatusCreated)
	if a, target, actor, d := h.lastAudit(); a != "ban.created" || target != "2001:db8:1:2::" || actor != "user:pub" || d["reason"] != "card testing" || d["ends_at"] == nil {
		t.Fatalf("audit %s %s by %s: %v", a, target, actor, d)
	}
	got := bans(t, pub)
	if len(got) != 1 || got[0].IP != "2001:db8:1:2::" || got[0].State != "in_force" || got[0].Trap != nil || !got[0].EndsAt.Equal(now.Add(24*time.Hour)) ||
		got[0].Manual.Reason != "card testing" || got[0].Manual.CreatedBy != "user:pub" || !got[0].LastAt.Equal(now) {
		t.Fatalf("listed %+v", got)
	}
	if m := syncBans(t, e, "edge-a", 0).Manual; m == nil || len(m.Bans) != 1 || m.Bans[0].IP != "2001:db8:1:2::" {
		t.Fatalf("sent %+v", m)
	}
	status(t, pub.do("POST", "/api/bans", banChange{IP: "2001:db8:1:2::", Duration: "1h", Reason: "again"}), http.StatusConflict)
	// Once it ended, the address can be banned again.
	h.advance(25 * time.Hour)
	pub = h.signedIn("pub")
	if got := bans(t, pub); len(got) != 0 {
		t.Fatalf("ended ban listed: %+v", got)
	}
	status(t, pub.do("POST", "/api/bans", banChange{IP: "2001:db8:1:2::", Duration: "1h", Reason: "back again"}), http.StatusCreated)
	if got := bans(t, pub); len(got) != 1 || got[0].Manual.Reason != "back again" || got[0].Manual.UpdatedBy != nil {
		t.Fatalf("listed %+v", got)
	}
}

// A ban that can't be right, or that the person may not set, changes nothing
// and leaves no audit row.
func TestARefusedBanWritesNothing(t *testing.T) {
	h, pub, e := banHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	before := len(h.actions())
	ok := banChange{IP: "203.0.113.5", Duration: "1h", Reason: "r"}
	with := func(f func(*banChange)) banChange { c := ok; f(&c); return c }
	for _, tc := range []struct {
		name   string
		who    *client
		method string
		in     any
		want   int
	}{
		{"not an address", pub, "POST", with(func(c *banChange) { c.IP = "203.0.113.0/24" }), 422},
		{"no reason", pub, "POST", with(func(c *banChange) { c.Reason = "  " }), 422},
		{"a reason over 200 characters", pub, "POST", with(func(c *banChange) { c.Reason = strings.Repeat("é", 201) }), 422},
		{"a reason with NUL", pub, "POST", with(func(c *banChange) { c.Reason = "a\x00b" }), 422},
		{"no length", pub, "POST", with(func(c *banChange) { c.Duration = "" }), 422},
		{"under a minute", pub, "POST", with(func(c *banChange) { c.Duration = "59s" }), 422},
		{"over 30 days", pub, "POST", with(func(c *banChange) { c.Duration = "720h1s" }), 422},
		{"an unknown field", pub, "POST", map[string]any{"ip": "203.0.113.5", "forever": true}, 400},
		{"the person's own address", pub, "POST", with(func(c *banChange) { c.IP = "127.0.0.1" }), 422},
		{"an editor", ed, "POST", ok, 403},
		{"an edge", e, "POST", ok, 403},
		{"an editor's change", ed, "PATCH", ok, 403},
		{"a change to an address with no ban", pub, "PATCH", ok, 404},
	} {
		t.Run(tc.name, func(t *testing.T) { status(t, tc.who.do(tc.method, "/api/bans", tc.in), tc.want) })
	}
	status(t, ed.do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.5"}), 403)
	var n int
	if err := h.db.QueryRow(t.Context(), "SELECT count(*) FROM manual_bans").Scan(&n); err != nil || n != 0 || len(h.actions()) != before {
		t.Fatalf("%d bans stored, %d audit rows written, %v", n, len(h.actions())-before, err)
	}
	status(t, pub.do("POST", "/api/bans", with(func(c *banChange) { c.Duration, c.Reason = "720h", strings.Repeat("é", 200) })), 201)
}

// An address the policy always lets through can't be banned, and the answer
// names what exempts it, for the live version and a canary.
func TestExemptAddressesCannotBeBanned(t *testing.T) {
	allow := func(id, when string) func(*snapshot.Config) {
		return func(c *snapshot.Config) {
			c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: id, Expression: mustParse(when), Settings: snapshot.Settings{Allow: true}})
		}
	}
	allowlist := func(c *snapshot.Config) { c.Global.ClientAllowlist = []string{"203.0.113.0/24", "2001:db8:1:2::7"} }
	for _, tc := range []struct {
		name   string
		canary bool
		change func(*snapshot.Config)
		ip     string
		want   string // part of the refusal; "" when it can be banned
	}{
		{"trusted allowlist", false, allowlist, "203.0.113.5", "entry 203.0.113.0/24 of the trusted client allowlist (the active version)"},
		{"trusted allowlist, one address of the /64", false, allowlist, "2001:db8:1:2::9", "entry 2001:db8:1:2::7 of the trusted client allowlist"},
		{"trusted allowlist on a canary", true, allowlist, "203.0.113.5", "(canary version 2)"},
		{"always-allow rule on an address", false, allow("office", "ip.src eq 203.0.113.5"), "203.0.113.5", "always-allow rule office (the active version)"},
		{"always-allow rule on an address and a path", false, allow("health", `ip.src eq 203.0.113.5 and http.request.uri.path eq "/health"`), "203.0.113.5", "always-allow rule health"},
		{"always-allow rule on an IP list", false, allow("partners", `client.ip_lists in {"partners"}`), "198.51.100.7", "always-allow rule partners"},
		{"always-allow rule for another address", false, allow("office", `ip.src eq 203.0.113.5 and http.request.uri.path eq "/health"`), "203.0.113.6", ""},
		{"always-allow rule on a list the address is not on", false, allow("partners", `client.ip_lists in {"partners"}`), "198.51.101.7", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, pub, _ := banHarness(t)
			status(t, pub.do("POST", "/api/ip-lists", map[string]any{"name": "partners", "entries": "198.51.100.0/24"}), 201)
			publishes(t, pub, tc.canary, tc.change)
			before := len(h.actions())
			resp := pub.do("POST", "/api/bans", banChange{IP: tc.ip, Duration: "1h", Reason: "r"})
			if tc.want == "" {
				status(t, resp, 201)
				return
			}
			if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, tc.want) {
				t.Fatalf("%d %s, want %q", resp.StatusCode, b, tc.want)
			}
			if n := len(h.actions()); n != before {
				t.Fatalf("%d audit rows written", n-before)
			}
			if d := details(t, pub, tc.ip); len(d.Exempt) != 1 || !strings.Contains(d.Exempt[0], tc.want) || d.Ban != nil {
				t.Fatalf("details %+v", d)
			}
		})
	}
}

// What an address alone decides about an expression. A condition on anything
// else may hold, and a negated one flips.
func TestExpressionsAreJudgedByAddress(t *testing.T) {
	c := clientFacts{net: netip.MustParsePrefix("203.0.113.5/32"), lists: map[string]tri{"aws": always}, crawler: always}
	six := clientFacts{net: netip.MustParsePrefix("2001:db8:1:2::/64")}
	for text, want := range map[string]tri{
		`ip.src eq 203.0.113.5`:                                       always,
		`ip.src ne 203.0.113.5`:                                       never,
		`ip.src in {203.0.113.0/24}`:                                  always,
		`not ip.src in {203.0.113.0/24}`:                              never,
		`ip.src eq 203.0.113.6`:                                       never,
		`ip.src ne 203.0.113.6`:                                       always,
		`client.ip_lists in {"aws"}`:                                  always,
		`client.ip_lists in {"gcp"}`:                                  never,
		`client.ip_lists ne "aws"`:                                    never,
		`client.verified_bot`:                                         always,
		`not client.verified_bot`:                                     never,
		`http.host eq "a.example.com"`:                                maybe,
		`ip.src eq 203.0.113.5 and http.host eq "a.example.com"`:      maybe,
		`ip.src eq 203.0.113.6 and http.host eq "a.example.com"`:      never,
		`ip.src eq 203.0.113.6 or http.host eq "a.example.com"`:       maybe,
		`not (ip.src eq 203.0.113.5 or http.host eq "a.example.com")`: never,
	} {
		if got := c.matches(expr.Normalize(mustParse(text))); got != want {
			t.Errorf("%s: %d, want %d", text, got, want)
		}
	}
	for text, want := range map[string]tri{`ip.src eq 2001:db8:1:2::7`: maybe, `ip.src in {2001:db8:1::/48}`: always, `ip.src eq 2001:db8:1:3::7`: never} {
		if got := six.matches(expr.Normalize(mustParse(text))); got != want {
			t.Errorf("%s for a /64: %d, want %d", text, got, want)
		}
	}
}

// A listed ban says whether the client is refused now, and why not: its rule
// is gone or no longer bans, blocking is off, or the address is exempt. A ban
// a person set needs no rule.
func TestABanSaysWhetherItIsInForce(t *testing.T) {
	none := func(c *snapshot.Config) { c.ConfigRules = c.ConfigRules[:1] }
	type want struct{ trap, trapWhy, manual, manualWhy, only string }
	for _, tc := range []struct {
		name           string
		active, canary func(*snapshot.Config)
		want           want
	}{
		{"rule live", nil, nil, want{trap: "in_force", manual: "in_force"}},
		{"rule removed", none, nil, want{"not_in_force", "rule_gone", "in_force", "", ""}},
		{"rule no longer bans", func(c *snapshot.Config) { c.ConfigRules[1].Settings.Ban = nil }, nil, want{"not_in_force", "rule_no_ban", "in_force", "", ""}},
		{"kill switch", func(c *snapshot.Config) { c.KillSwitch.Block = true }, nil, want{"not_in_force", "kill_switch", "not_in_force", "kill_switch", ""}},
		{"allowlisted", func(c *snapshot.Config) { c.Global.ClientAllowlist = []string{"203.0.113.0/24"} }, nil, want{"not_in_force", "allowlisted", "not_in_force", "allowlisted", ""}},
		{"rule only on the canary", none, func(*snapshot.Config) {}, want{trap: "in_force", manual: "in_force", only: "canary"}},
		{"rule only on the active version", nil, none, want{trap: "in_force", manual: "in_force", only: "active"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, pub, e := banHarness(t)
			syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
			status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.6", Duration: "1h", Reason: "r"}), 201)
			if tc.active != nil {
				publishes(t, pub, false, tc.active)
			}
			if tc.canary != nil {
				publishes(t, pub, true, tc.canary)
			}
			trap, manual := details(t, pub, "203.0.113.5").Ban, details(t, pub, "203.0.113.6").Ban
			if got := (want{trap.State, trap.WhyNot, manual.State, manual.WhyNot, trap.Only}); got != tc.want || manual.Only != "" {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			// The filters use the same state.
			inForce := decode[[]banView](t, pub.do("GET", "/api/bans?state="+trap.State, nil))
			if !slices.ContainsFunc(inForce, func(b banView) bool { return b.IP == "203.0.113.5" }) {
				t.Fatalf("not under its own state: %+v", inForce)
			}
		})
	}
	t.Run("nothing published", func(t *testing.T) {
		h, pub, e, _ := listHarness(t)
		syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
		if b := details(t, pub, "203.0.113.5").Ban; b.State != "not_in_force" || b.WhyNot != "no_policy" {
			t.Fatalf("%+v", b)
		}
	})
}

// A person changes their own ban: a new end counts from now, longer or
// shorter, and a reason alone keeps the end. Each is audited with both sides.
func TestAPersonChangesTheirBan(t *testing.T) {
	h, pub, _ := banHarness(t)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "2h", Reason: "first"}), 201)
	end := h.now().Add(2 * time.Hour)
	for _, step := range []struct {
		duration, reason string
		end              time.Duration // from the time of the change; 0 keeps the last
	}{{"240h", "still at it", 240 * time.Hour}, {"5m", "apologised", 5 * time.Minute}, {"", "typo", 0}} {
		h.advance(time.Minute)
		if step.end > 0 {
			end = h.now().Add(step.end)
		}
		old := details(t, pub, "203.0.113.5").Ban
		status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: step.duration, Reason: step.reason}), 200)
		b := details(t, pub, "203.0.113.5").Ban
		if !b.EndsAt.Equal(end) || b.Manual.Reason != step.reason || *b.Manual.UpdatedBy != "user:pub" || !b.Manual.UpdatedAt.Equal(h.now()) || b.State != "in_force" {
			t.Fatalf("after %+v: %+v %+v", step, b, b.Manual)
		}
		a, _, _, d := h.lastAudit()
		before, after := d["before"].(map[string]any), d["after"].(map[string]any)
		if a != "ban.updated" || before["reason"] != old.Manual.Reason || after["reason"] != step.reason || before["ends_at"] == nil || (before["ends_at"] == after["ends_at"]) != (step.end == 0) {
			t.Fatalf("audit %s %v", a, d)
		}
	}
	h.advance(time.Hour)
	status(t, h.signedIn("pub").do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: "1h", Reason: "late"}), 404)
}

// A person shortens a trap's ban. It becomes theirs, the trap's is lifted, and
// a renewal the client made before the change, still on its way from another
// edge, does not bring it back. What tripped the rule stays on the page. A
// trip after the change is a new ban.
func TestAPersonChangesATrapsBan(t *testing.T) {
	h, pub, e := banHarness(t)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	h.advance(time.Minute)
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Reason: "no end given"}), 422)
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: "10m", Reason: "a customer"}), 200)
	end := h.now().Add(10 * time.Minute)
	if a, _, _, d := h.lastAudit(); a != "ban.updated" || d["before"].(map[string]any)["rule"] != "trap" {
		t.Fatalf("audit %s %v", a, d)
	}
	h.advance(time.Second)
	late := syncBans(t, e, "edge-b", 0, ban("203.0.113.5", h.now().Add(-30*time.Second), time.Hour))
	if len(late.Bans) != 2 || late.Bans[0].Lifted == 0 || late.Bans[1].Lifted == 0 || len(late.Manual.Bans) != 1 || late.Manual.Bans[0].End != end.UnixMilli() {
		t.Fatalf("edge-b got %+v and %+v", late.Bans, late.Manual)
	}
	d := details(t, pub, "203.0.113.5")
	if !d.Ban.EndsAt.Equal(end) || d.Ban.Manual.Reason != "a customer" || d.Ban.Trap.Path != "/wp-login.php" || d.Ban.Trap.InForce || len(d.Edges) != 2 {
		t.Fatalf("details %+v %+v", d.Ban, d.Ban.Trap)
	}
	h.advance(time.Second)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	b := details(t, pub, "203.0.113.5").Ban
	if !b.Trap.InForce || b.Trap.Times != 2 || !b.EndsAt.After(end) {
		t.Fatalf("after a new trip: %+v %+v", b, b.Trap)
	}
}

// A ban that is not in force can't be changed, since that would start to
// refuse the client. A person can ban the address instead.
func TestABanThatIsSetAsideIsNotChanged(t *testing.T) {
	h, pub, e := banHarness(t)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	publishes(t, pub, false, func(c *snapshot.Config) { c.ConfigRules = c.ConfigRules[:1] })
	change := banChange{IP: "203.0.113.5", Duration: "10m", Reason: "r"}
	status(t, pub.do("PATCH", "/api/bans", change), 404)
	status(t, pub.do("POST", "/api/bans", change), 201)
	if b := details(t, pub, "203.0.113.5").Ban; b.State != "in_force" || b.Trap == nil || b.Trap.InForce {
		t.Fatalf("%+v", b)
	}
}

// A lift ends a person's ban and a trap's on the same address together, and
// its audit row keeps what the person had written.
func TestALiftEndsBothBans(t *testing.T) {
	h, pub, e := banHarness(t)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "2h", Reason: "scraping"}), 201)
	first := syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	h.advance(time.Second)
	status(t, pub.do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.5"}), 204)
	if a, target, _, d := h.lastAudit(); a != "ban.lifted" || target != "203.0.113.5" || d["reason"] != "scraping" || d["created_by"] != "user:pub" {
		t.Fatalf("audit %s %s %v", a, target, d)
	}
	got := decode[edge.BanSyncAnswer](t, e.do("POST", "/v1/bans", edge.BanSync{Instance: "edge-a", Cursor: first.Cursor, ManualTag: first.Manual.Tag}))
	if len(got.Bans) != 1 || got.Bans[0].Lifted == 0 || got.Manual == nil || len(got.Manual.Bans) != 0 {
		t.Fatalf("edge got %+v and %+v", got.Bans, got.Manual)
	}
	if b := bans(t, pub); len(b) != 1 || b[0].State != "lifting" {
		t.Fatalf("listed %+v", b)
	}
}

// fillManual stores n bans people set, ending after end.
func (h *harness) fillManual(n int, base string, end time.Duration) {
	h.t.Helper()
	if _, err := h.db.Exec(h.t.Context(), `INSERT INTO manual_bans (ip, reason, created_by, created_at, ends_at)
		SELECT host($1::inet + g), 'r', 'user:pub', $2, $3 FROM generate_series(1, $4) g`, base, h.now().Add(-time.Hour), h.now().Add(end), n); err != nil {
		h.t.Fatal(err)
	}
}

// People can hold 1,000 bans at once unless the setting says otherwise. Ended
// ones don't count, and a ban over the cap is refused with what to do instead.
func TestManualBansAreCapped(t *testing.T) {
	h, pub, _ := banHarness(t)
	h.fillManual(999, "10.0.0.0", time.Hour)
	h.fillManual(5, "10.9.0.0", -time.Minute)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "1h", Reason: "the 1,000th"}), 201)
	resp := pub.do("POST", "/api/bans", banChange{IP: "203.0.113.6", Duration: "1h", Reason: "one too many"})
	if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, "the limit in Settings is 1000") || !strings.Contains(b, "IP list") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: "2h", Reason: "at the cap"}), 200)
}

// Raising a limit allows more at once and longer; lowering one leaves the bans
// that run alone, and applies to the next ban set or changed.
func TestBanSettingsLimitTheNextBan(t *testing.T) {
	h, pub, e := banHarness(t)
	root := h.signedIn("root")
	set := func(length time.Duration, most int) {
		t.Helper()
		status(t, root.do("PUT", "/api/settings/bans", BanSettings{MaxLength: snapshot.Duration(length), MaxRunning: most}), 204)
	}
	const day = 24 * time.Hour
	h.fillManual(1000, "10.0.0.0", time.Hour)
	set(90*day, 1001)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "2160h", Reason: "90 days"}), 201)
	if d := details(t, pub, "203.0.113.5"); d.MaxLength != snapshot.Duration(90*day) {
		t.Fatalf("the form is told %v", time.Duration(d.MaxLength))
	}

	set(12*time.Hour, 1)
	m := syncBans(t, e, "edge-a", 0).Manual
	if m == nil || len(m.Bans) != 1001 || !slices.ContainsFunc(m.Bans, func(b edge.ManualBan) bool {
		return b.IP == "203.0.113.5" && b.End == h.now().Add(90*day).UnixMilli()
	}) {
		t.Fatal("lowering the limits changed the bans edges get")
	}
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Reason: "a better reason"}), 200)
	if b := details(t, pub, "203.0.113.5").Ban; !b.EndsAt.Equal(h.now().Add(90 * day)) {
		t.Fatalf("a new reason moved the end to %v", b.EndsAt)
	}
	resp := pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: "13h", Reason: "r"})
	if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, "from 1 minute to 12 hours") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: "12h", Reason: "r"}), 200)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.6", Duration: "1h", Reason: "over the cap"}), 422)
}

// The limits are changed only by those who manage settings, within the
// ceilings edges enforce, and each change is audited with both values.
func TestBanSettingsAreValidatedAndAudited(t *testing.T) {
	h, pub, _ := banHarness(t)
	root := h.signedIn("root")
	if s := body(pub.do("GET", "/api/settings/bans", nil)); strings.TrimSpace(s) != `{"max_length":"720h0m0s","max_running":1000}` {
		t.Fatalf("defaults %s", s)
	}
	before := len(h.actions())
	for _, tc := range []struct {
		name string
		who  *client
		in   string
		want int
		say  string
	}{
		{"a publisher", pub, `{"max_length":"24h","max_running":10}`, 403, ""},
		{"over a year", root, `{"max_length":"8761h","max_running":10}`, 422, "from 1 minute to 365 days"},
		{"part of a minute", root, `{"max_length":"90s","max_running":10}`, 422, "whole minutes"},
		{"more than edges hold", root, `{"max_length":"24h","max_running":5001}`, 422, "from 1 to 5000"},
		{"none at once", root, `{"max_length":"24h","max_running":0}`, 422, "max_running"},
		{"no length", root, `{"max_running":10}`, 422, "max_length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := tc.who.do("PUT", "/api/settings/bans", json.RawMessage(tc.in))
			if b := body(resp); resp.StatusCode != tc.want || !strings.Contains(b, tc.say) {
				t.Fatalf("%d %s", resp.StatusCode, b)
			}
		})
	}
	if len(h.actions()) != before {
		t.Fatal("a refused change wrote an audit row")
	}
	status(t, root.do("PUT", "/api/settings/bans", json.RawMessage(`{"max_length":"8760h","max_running":5000}`)), 204)
	action, _, actor, d := h.lastAudit()
	if want := map[string]any{"before": map[string]any{"max_length": "720h0m0s", "max_running": 1000.0}, "after": map[string]any{"max_length": "8760h0m0s", "max_running": 5000.0}}; action != "settings.bans" || actor != "user:root" || !reflect.DeepEqual(d, want) {
		t.Fatalf("%s by %s: %v", action, actor, d)
	}
}

// A person can give the moment a ban ends instead of a length.
func TestABanEndsAtTheMomentGiven(t *testing.T) {
	h, pub, e := banHarness(t)
	in := func(d time.Duration) *time.Time { at := h.now().Add(d); return &at }
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", EndsAt: in(36 * time.Hour), Reason: "until Monday"}), 201)
	if m := syncBans(t, e, "edge-a", 0).Manual; m == nil || m.Bans[0].End != in(36*time.Hour).UnixMilli() {
		t.Fatalf("edges get %+v", m)
	}
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", EndsAt: in(time.Hour), Reason: "sooner"}), 200)
	if b := details(t, pub, "203.0.113.5").Ban; !b.EndsAt.Equal(*in(time.Hour)) {
		t.Fatalf("ends %v", b.EndsAt)
	}
	for name, c := range map[string]banChange{
		"in the past":            {EndsAt: in(-time.Hour)},
		"over 30 days away":      {EndsAt: in(30*24*time.Hour + time.Second)},
		"together with a length": {EndsAt: in(time.Hour), Duration: "1h"},
	} {
		c.IP, c.Reason = "203.0.113.5", "r"
		resp := pub.do("PATCH", "/api/bans", c)
		if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, `"path":"ends_at"`) {
			t.Errorf("%s: %d %s", name, resp.StatusCode, b)
		}
	}
}

// The list holds each address once, pages without a gap or a repeat, and finds
// a ban by address, rule or reason, by who set it, and after it ended.
func TestTheBanListIsSearchedAndPaged(t *testing.T) {
	h, pub, e := banHarness(t)
	now := h.now()
	if _, err := h.db.Exec(t.Context(), `INSERT INTO bans (replica, ip, rule, host, path, started_at, ends_at)
		SELECT r, host('10.0.0.0'::inet + g), 'trap', 'h', '/', $1::timestamptz - (g / 3) * interval '1 second', $2 FROM generate_series(1, 150) g, unnest(ARRAY['edge-a', 'edge-b']) r`, now.Add(-time.Minute), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "1h", Reason: "Card testing"}), 201)
	other := ban("198.51.100.1", now.Add(-3*time.Hour), time.Hour)
	other.Rule = "honeypot"
	syncBans(t, e, "edge-a", 0, other)
	get := func(query string) (ips []string, next string) {
		t.Helper()
		list := decode[[]banView](t, pub.do("GET", "/api/bans?"+query, nil))
		for _, b := range list {
			ips = append(ips, b.IP)
		}
		if n := len(list); n > 0 {
			next = url.QueryEscape(list[n-1].LastAt.Format(time.RFC3339Nano) + "," + list[n-1].IP)
		}
		return ips, next
	}
	p1, next := get("")
	p2, _ := get("before=" + next)
	all := append(slices.Clone(p1), p2...)
	slices.Sort(all)
	if len(p1) != bansPerPage || len(p2) != 51 || p1[0] != "203.0.113.5" || len(slices.Compact(all)) != 151 {
		t.Fatalf("pages of %d and %d, first %s", len(p1), len(p2), p1[0])
	}
	for query, want := range map[string]string{
		"q=10.0.0.7":                  "10.0.0.7",
		"q=card":                      "203.0.113.5",
		"by=person":                   "203.0.113.5",
		"q=HONEY":                     "",
		"q=honey&state=ended":         "198.51.100.1",
		"q=198.51.100.1&state=ended":  "198.51.100.1",
		"q=203.0.113.&state=in_force": "203.0.113.5",
		"q=203.0.113.5&by=rule":       "",
		"state=not_in_force":          "",
		"q=10.0.0.150&by=rule":        "10.0.0.150",
	} {
		if got, _ := get(query); strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %q", query, got, want)
		}
	}
	for _, bad := range []string{"state=lost", "by=me", "before=yesterday", "q=" + strings.Repeat("a", 201)} {
		status(t, pub.do("GET", "/api/bans?"+bad, nil), 400)
	}
}

// The details hold what a person decides by: the client that tripped the rule,
// the lists and crawlers it is on with the rules that use them, and every
// edge's report. Text the client chose comes back as it was sent.
func TestBanDetailsHelpAPersonDecide(t *testing.T) {
	h, pub, e := banHarness(t)
	status(t, pub.do("POST", "/api/ip-lists", map[string]any{"name": "scanners", "entries": "203.0.113.0/24"}), 201)
	if _, err := h.db.Exec(t.Context(), `INSERT INTO verified_bot_sets (source_url, fetched_at, prefixes) VALUES ('https://bots.example.com/googlebot.json', now(), '["203.0.113.4/31"]')`); err != nil {
		t.Fatal(err)
	}
	publishes(t, pub, false, func(c *snapshot.Config) {
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "block-scanners", Expression: mustParse(`client.ip_lists in {"scanners"}`), Settings: snapshot.Settings{Block: new("block")}})
	})
	x := ban("203.0.113.5", h.now().Add(-time.Minute), time.Hour)
	x.Country, x.ASN, x.UserAgent, x.Path = "NL", 64500, `<a href="//evil">`, "/\u202egnp.exe"
	syncBans(t, e, "edge-a", 0, x)
	syncBans(t, e, "edge-b", 0, ban("203.0.113.5", h.now(), time.Hour))
	d := details(t, pub, "203.0.113.5")
	if d.Ban.Trap.Edge != "edge-b" || len(d.Edges) != 2 || d.Edges[0].Edge != "edge-b" {
		t.Fatalf("shown %+v of %+v", d.Ban.Trap, d.Edges)
	}
	if a := d.Edges[1]; a.Country != "NL" || a.ASN != 64500 || a.UserAgent != x.UserAgent || a.Path != x.Path {
		t.Fatalf("client %+v", a)
	}
	if len(d.Lists) != 1 || d.Lists[0].Name != "scanners" || d.Lists[0].Prefix != "203.0.113.0/24" || !slices.Equal(d.Lists[0].UsedBy, []string{"rule block-scanners (the draft, the active version)"}) ||
		!slices.Equal(d.Crawlers, []string{"https://bots.example.com/googlebot.json"}) || len(d.Exempt) != 0 {
		t.Fatalf("known as %+v %v %v", d.Lists, d.Crawlers, d.Exempt)
	}
	none := pub.do("GET", "/api/bans/192.0.2.9", nil)
	if b := strings.TrimSpace(body(none)); b != `{"ip":"192.0.2.9","ban":null,"exempt":[],"own":false,"lists":[],"crawlers":[],"edges":[],"max_length":"720h0m0s"}` {
		t.Fatalf("an address nobody banned: %s", b)
	}
	status(t, pub.do("GET", "/api/bans/nope", nil), 422)
}

// realEdges starts edges on one admin, on the real clock. start runs one and
// returns its URL; get is a client's status for a path.
func realEdges(t *testing.T, h *harness, pub *client) (start func(name string) string, get func(base, path string) int) {
	t.Helper()
	return realEdgesLogging(t, h, pub, slog.New(slog.DiscardHandler))
}

func realEdgesLogging(t *testing.T, h *harness, pub *client, log *slog.Logger) (start func(name string) string, get func(base, path string) int) {
	t.Helper()
	h.s.now = time.Now
	plain := httptest.NewServer(h.s.Handler())
	t.Cleanup(plain.Close)
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(up.Close)
	token := h.edgeToken(pub)
	return func(name string) string {
			cfg, err := edge.LoadConfig(env(map[string]string{"ADMIN_URL": plain.URL, "EDGE_SERVICE_TOKEN": token, "CLIENT_IP_SOURCE": "cloudfront", "TRUSTED_PROXIES": "127.0.0.1/32", "UPSTREAM_URL": up.URL, "INSTANCE": name, "DRAIN_DELAY": "1ms", "STATS_INTERVAL": "200ms"}))
			if err != nil {
				t.Fatal(err)
			}
			pubL, _ := net.Listen("tcp", "127.0.0.1:0")
			inL, _ := net.Listen("tcp", "127.0.0.1:0")
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- edge.New(cfg, log, nil).Run(ctx, pubL, inL) }()
			t.Cleanup(func() { cancel(); <-done })
			waitFor(t, func() bool {
				resp, err := http.Get("http://" + inL.Addr().String() + "/readyz")
				if err != nil {
					return false
				}
				_ = resp.Body.Close()
				return resp.StatusCode == 200
			})
			return "http://" + pubL.Addr().String()
		}, func(base, path string) int {
			req, _ := http.NewRequest("GET", base+path, nil)
			req.Header.Set("CloudFront-Viewer-Address", "203.0.113.77:1")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode
		}
}

// Two real edges follow every change a person makes to a ban: set, extended,
// shortened and lifted, for their own ban and for a trap's. An edge started
// while a ban runs refuses the client from its first request.
func TestTwoEdgesFollowAPersonsBan(t *testing.T) {
	h, pub, _ := banHarness(t)
	h.user("root2", "admin")
	start, get := realEdges(t, h, h.signedIn("root2"))
	a, b := start("edge-a"), start("edge-b")
	const ip = "203.0.113.77"
	both := func(want int) {
		t.Helper()
		t0 := time.Now()
		for _, x := range []string{a, b} {
			waitFor(t, func() bool { return get(x, "/") == want })
		}
		t.Logf("both edges answered %d after %v", want, time.Since(t0).Round(time.Millisecond))
	}
	shorten := func() {
		t.Helper()
		// The API's shortest ban is a minute; move the end the way it would.
		if _, err := h.db.Exec(t.Context(), "UPDATE manual_bans SET ends_at = $1 WHERE ip = $2", time.Now().Add(1500*time.Millisecond), ip); err != nil {
			t.Fatal(err)
		}
	}
	both(200)
	status(t, pub.do("POST", "/api/bans", banChange{IP: ip, Duration: "1h", Reason: "scraping"}), 201)
	both(403)
	if c := start("edge-c"); get(c, "/") != 403 {
		t.Fatal("a new edge served the banned client")
	}
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: ip, Duration: "2h", Reason: "still scraping"}), 200)
	time.Sleep(1500 * time.Millisecond)
	both(403)
	shorten()
	both(200)
	// A trap's ban, tripped on both edges at once so each has a report on its
	// way to admin while the person takes the ban over and shortens it.
	if x, y := get(a, "/wp-login.php"), get(b, "/wp-login.php"); x != 403 || y != 403 {
		t.Fatal("trap did not block")
	}
	waitFor(t, func() bool { b := details(t, pub, ip).Ban; return b != nil && b.State == "in_force" })
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: ip, Duration: "1m", Reason: "a customer"}), 200)
	for t0 := time.Now(); time.Since(t0) < 2*time.Second; time.Sleep(20 * time.Millisecond) {
		if x, y := get(a, "/"), get(b, "/"); x != 403 || y != 403 {
			t.Fatalf("let through while the person's ban runs: %d and %d after %v", x, y, time.Since(t0))
		}
	}
	shorten()
	both(200)
	time.Sleep(1500 * time.Millisecond)
	both(200) // no renewal brought the trap's ban back
	// A lift ends either kind.
	lift := map[string]string{"ip": ip}
	status(t, pub.do("POST", "/api/bans", banChange{IP: ip, Duration: "1h", Reason: "again"}), 201)
	both(403)
	status(t, pub.do("POST", "/api/bans/lift", lift), 204)
	both(200)
	get(a, "/wp-login.php")
	get(b, "/wp-login.php")
	waitFor(t, func() bool { return details(t, pub, ip).Ban.State == "in_force" })
	status(t, pub.do("POST", "/api/bans/lift", lift), 204)
	both(200)
	time.Sleep(1500 * time.Millisecond)
	both(200)
}

// Which addresses skip enforcement is policy. A token that can't read the
// policy learns that an address is exempt, not what exempts it.
func TestExemptionsAreNamedOnlyToThoseWhoReadThePolicy(t *testing.T) {
	h, pub, _ := banHarness(t)
	publishes(t, pub, false, func(c *snapshot.Config) { c.Global.ClientAllowlist = []string{"203.0.113.0/24"} })
	tok := h.client()
	tok.token = decode[struct{ Token string }](t, h.signedIn("root").do("POST", "/api/tokens", map[string]any{"name": "bans", "kind": "user", "scopes": []string{"stats.read", "ip_lists.manage"}, "expires_in": "1h"})).Token
	d := details(t, tok, "203.0.113.5")
	refused := body(tok.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "1h", Reason: "r"}))
	if len(d.Exempt) != 1 || strings.Contains(d.Exempt[0], "203.0.113.0/24") || strings.Contains(refused, "203.0.113.0/24") || !strings.Contains(refused, d.Exempt[0]) {
		t.Fatalf("details %v, refusal %s", d.Exempt, refused)
	}
	// A ban set before the address was allowlisted says why it is not in force
	// in no more detail.
	h.fillManual(1, "203.0.113.4", time.Hour)
	if a, b := bans(t, tok)[0].WhyNot, details(t, tok, "203.0.113.5").Ban.WhyNot; a != "exempt" || b != "exempt" {
		t.Fatalf("without config.read the list says %q and the details %q", a, b)
	}
	if a, b := bans(t, pub)[0].WhyNot, details(t, pub, "203.0.113.5").Ban.WhyNot; a != "allowlisted" || b != "allowlisted" {
		t.Fatalf("with config.read the list says %q and the details %q", a, b)
	}
}

// A person can't ban their own address, but the edges would: it is not listed
// as something that lets its requests through.
func TestAPersonsOwnAddressIsNotAnExemption(t *testing.T) {
	_, pub, _ := banHarness(t)
	d := details(t, pub, "127.0.0.1")
	if !d.Own || len(d.Exempt) != 0 || details(t, pub, "203.0.113.5").Own {
		t.Fatalf("details %+v", d)
	}
	if b := body(pub.do("POST", "/api/bans", banChange{IP: "127.0.0.1", Duration: "1h", Reason: "r"})); !strings.Contains(b, "it is the address you are using now") {
		t.Fatal(b)
	}
}

// An exemption can cover only some requests, so a ban that runs on such an
// address can still be moved either way.
func TestABanOnAnExemptAddressCanBeChanged(t *testing.T) {
	h, pub, _ := banHarness(t)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "2h", Reason: "r"}), 201)
	publishes(t, pub, false, func(c *snapshot.Config) {
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "health", Expression: mustParse(`ip.src eq 203.0.113.5 and http.request.uri.path eq "/health"`), Settings: snapshot.Settings{Allow: true}})
	})
	for _, length := range []string{"1h", "5h"} {
		status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: length, Reason: "r"}), 200)
	}
	if d := details(t, pub, "203.0.113.5"); d.Ban.State != "in_force" || !d.Ban.EndsAt.Equal(h.now().Add(5*time.Hour)) || len(d.Exempt) != 1 {
		t.Fatalf("details %+v", d)
	}
}

// A person's ban that was lifted stays on the page as lifted, with who lifted
// it, then as ended. It is not sent to edges, and can be set again at once.
func TestALiftedPersonsBanStaysOnThePage(t *testing.T) {
	h, pub, e := banHarness(t)
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "2h", Reason: "scraping"}), 201)
	h.advance(time.Minute)
	status(t, h.signedIn("root").do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.5"}), 204)
	if m := syncBans(t, e, "edge-a", 0).Manual; m == nil || len(m.Bans) != 0 {
		t.Fatalf("sent %+v", m)
	}
	if b := bans(t, pub); len(b) != 1 || b[0].State != "lifting" || !b[0].EndsAt.Equal(h.now()) || b[0].Manual.Reason != "scraping" || *b[0].Manual.UpdatedBy != "user:root" {
		t.Fatalf("listed %+v", b)
	}
	h.advance(banLiftShown + time.Second)
	if b := bans(t, pub); len(b) != 0 {
		t.Fatalf("still listed %+v", b)
	}
	if b := details(t, pub, "203.0.113.5").Ban; b == nil || b.State != "ended" {
		t.Fatalf("details %+v", b)
	}
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.5", Duration: "1h", Reason: "back"}), 201)
	if b := bans(t, pub); len(b) != 1 || b[0].State != "in_force" || b[0].Manual.UpdatedBy != nil {
		t.Fatalf("listed %+v", b)
	}
}

// An edge applies lifts from its IP list poll too, and that answer carries no
// bans people set. A lift that a person's new end stands in for stays out of it,
// or the client would get through until the next ban sync. It goes out once the
// person's ban is over, and a real lift goes out at once.
func TestTheIPListAnswerHoldsBackALiftThatAPersonsBanReplaces(t *testing.T) {
	h, pub, e := banHarness(t)
	lifts := func(tag string) (string, []edge.BanLift) {
		t.Helper()
		resp := e.do("GET", "/v1/ip-lists", nil, "If-None-Match", tag)
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		return resp.Header.Get("ETag"), decode[edge.IPListsResponse](t, resp).Lifts
	}
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), 20*time.Hour), ban("203.0.113.6", h.now(), 20*time.Hour))
	h.advance(time.Minute)
	for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
		status(t, pub.do("PATCH", "/api/bans", banChange{IP: ip, Duration: "10m", Reason: "r"}), 200)
	}
	tag, got := lifts("")
	if len(got) != 0 {
		t.Fatalf("sent %+v without the bans that replace them", got)
	}
	status(t, pub.do("POST", "/api/bans/lift", map[string]string{"ip": "203.0.113.6"}), 204)
	tag, got = lifts(tag)
	if len(got) == 0 || slices.ContainsFunc(got, func(l edge.BanLift) bool { return l.IP != "203.0.113.6" }) {
		t.Fatalf("after a real lift: %+v", got)
	}
	h.advance(11 * time.Minute)
	if _, got = lifts(tag); !slices.ContainsFunc(got, func(l edge.BanLift) bool { return l.IP == "203.0.113.5" }) {
		t.Fatalf("after the person's ban ended: %+v", got)
	}
}

// An edge from before bans people set would apply the lift and not the new
// ban, so a rule's ban gets no new end until every live edge is upgraded. The
// person's own ban, a reason alone and a lift don't depend on it.
func TestATrapsBanIsNotChangedWhileAnOldEdgeRuns(t *testing.T) {
	h, pub, e := banHarness(t)
	report := edge.StatsReport{Instance: "old-edge", MaxSchema: 18, Deployment: h.s.cfg.Deployment.Fingerprint()}
	status(t, e.do("POST", "/v1/edge/report", report), 200)
	syncBans(t, e, "old-edge", 0, ban("203.0.113.5", h.now(), time.Hour))
	status(t, pub.do("POST", "/api/bans", banChange{IP: "203.0.113.6", Duration: "1h", Reason: "r"}), 201)
	h.advance(time.Second)
	before := len(h.actions())
	change := banChange{IP: "203.0.113.5", Duration: "10m", Reason: "r"}
	resp := pub.do("PATCH", "/api/bans", change)
	if b := body(resp); resp.StatusCode != 409 || !strings.Contains(b, "edge old-edge") || len(h.actions()) != before {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	if got := syncBans(t, e, "edge-b", 0); len(got.Bans) != 1 || got.Bans[0].Lifted != 0 {
		t.Fatalf("a refused change lifted the ban: %+v", got.Bans)
	}
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.6", Duration: "10m", Reason: "r"}), 200)
	report.MaxSchema = snapshot.SupportedSchema
	status(t, e.do("POST", "/v1/edge/report", report), 200)
	status(t, pub.do("PATCH", "/api/bans", change), 200)
}

// Two edges report different bans on one address during a canary. The page
// shows the one every edge keeps after it imports both.
func TestTheBanShownIsTheOneEdgesKeep(t *testing.T) {
	h, pub, e := banHarness(t)
	rule := func(c *snapshot.Config, id string) {
		r := trapRule()
		r.ID = id
		c.ConfigRules = append(c.ConfigRules, r)
	}
	publishes(t, pub, false, func(c *snapshot.Config) { rule(c, "both"); rule(c, "live-only") })
	publishes(t, pub, true, func(c *snapshot.Config) { rule(c, "both"); rule(c, "canary-only") })
	live := map[string]bool{"trap": true, "both": true, "live-only": true}
	for i, tc := range []struct{ short, long, want, only string }{
		{"live-only", "canary-only", "live-only", "active"},
		{"both", "live-only", "live-only", "active"},
		{"live-only", "both", "both", ""},
		{"canary-only", "gone", "gone", ""},
	} {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		a, b := ban(ip, h.now(), time.Hour), ban(ip, h.now(), 5*time.Hour)
		a.Rule, b.Rule = tc.short, tc.long
		syncBans(t, e, "edge-a", 0, a)
		syncBans(t, e, "edge-b", 0, b)
		table, addr := ratelimit.NewBans(100), netip.MustParseAddr(ip)
		for _, x := range syncBans(t, e, "edge-c", 0).Bans {
			if x.IP == ip {
				table.Import(addr, ratelimit.Ban{Rule: x.Rule, Start: x.Start, End: x.End}, h.now().UnixMilli(), live)
			}
		}
		kept, _ := table.Get(addr, h.now().UnixMilli())
		shown := details(t, pub, ip).Ban
		if kept.Rule != tc.want || shown.Trap.Rule != tc.want || shown.Only != tc.only {
			t.Errorf("%s for 1h and %s for 5h: edges keep %s, the page shows %s for %q", tc.short, tc.long, kept.Rule, shown.Trap.Rule, shown.Only)
		}
	}
}

// Edges choose between two bans by the active version's rules alone, so its
// ban is the one shown even while that version lets the client through and the
// canary would not.
func TestTheBanShownIsTheOneEdgesKeepWhenTheActiveVersionLetsTheClientThrough(t *testing.T) {
	for name, off := range map[string]func(*snapshot.Config){
		"allowlist":    func(c *snapshot.Config) { c.Global.ClientAllowlist = []string{"203.0.113.0/24"} },
		"block switch": func(c *snapshot.Config) { c.KillSwitch.Block = true },
	} {
		t.Run(name, func(t *testing.T) {
			h, pub, e := banHarness(t)
			publishes(t, pub, false, off)
			publishes(t, pub, true, func(c *snapshot.Config) { c.ConfigRules[len(c.ConfigRules)-1].ID = "canary-only" })
			now := h.now()
			long := ban("203.0.113.5", now, 5*time.Hour)
			long.Rule = "canary-only"
			syncBans(t, e, "edge-a", 0, ban("203.0.113.5", now, time.Hour))
			syncBans(t, e, "edge-b", 0, long)
			if b := details(t, pub, "203.0.113.5").Ban; b.Trap.Rule != "trap" || b.State != "not_in_force" {
				t.Fatalf("the page shows %s as %s", b.Trap.Rule, b.State)
			}
		})
	}
}

// A person made a trap's ban longer. Once the trap's own end has passed, the
// list still says what the client did, as its page does.
func TestTheListKeepsWhatTrippedTheRuleBesideAPersonsBan(t *testing.T) {
	h, pub, e := banHarness(t)
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), time.Hour))
	status(t, pub.do("PATCH", "/api/bans", banChange{IP: "203.0.113.5", Duration: "3h", Reason: "r"}), 200)
	h.advance(2 * time.Hour)
	pub = h.signedIn("pub")
	got := bans(t, pub)
	if len(got) != 1 || got[0].Trap == nil || got[0].Trap.Path != "/wp-login.php" || !reflect.DeepEqual(got[0], *details(t, pub, "203.0.113.5").Ban) {
		t.Fatalf("%+v", got)
	}
}

// A lift ends a ban when it is made, so the ban that ended last is shown, and
// a long ban leaves the page a week after its lift, not after its own end.
func TestAnEndedBanIsShownByWhenItReallyEnded(t *testing.T) {
	h, _, e := banHarness(t)
	const day = 24 * time.Hour
	syncBans(t, e, "edge-a", 0, ban("203.0.113.5", h.now(), 30*day), ban("203.0.113.6", h.now(), 30*day))
	h.advance(2 * day)
	pub := h.signedIn("pub")
	for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
		status(t, pub.do("POST", "/api/bans/lift", map[string]string{"ip": ip}), 204)
	}
	h.advance(5 * day)
	syncBans(t, e, "edge-b", 0, ban("203.0.113.5", h.now(), time.Hour))
	h.advance(3 * day)
	pub = h.signedIn("pub")
	got := decode[[]banView](t, pub.do("GET", "/api/bans?state=ended", nil))
	if len(got) != 1 || got[0].IP != "203.0.113.5" || got[0].Trap.Edge != "edge-b" || got[0].EndsAt.UnixMilli() != h.now().Add(time.Hour-3*day).UnixMilli() {
		t.Fatalf("ended: %+v", got)
	}
	if d := details(t, pub, "203.0.113.6"); d.Ban != nil {
		t.Fatalf("lifted 8 days ago and still shown: %+v", d.Ban)
	}
	// An edge cut off since before the lift still gets it, with every row of a
	// lifted address.
	if a := syncBans(t, e, "edge-c", 0); len(a.Bans) != 3 || slices.ContainsFunc(a.Bans, func(b edge.SharedBan) bool { return b.Lifted == 0 }) {
		t.Fatalf("sent %+v", a.Bans)
	}
}
