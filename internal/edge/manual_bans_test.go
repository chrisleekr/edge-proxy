package edge

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// manual is the default client's ban, set by a person now.
func manual(d time.Duration) ManualBan {
	now := time.Now()
	return ManualBan{IP: "198.51.100.7", Start: now.UnixMilli(), End: now.Add(d).UnixMilli()}
}

func manualAnswer(tag string, bans ...ManualBan) string {
	b, _ := json.Marshal(BanSyncAnswer{Manual: &ManualBans{Tag: tag, Bans: bans}})
	return string(b)
}

// give delivers one answer from admin.
func (h *harness) give(a *fakeBans, answer string) {
	h.t.Helper()
	a.set(0, answer)
	if _, err := h.syncBans(); err != nil {
		h.t.Fatal(err)
	}
}

// A ban a person sets needs no rule: the client is refused on every host while
// the policy has no trap at all, and the access line says a person set it.
func TestManualBanNeedsNoRule(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(testConfig(1)))
	h.give(a, manualAnswer("t1", manual(time.Hour)))
	edgeError(t, h.do("GET", "/", nil), 403, "forbidden")
	edgeError(t, h.do("GET", "/", nil, "Host", "b.example.com"), 403, "forbidden")
	l := accessLine(t, h, 0)
	if l["edge.action"] != "banned" || l["edge.ban.manual"] != true || l["edge.ban.until"] == nil || l["edge.ban.since"] == nil {
		t.Fatalf("access line: %v", l)
	}
	for _, k := range []string{"edge.ban.rule", "edge.ban.path", "edge.decided_by"} {
		if v, ok := l[k]; ok {
			t.Errorf("%s is %v on a ban no rule set", k, v)
		}
	}
	if m := h.metrics(); m["edge_manual_bans"] != 1 || m["edge_ban_hits_total"] != 2 {
		t.Fatalf("manual bans %v, hits %v", m["edge_manual_bans"], m["edge_ban_hits_total"])
	}
	if body := readBody(t, h.do("GET", "/", nil, "CloudFront-Viewer-Address", otherClient)); body != "upstream ok" {
		t.Fatalf("another client refused: %s", body)
	}
}

// An IPv6 client is banned as its /64, as a trap bans it.
func TestManualBanCoversTheIPv6Network(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(testConfig(1)))
	b := manual(time.Hour)
	b.IP = "2001:db8:1:2::"
	h.give(a, manualAnswer("t1", b))
	edgeError(t, h.do("GET", "/", nil, "CloudFront-Viewer-Address", "[2001:db8:1:2:3:4:5:6]:1"), 403, "forbidden")
	if body := readBody(t, h.do("GET", "/", nil, "CloudFront-Viewer-Address", "[2001:db8:1:3::1]:1")); body != "upstream ok" {
		t.Fatalf("the next network was refused: %s", body)
	}
}

// Each set from admin replaces the last: a person can extend, shorten and lift.
// No answer about them, as from an older admin, keeps them.
func TestManualBansAreReplacedWhole(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	for _, step := range []struct {
		name, answer string
		want         int
	}{
		{"set", manualAnswer("t1", manual(time.Hour)), 403},
		{"nothing said", `{"cursor":4,"bans":[]}`, 403},
		{"shortened to a moment ago", manualAnswer("t2", manual(-time.Second)), 200},
		{"extended", manualAnswer("t3", manual(2*time.Hour)), 403},
		{"lifted", manualAnswer("t4"), 200},
	} {
		h.give(a, step.answer)
		if got := h.served(); got != step.want {
			t.Fatalf("%s: %d, want %d", step.name, got, step.want)
		}
	}
	var tags []string
	for _, s := range a.syncs() {
		tags = append(tags, s.ManualTag)
	}
	if got := strings.Join(tags, ","); got != ",t1,t1,t2,t3" {
		t.Fatalf("tags sent %q", got)
	}
}

// With admin down the set stays, and a ban in it still ends on time.
func TestManualBanEndsOnTimeWithAdminDown(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(testConfig(1)))
	h.give(a, manualAnswer("t1", manual(time.Hour)))
	a.set(503, "")
	if _, err := h.syncBans(); err == nil {
		t.Fatal("outage not reported")
	}
	if got := h.served(); got != 403 {
		t.Fatalf("served %d while the ban runs", got)
	}
	h.srv.edge.now = func() time.Time { return time.Now().Add(time.Hour) }
	if got := h.served(); got != 200 {
		t.Fatalf("served %d after the ban's end", got)
	}
}

// A manual ban never refuses a client the policy exempts, whichever version
// the client is pinned to: the allowlist, an always-allow rule and the block
// kill switch each win over it.
func TestManualBanYieldsToExemptions(t *testing.T) {
	in, out := ipWithCohort(t, true, 5000), ipWithCohort(t, false, 5000)
	allowlist := func(c *snapshot.Config, ip string) { c.Global.ClientAllowlist = []string{ip} }
	allowRule := func(c *snapshot.Config, ip string) {
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "office", Expression: mustParse("ip.src eq " + ip), Settings: snapshot.Settings{Allow: true}})
	}
	kill := func(c *snapshot.Config, _ string) { c.KillSwitch.Block = true }
	for name, exempt := range map[string]func(*snapshot.Config, string){"allowlist": allowlist, "always-allow rule": allowRule, "kill switch": kill} {
		for _, tc := range []struct {
			name, client string
			canary       bool // the exemption is in the canary version, else in the active one
			want         int
		}{
			{"in the active version, client on it", out, false, 200},
			{"in the active version, client on the canary", in, false, 403},
			{"in the canary version, client on it", in, true, 200},
			{"in the canary version, client on the active one", out, true, 403},
		} {
			t.Run(name+" "+tc.name, func(t *testing.T) {
				a := newFakeBans(t)
				h := banHarness(t, a)
				active, canary := testConfig(1), testConfig(2)
				if tc.canary {
					exempt(canary, tc.client)
				} else {
					exempt(active, tc.client)
				}
				e := envelope(active)
				e.Candidate, e.CanaryPercent, e.CanaryExpiresAt = canary, 50, time.Now().Add(time.Hour)
				h.load(e)
				b := manual(time.Hour)
				b.IP = tc.client
				h.give(a, manualAnswer("t1", b))
				resp := h.do("GET", "/", nil, "CloudFront-Viewer-Address", tc.client+":1")
				resp.Body.Close()
				if resp.StatusCode != tc.want {
					t.Fatalf("status %d, want %d", resp.StatusCode, tc.want)
				}
			})
		}
	}
}

// A person shortens a trap's ban: admin lifts it and sends theirs. A copy of
// the old ban that arrives later stays lifted, and the client is let in when
// the person said.
func TestManualBanReplacesATrapsBan(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(trapConfig(1)))
	trip(t, h, "a.example.com")
	time.Sleep(5 * time.Millisecond)
	lifted := shared("trap", time.Now().Add(-time.Minute), time.Hour)
	lifted.Lifted = time.Now().UnixMilli()
	b, _ := json.Marshal(BanSyncAnswer{Cursor: 3, Bans: []SharedBan{lifted}, Manual: &ManualBans{Tag: "t1", Bans: []ManualBan{manual(time.Minute)}}})
	h.give(a, string(b))
	if got := h.served(); got != 403 {
		t.Fatalf("served %d while the person's ban runs", got)
	}
	h.give(a, answer(4, false, lifted))
	h.srv.edge.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if got := h.served(); got != 200 {
		t.Fatalf("served %d after the person's ban ended: the trap's ban is back", got)
	}
}

// A set this edge can't use changes nothing about the manual bans, is logged
// once, and does not hold up the trap bans in the same answer.
func TestBadManualBansKeepTheCurrentOnes(t *testing.T) {
	over := make([]ManualBan, MaxManualBans+1)
	for i := range over {
		over[i] = ManualBan{IP: netip.AddrFrom4([4]byte{10, 0, byte(i / 256), byte(i)}).String(), End: time.Now().Add(time.Hour).UnixMilli()}
	}
	for name, bad := range map[string][]ManualBan{
		"one over the limit":             over,
		"not an address":                 {{IP: "nope"}},
		"an IPv6 address, not its /64":   {{IP: "2001:db8::1"}},
		"an IPv4 address in IPv6 form":   {{IP: "::ffff:203.0.113.5"}},
		"an address that names a link":   {{IP: "fe80::%eth0"}},
		"one good ban next to a bad one": {manual(time.Hour), {IP: ""}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeBans(t)
			h := banHarness(t, a)
			h.load(envelope(trapConfig(1)))
			h.give(a, manualAnswer("t1", manual(time.Hour)))
			trap := shared("trap", time.Now(), time.Hour)
			trap.IP = strings.TrimSuffix(otherClient, ":1")
			b, _ := json.Marshal(BanSyncAnswer{Cursor: 9, Bans: []SharedBan{trap}, Manual: &ManualBans{Tag: "bad", Bans: bad}})
			h.give(a, string(b))
			h.give(a, string(b))
			if got := h.served(); got != 403 {
				t.Fatalf("the current manual ban is gone: %d", got)
			}
			edgeError(t, h.do("GET", "/", nil, "CloudFront-Viewer-Address", otherClient), 403, "forbidden")
			if s := a.syncs(); s[2].ManualTag != "t1" || s[2].Cursor != 9 {
				t.Fatalf("next sync %+v, want tag t1 and cursor 9", s[2])
			}
			if n := len(h.logs.lines("manual bans refused; keeping the current ones")); n != 1 || h.metrics()["edge_ban_sync_failures_total"] != 2 {
				t.Fatalf("%d warnings, %v failures", n, h.metrics()["edge_ban_sync_failures_total"])
			}
		})
	}
}

// The largest set admin sends is taken.
func TestAFullManualSetIsTaken(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(testConfig(1)))
	bans := make([]ManualBan, MaxManualBans)
	for i := range bans {
		bans[i] = ManualBan{IP: netip.AddrFrom4([4]byte{10, 0, byte(i / 256), byte(i)}).String(), End: time.Now().Add(time.Hour).UnixMilli()}
	}
	h.give(a, manualAnswer("t1", bans...))
	if n := h.metrics()["edge_manual_bans"]; n != MaxManualBans {
		t.Fatalf("holds %v", n)
	}
}

// An edge holds a person's ban for a year at most, whatever end admin sends. A
// ban extended many times still counts from now, not from when it was first set.
func TestAManualBanRunsAYearAtMost(t *testing.T) {
	a := newFakeBans(t)
	h := banHarness(t, a)
	h.load(envelope(testConfig(1)))
	b := manual(5 * 365 * 24 * time.Hour)
	b.Start = time.Now().Add(-400 * 24 * time.Hour).UnixMilli()
	h.give(a, manualAnswer("t1", b))
	for _, tc := range []struct {
		days, want int
	}{{0, 403}, {364, 403}, {366, 200}} {
		h.srv.edge.now = func() time.Time { return time.Now().AddDate(0, 0, tc.days) }
		if got := h.served(); got != tc.want {
			t.Fatalf("after %d days the client gets %d, want %d", tc.days, got, tc.want)
		}
	}
}

// A longer answer would be cut and fail every sync, so the largest one admin
// can send, each character escaped, must fit what the edge reads: a full page
// of 2,000 bans with the longest rule, host and path admin takes, and the most
// manual bans.
func TestTheLargestBanAnswerIsRead(t *testing.T) {
	esc := func(n int) string { return strings.Repeat("<", n) }
	at := time.Now().UnixMilli()
	const ip = "2001:db8:1111:2222::"
	out := BanSyncAnswer{Cursor: 1 << 50, More: true, Manual: &ManualBans{Tag: esc(32)}}
	for range 2000 {
		out.Bans = append(out.Bans, SharedBan{IP: ip, Rule: esc(200), Host: esc(255), Path: esc(128), Start: at, End: at, Lifted: at})
	}
	for range MaxManualBans {
		out.Manual.Bans = append(out.Manual.Bans, ManualBan{IP: ip, Start: at, End: at})
	}
	b, _ := json.Marshal(out)
	t.Logf("%d of %d bytes", len(b), maxBanSyncBytes)
	if len(b) >= maxBanSyncBytes {
		t.Fatalf("%d bytes, over the %d an edge reads", len(b), maxBanSyncBytes)
	}
}

// Admin learns which client tripped the trap: its country, network number and
// User-Agent, each cut to what a full table may hold.
func TestReportedBanDescribesTheClient(t *testing.T) {
	a := newFakeBans(t)
	h := newHarness(t, map[string]string{"ADMIN_URL": a.srv.URL, "EDGE_SERVICE_TOKEN": "t0k"})
	h.load(envelope(trapConfig(1)))
	trip(t, h, "a.example.com", "CloudFront-Viewer-Country", "NL", "CloudFront-Viewer-ASN", "64500", "User-Agent", strings.Repeat("a", 300))
	if _, err := h.syncBans(); err != nil {
		t.Fatal(err)
	}
	if b := a.syncs()[0].Bans[0]; b.Country != "NL" || b.ASN != 64500 || b.UserAgent != strings.Repeat("a", 128) {
		t.Fatalf("reported %+v", b)
	}
}

// Looking for a ban allocates nothing and, with no manual ban and no trap in
// the policy, reads neither table.
func TestActiveBanAllocatesNothing(t *testing.T) {
	now := time.Now().UnixMilli()
	set := map[netip.Addr]ratelimit.Ban{netip.MustParseAddr("2001:db8::"): {End: now + 1000}, netip.MustParseAddr("203.0.113.5"): {End: now + 1000}}
	trap := &version{banRules: map[string]bool{"trap": true}}
	banned, other := netip.MustParseAddr("2001:db8::9"), netip.MustParseAddr("203.0.113.6")
	// bans is nil in the first: a lookup would panic.
	none, full := &Edge{}, &Edge{bans: ratelimit.NewBans(maxBans)}
	full.manualBans.Store(&set)
	var hit, miss, idle bool
	n := testing.AllocsPerRun(1000, func() {
		_, idle = none.activeBan(other, &version{}, now)
		_, hit = full.activeBan(banned, trap, now)
		_, miss = full.activeBan(other, trap, now)
	})
	if n != 0 || !hit || miss || idle {
		t.Fatalf("%v allocations; banned %v, other %v, no bans %v", n, hit, miss, idle)
	}
}

// A new edge has the manual bans before its first request.
func TestNewEdgeRefusesManuallyBannedClientsFromTheFirstRequest(t *testing.T) {
	a := newStartAdmin(t)
	b := manual(time.Hour)
	b.IP = "203.0.113.8"
	a.manual = &ManualBans{Tag: "t1", Bans: []ManualBan{b}}
	_, first := startEdge(t, a)
	if got := first("203.0.113.8"); got != 403 {
		t.Fatalf("first request answered %d", got)
	}
}
