package admin

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

type allTexts struct {
	Rules map[string]savedText[ruleTexts]
	Lists map[string]savedText[listTexts]
}

func texts(t *testing.T, c *client) allTexts {
	t.Helper()
	return decode[allTexts](t, c.do("GET", "/api/texts", nil))
}

func agentsConfig() *snapshot.Config {
	c := testConfig()
	c.Global.Lists = map[string]expr.ValueList{"agents": {Field: "http.user_agent", Values: []string{"sqlmap", "nikto", "curl/"}}}
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "block-agents", Expression: mustParse(`http.user_agent contains $agents`), Settings: snapshot.Settings{Block: new("block")}})
	return c
}

func TestRuleTexts(t *testing.T) {
	h, pub := published(t)
	h.user("ed", "editor")
	h.user("vera", "viewer")
	ed, vera := h.signedIn("ed"), h.signedIn("vera")
	put := func(c *client, id string, revision int, headline, why string) *http.Response {
		return c.do("PUT", "/api/rules/"+id+"/texts", map[string]any{"revision": revision, "headline": headline, "why": why})
	}
	draft := ed.revision()

	t.Run("a viewer can read but not write", func(t *testing.T) {
		status(t, put(vera, "login", 0, "Mine", ""), http.StatusForbidden)
		if got := texts(t, vera); len(got.Rules) != 0 || len(got.Lists) != 0 {
			t.Fatalf("texts %+v", got)
		}
	})
	t.Run("a text saves at once, without touching the draft", func(t *testing.T) {
		status(t, put(ed, "login", 0, " Slows down password guessing ", "People need 3 tries.\nScripts make hundreds."), 200)
		got := texts(t, vera).Rules["login"]
		if got.Body != (ruleTexts{"Slows down password guessing", "People need 3 tries.\nScripts make hundreds."}) || got.UpdatedBy != "user:ed" || got.Revision != 1 {
			t.Fatalf("text %+v", got)
		}
		if ed.revision() != draft {
			t.Fatal("the draft changed")
		}
	})
	t.Run("a save over somebody else's is refused", func(t *testing.T) {
		status(t, put(pub, "login", 0, "Other", ""), http.StatusConflict)
		status(t, put(pub, "login", 1, "Stops password guessing", ""), 200)
		status(t, put(ed, "login", 1, "Late", ""), http.StatusConflict)
		if got := texts(t, ed).Rules["login"]; got.Body.Headline != "Stops password guessing" || got.Revision != 2 {
			t.Fatalf("text %+v", got)
		}
	})
	t.Run("the audit row holds the text before and after", func(t *testing.T) {
		d, _ := json.Marshal(auditDetails(t, h, "rule.texts"))
		if !strings.Contains(string(d), "Slows down password guessing") || !strings.Contains(string(d), "Stops password guessing") {
			t.Fatalf("details %s", d)
		}
		if got := h.actions(); !slices.Contains(got, "rule.texts rule login") {
			t.Fatalf("actions %v", got)
		}
	})
	t.Run("only a rule in the draft or live can have one", func(t *testing.T) {
		status(t, put(ed, "no-such-rule", 0, "x", ""), http.StatusNotFound)
	})
	for name, tc := range map[string]struct{ headline, why, path string }{
		"a headline over the limit":    {strings.Repeat("é", 121), "", "headline"},
		"a line break in the headline": {"a\nb", "", "headline"},
		"a why over the limit":         {"", strings.Repeat("a", 501), "why"},
		"an escape character":          {"", "a\x1bb", "why"},
	} {
		t.Run(name+" is refused by its field", func(t *testing.T) {
			resp := put(ed, "login", 2, tc.headline, tc.why)
			p := decode[problem](t, resp)
			if resp.StatusCode != 422 || len(p.Errors) != 1 || p.Errors[0].Path != tc.path {
				t.Fatalf("%d %+v", resp.StatusCode, p)
			}
		})
	}
	t.Run("a deleted rule's text is there when the rule comes back", func(t *testing.T) {
		without := testConfig()
		without.RateLimitRules = nil
		status(t, ed.save(ed.revision(), without), 200)
		status(t, pub.publishDraft("drop login"), 201)
		status(t, put(ed, "login", 2, "x", ""), http.StatusNotFound)
		if got := texts(t, ed).Rules["login"]; got.Body.Headline != "Stops password guessing" {
			t.Fatalf("text %+v", got)
		}
	})
}

func TestListTexts(t *testing.T) {
	h, pub := published(t)
	status(t, pub.save(pub.revision(), agentsConfig()), 200)
	put := func(revision int, groups ...listGroup) *http.Response {
		return pub.do("PUT", "/api/lists/agents/texts", map[string]any{"revision": revision, "groups": groups})
	}
	scanners := listGroup{Heading: "Scanners", About: "Tools that look for holes", Values: []string{"sqlmap", "nikto"}}
	status(t, put(0, scanners), 200)
	if got := texts(t, pub).Lists["agents"].Body.Groups; len(got) != 1 || got[0].Heading != "Scanners" || !slices.Equal(got[0].Values, scanners.Values) {
		t.Fatalf("groups %+v", got)
	}
	if got := h.actions(); !slices.Contains(got, "list.texts list agents") {
		t.Fatalf("actions %v", got)
	}
	status(t, pub.do("PUT", "/api/lists/none/texts", map[string]any{"revision": 0}), http.StatusNotFound)
	for name, tc := range map[string]struct {
		groups []listGroup
		path   string
	}{
		"an entry the list does not hold":          {[]listGroup{{Heading: "A", Values: []string{"wget"}}}, "groups[0].values"},
		"an entry in two groups":                   {[]listGroup{scanners, {Heading: "B", Values: []string{"nikto"}}}, "groups[1].values"},
		"a group without a heading":                {[]listGroup{{Values: []string{"nikto"}}}, "groups[0].heading"},
		"a long heading over a repeated entry":     {[]listGroup{{Heading: strings.Repeat("A", 61), Values: []string{"nikto", "nikto"}}}, "groups[0].heading"},
		"a group that repeats an entry many times": {[]listGroup{{Heading: "A", Values: slices.Repeat([]string{"nikto"}, 1000)}}, "groups[0].values"},
		"more groups than allowed":                 {slices.Repeat([]listGroup{{Heading: "A"}}, 51), "groups"},
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			resp := put(1, tc.groups...)
			p := decode[problem](t, resp)
			if resp.StatusCode != 422 || len(p.Errors) != 1 || p.Errors[0].Path != tc.path {
				t.Fatalf("%d %+v", resp.StatusCode, p)
			}
		})
	}
}

func TestTextsFollowARename(t *testing.T) {
	h, pub := published(t)
	status(t, pub.save(pub.revision(), agentsConfig()), 200)
	status(t, pub.do("PUT", "/api/rules/login/texts", map[string]any{"headline": "Slows down password guessing"}), 200)
	status(t, pub.do("PUT", "/api/lists/agents/texts", map[string]any{"groups": []listGroup{{Heading: "Scanners", Values: []string{"sqlmap"}}}}), 200)
	c := agentsConfig()
	c.RateLimitRules[0].ID = "sign-in"
	c.Global.Lists["scanners"] = c.Global.Lists["agents"]
	delete(c.Global.Lists, "agents")
	c.ConfigRules[1].Expression = mustParse(`http.user_agent contains $scanners`)
	save := func(renamed ...rename) {
		t.Helper()
		status(t, pub.do("PUT", "/api/draft", map[string]any{"config": c, "tests": []any{}, "renamed": renamed}, "If-Match", pub.revision()), 200)
	}
	save(rename{"rule", "login", "sign-in"}, rename{"list", "agents", "scanners"}, rename{"rule", "login", "not-in-the-draft"}, rename{"rule", "admin-route", "block-agents"})

	got := texts(t, pub)
	if got.Rules["sign-in"].Body.Headline != "Slows down password guessing" || got.Rules["login"].Body.Headline != "Slows down password guessing" {
		t.Errorf("the live rule and its new name should both be explained: %+v", got.Rules)
	}
	if g := got.Lists["scanners"].Body.Groups; len(g) != 1 || g[0].Heading != "Scanners" {
		t.Errorf("list groups %+v", g)
	}
	if len(got.Rules) != 2 {
		t.Errorf("texts for a rule that is not there: %+v", got.Rules)
	}
	if d, _ := json.Marshal(auditDetails(t, h, "config.save")["texts"]); !strings.Contains(string(d), `"to":"sign-in"`) || !strings.Contains(string(d), "Slows down password guessing") {
		t.Errorf("audit %s", d)
	}
}

// Two rules can take one name in turn before a save. The one that has it in
// the end was never explained, so it must not get the other's text. A request
// can also repeat a rename, which must not repeat the text in the audit log.
func TestARenameIsCopiedOnce(t *testing.T) {
	h, pub := published(t)
	before := testConfig()
	unexplained := before.RateLimitRules[0]
	unexplained.ID = "never-explained"
	before.RateLimitRules = append(before.RateLimitRules, unexplained)
	status(t, pub.save(pub.revision(), before), 200)
	status(t, pub.do("PUT", "/api/rules/login/texts", map[string]any{"headline": "Slows down password guessing"}), 200)
	c := testConfig()
	c.RateLimitRules[0].ID = "sign-in"
	save := func(renamed ...rename) string {
		t.Helper()
		status(t, pub.do("PUT", "/api/draft", map[string]any{"config": c, "tests": []any{}, "renamed": renamed}, "If-Match", pub.revision()), 200)
		d, _ := json.Marshal(auditDetails(t, h, "config.save")["texts"])
		return string(d)
	}
	save(rename{"rule", "login", "sign-in"}, rename{"rule", "never-explained", "sign-in"})
	if got := texts(t, pub).Rules; len(got) != 1 {
		t.Errorf("the rule got another rule's text: %+v", got)
	}
	status(t, pub.save(pub.revision(), before), 200)
	if d := save(rename{"rule", "never-explained", "sign-in"}); d != "null" {
		t.Errorf("nothing was copied, but the audit row says %s", d)
	}
	status(t, pub.save(pub.revision(), before), 200)
	again := rename{"rule", "login", "sign-in"}
	if d := save(again, again, again); strings.Count(d, `"to":"sign-in"`) != 1 {
		t.Errorf("audit %s", d)
	}
}

// A name given up by one rule and taken by another in the same save: each
// rule's text is read before any is replaced, or one would be lost.
func TestRulesThatSwapNamesSwapTexts(t *testing.T) {
	h, pub := published(t)
	c := testConfig()
	second := c.RateLimitRules[0]
	second.ID = "second"
	c.RateLimitRules = append(c.RateLimitRules, second)
	status(t, pub.save(pub.revision(), c), 200)
	status(t, pub.do("PUT", "/api/rules/login/texts", map[string]any{"headline": "Slows down password guessing"}), 200)
	status(t, pub.do("PUT", "/api/rules/second/texts", map[string]any{"headline": "The second"}), 200)
	renamed := []rename{{"rule", "login", "second"}, {"rule", "second", "login"}}
	status(t, pub.do("PUT", "/api/draft", map[string]any{"config": c, "tests": []any{}, "renamed": renamed}, "If-Match", pub.revision()), 200)
	got := texts(t, pub).Rules
	if got["login"].Body.Headline != "The second" || got["second"].Body.Headline != "Slows down password guessing" {
		t.Errorf("texts %+v", got)
	}
	if d, _ := json.Marshal(auditDetails(t, h, "config.save")["texts"]); strings.Count(string(d), `"before"`) != 2 || strings.Count(string(d), "The second") != 2 || strings.Count(string(d), "Slows down password guessing") != 2 {
		t.Errorf("audit %s", d)
	}
}

// A name can hold the text of the rule or list that had it before. One that
// nobody explained takes the name without that text, which was about another.
func TestATakenNameLosesTheTextOfWhoHadIt(t *testing.T) {
	h, pub := published(t)
	c := agentsConfig()
	second := c.RateLimitRules[0]
	second.ID = "second"
	c.RateLimitRules = append(c.RateLimitRules, second)
	c.Global.Lists["others"] = c.Global.Lists["agents"]
	status(t, pub.save(pub.revision(), c), 200)
	status(t, pub.do("PUT", "/api/rules/login/texts", map[string]any{"headline": "Slows down password guessing"}), 200)
	status(t, pub.do("PUT", "/api/lists/agents/texts", map[string]any{"groups": []listGroup{{Heading: "Scanners", Values: []string{"sqlmap"}}}}), 200)
	swap := []rename{{"rule", "login", "second"}, {"rule", "second", "login"}, {"list", "agents", "others"}, {"list", "others", "agents"}}
	status(t, pub.do("PUT", "/api/draft", map[string]any{"config": c, "tests": []any{}, "renamed": swap}, "If-Match", pub.revision()), 200)
	got := texts(t, pub)
	if got.Rules["login"].Body != (ruleTexts{}) || got.Rules["login"].Revision != 2 || got.Rules["second"].Body.Headline != "Slows down password guessing" {
		t.Errorf("rules %+v", got.Rules)
	}
	if len(got.Lists["agents"].Body.Groups) != 0 || len(got.Lists["others"].Body.Groups) != 1 {
		t.Errorf("lists %+v", got.Lists)
	}
	// The text it lost is still in the audit log.
	if d, _ := json.Marshal(auditDetails(t, h, "config.save")["texts"]); !strings.Contains(string(d), `"after":{"headline":"","why":""},"before":{"headline":"Slows down password guessing"`) {
		t.Errorf("audit %s", d)
	}
}

// A rule made since the last save can take a name that is in use only live, or
// was once. It never had that name's text, so a rename does not carry it along.
func TestANewRuleTakesNoTextFromAnOldName(t *testing.T) {
	_, pub := published(t)
	status(t, pub.do("PUT", "/api/rules/login/texts", map[string]any{"headline": "Slows down password guessing"}), 200)
	c := testConfig()
	c.RateLimitRules[0].ID = "sign-in"
	save := func(r rename) {
		t.Helper()
		status(t, pub.do("PUT", "/api/draft", map[string]any{"config": c, "tests": []any{}, "renamed": []rename{r}}, "If-Match", pub.revision()), 200)
	}
	save(rename{"rule", "login", "sign-in"})
	other := c.RateLimitRules[0]
	other.ID = "other"
	c.RateLimitRules = append(c.RateLimitRules, other)
	save(rename{"rule", "login", "other"})
	if got := texts(t, pub).Rules; got["other"].Revision != 0 || got["sign-in"].Body.Headline != "Slows down password guessing" {
		t.Errorf("texts %+v", got)
	}
}

// A text saved while a rename of its rule is being saved would land on the old
// name after the copy was made. It waits for the rename, then is refused.
func TestATextWaitsForARenameBeingSaved(t *testing.T) {
	h, pub := published(t)
	c := testConfig()
	fresh := c.RateLimitRules[0]
	fresh.ID = "fresh"
	c.RateLimitRules = append(c.RateLimitRules, fresh)
	status(t, pub.save(pub.revision(), c), 200)
	tx, err := h.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	c.RateLimitRules[1].ID = "renamed"
	if _, err := tx.Exec(t.Context(), "UPDATE config_draft SET config = $1, revision = revision + 1", c); err != nil {
		t.Fatal(err)
	}
	answer := make(chan *http.Response, 1)
	go func() { answer <- pub.do("PUT", "/api/rules/fresh/texts", map[string]any{"headline": "Too late"}) }()
	select {
	case resp := <-answer:
		t.Fatalf("answered %d before the rename was saved", resp.StatusCode)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	status(t, <-answer, http.StatusNotFound)
}

// The state decides whether the page says a rule is live, so each way a rule
// can differ from what the edges run is told apart.
func TestDescribeComparesWithTheEdges(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "admin")
	h.user("vera", "viewer")
	pub, vera := h.signedIn("pub"), h.signedIn("vera")
	alone := func(c *snapshot.Config, id string) *snapshot.Config {
		out := clone(c)
		out.ConfigRules = slices.DeleteFunc(out.ConfigRules, func(r snapshot.ConfigRule) bool { return r.ID != id })
		out.RateLimitRules = slices.DeleteFunc(out.RateLimitRules, func(r snapshot.RateLimitRule) bool { return r.ID != id })
		return out
	}
	ask := func(c *snapshot.Config) description {
		t.Helper()
		resp := vera.do("POST", "/api/rules/describe", map[string]any{"config": c})
		if resp.StatusCode != 200 {
			t.Fatalf("%d %s", resp.StatusCode, body(resp))
		}
		return decode[description](t, resp)
	}
	screen := alone(agentsConfig(), "block-agents")
	if d := ask(screen); d.Live || d.LiveVersion != 0 {
		t.Errorf("before the first publish: %+v", d)
	}
	status(t, pub.save(`"0"`, agentsConfig()), 200)
	status(t, pub.publishDraft("v1"), 201)

	if d := ask(screen); !d.Live || d.LiveVersion != 1 || d.Canary != nil {
		t.Errorf("as published: %+v", d)
	}
	// The builder wraps a single condition in a group.
	wrapped := clone(screen)
	wrapped.ConfigRules[0].Expression = expr.Node{Combinator: "and", Rules: []expr.Node{screen.ConfigRules[0].Expression}}
	if d := ask(wrapped); !d.Live {
		t.Errorf("the same condition in a group: %+v", d)
	}
	longer := clone(screen)
	l := longer.Global.Lists["agents"]
	l.Values = append(l.Values, "wget")
	longer.Global.Lists["agents"] = l
	if d := ask(longer); d.Live || d.LiveVersion != 1 || !strings.Contains(d.Sentence, "one of the 4 values") {
		t.Errorf("with an entry added to its list: %+v", d)
	}
	switched := clone(screen)
	switched.KillSwitch.Block = true
	if d := ask(switched); !d.Live || !strings.HasPrefix(d.Sentence, "Refuses ") {
		t.Errorf("a kill switch flipped only on screen does not change what is live: %+v", d)
	}
	added := clone(screen)
	added.ConfigRules[0].ID = "new-rule"
	if d := ask(added); d.Live || d.LiveVersion != 0 {
		t.Errorf("a new rule: %+v", d)
	}

	next := agentsConfig()
	next.ConfigRules[1].Settings.Block = new("log")
	status(t, pub.save(pub.revision(), next), 200)
	status(t, pub.do("POST", "/api/publish", map[string]any{"message": "v2", "canary_percent": 5}, "If-Match", pub.revision()), 201)
	if d := ask(alone(next, "block-agents")); d.Live || d.Canary == nil || !d.Canary.Same || d.Canary.Version != 2 || d.Canary.Percent != 5 {
		t.Errorf("the canary's rule: %+v", d)
	}
	if d := ask(screen); !d.Live || d.Canary == nil || d.Canary.Same {
		t.Errorf("the live rule during a canary that changes it: %+v", d)
	}
	if d := ask(alone(next, "login")); !d.Live || d.Canary != nil {
		t.Errorf("a rule the canary leaves alone: %+v", d)
	}

	// A canary that only turns blocks off leaves the rule as it is, yet on its
	// clients the rule refuses nothing.
	status(t, pub.do("POST", "/api/canary/abort", map[string]string{"reason": "next"}), 204)
	status(t, pub.do("POST", "/api/draft/rebase", nil, "If-Match", pub.revision()), 200)
	off := agentsConfig()
	off.KillSwitch.Block = true
	status(t, pub.save(pub.revision(), off), 200)
	status(t, pub.do("POST", "/api/publish", map[string]any{"message": "v3", "canary_percent": 5}, "If-Match", pub.revision()), 201)
	if d := ask(screen); !d.Live || d.Canary == nil || d.Canary.Same || !strings.HasPrefix(d.Sentence, "Refuses ") {
		t.Errorf("during a canary of the kill switch: %+v", d)
	}
	if d := ask(alone(agentsConfig(), "login")); !d.Live || d.Canary != nil {
		t.Errorf("a rate limit during a canary of the kill switch for blocks: %+v", d)
	}

	t.Run("a condition a save would refuse is not described", func(t *testing.T) {
		bad := clone(screen)
		bad.ConfigRules[0].Expression = mustParse(`http.user_agent contains $gone`)
		status(t, vera.do("POST", "/api/rules/describe", map[string]any{"config": bad}), http.StatusUnprocessableEntity)
		status(t, vera.do("POST", "/api/rules/describe", map[string]any{"config": agentsConfig()}), http.StatusUnprocessableEntity)
	})
}
