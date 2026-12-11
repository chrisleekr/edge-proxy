package admin

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// hostLimit is a rate-limit rule for one host, replacing the shared login rule.
func hostLimit(id, host string, replaces ...string) snapshot.RateLimitRule {
	r := testConfig().RateLimitRules[0]
	r.ID, r.Hosts, r.Replaces, r.Limit = id, []string{host}, replaces, 100
	return r
}

// Autopilot rules expire and are renewed, so a person's rule can't replace
// one: the reference would dangle and the person's rule would lift the model's block.
func TestReplacesRefusesAutopilotRules(t *testing.T) {
	h, pub := published(t)
	h.overlayPublish("Autopilot: block a scraper", overlayRule(t, "ap-search", "/search", h.now().Add(time.Hour)))
	c := testConfig()
	c.RateLimitRules = append(c.RateLimitRules, hostLimit("login-api", "api.example.com", "ap-search"))
	resp := pub.save(pub.revision(), c, adminTest)
	p := decode[problem](t, resp)
	if resp.StatusCode != http.StatusUnprocessableEntity || !slices.ContainsFunc(p.Errors, func(e expr.Issue) bool {
		return e.Path == "config.rate_limit_rules[1].replaces[0]" && strings.Contains(e.Msg, "autopilot rule")
	}) {
		t.Fatalf("%d %+v", resp.StatusCode, p.Errors)
	}
}

// A rebase brings in an all-host rule active added after the draft's host
// rule; the result still has host rules last, as Compile requires.
func TestRebaseKeepsHostRulesLast(t *testing.T) {
	base := testConfig()
	draft, active := clone(base), clone(base)
	draft.ConfigRules = append(draft.ConfigRules, snapshot.ConfigRule{ID: "api-only", Hosts: []string{"api.example.com"}, Expression: mustParse(`true`), Settings: snapshot.Settings{Locale: new(false)}})
	active.ConfigRules = append(active.ConfigRules, snapshot.ConfigRule{ID: "everyone", Expression: mustParse(`true`), Settings: snapshot.Settings{Locale: new(true)}})
	got, conflicts := rebase(base, draft, active)
	ids := []string{}
	for _, r := range got.ConfigRules {
		ids = append(ids, r.ID)
	}
	if len(conflicts) != 0 || !slices.Equal(ids, []string{"admin-route", "everyone", "api-only"}) {
		t.Fatalf("order %v, conflicts %v", ids, conflicts)
	}
	hr := func(id, host string) snapshot.HeaderRule {
		r := snapshot.HeaderRule{ID: id, Expression: mustParse(`true`), Ops: []snapshot.HeaderOp{{Op: "remove", Name: "X-Debug"}}}
		if host != "" {
			r.Hosts = []string{host}
		}
		return r
	}
	draft.RequestHeaderRules = []snapshot.HeaderRule{hr("h-api", "api.example.com")}
	active.RequestHeaderRules = []snapshot.HeaderRule{hr("h-all", "")}
	got, _ = rebase(base, draft, active)
	if len(got.RequestHeaderRules) != 2 || got.RequestHeaderRules[0].ID != "h-all" {
		t.Fatalf("header rules %+v", got.RequestHeaderRules)
	}
}

// A host rule is never on another host's route, and the shared rule it
// replaces stands down on its host's route only.
func TestRouteFlowScopesHostRules(t *testing.T) {
	h, pub := published(t)
	status(t, h.shipper().post(access("GET", "api.example.com", "/users/7"), access("GET", "www.example.com", "/users/7")), http.StatusAccepted)
	l := h.routes(pub)
	api := find(l, "GET", "api.example.com", "/users/{id}").ID
	www := find(l, "GET", "www.example.com", "/users/{id}").ID
	c := testConfig()
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "api-body", Hosts: []string{"api.example.com"}, Expression: mustParse(`true`), Settings: snapshot.Settings{BodyLimit: new(int64(512))}})
	own := hostLimit("login-api", "api.example.com", "login")
	own.Expression = mustParse(`http.request.method eq "GET"`)
	c.RateLimitRules = append(c.RateLimitRules, own)
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	want := func(route int64, rule string, phase, match string) {
		t.Helper()
		f := decode[flowView](t, pub.do("GET", fmt.Sprintf("/api/observed-routes/%d/flow?version=draft", route), nil))
		i := slices.IndexFunc(f.Rules[phase], func(m ruleMatch) bool { return m.ID == rule })
		if i < 0 || f.Rules[phase][i].Match != match {
			t.Fatalf("route %d %s = %+v, want %s", route, rule, f.Rules[phase], match)
		}
	}
	want(api, "api-body", "config", matchAlways)
	want(www, "api-body", "config", matchNever)
	want(api, "login-api", "rate_limit", matchAlways)
	want(www, "login-api", "rate_limit", matchNever)
	want(api, "login", "rate_limit", matchNever)
	want(www, "login", "rate_limit", matchNever)
}

// The condition for a new rule leaves the host to the rule's hosts field.
func TestRouteConditionReturnsTheHostSeparately(t *testing.T) {
	h, pub := published(t)
	status(t, h.shipper().post(access("GET", "api.example.com", "/health")), http.StatusAccepted)
	r := find(h.routes(pub), "GET", "api.example.com", "/health")
	got := decode[struct {
		Text string `json:"text"`
		Host string `json:"host"`
	}](t, pub.do("GET", fmt.Sprintf("/api/observed-routes/%d/condition", r.ID), nil))
	if got.Host != "api.example.com" || strings.Contains(got.Text, "http.host") {
		t.Fatalf("condition %+v", got)
	}
}

// A host a rule's hosts field refuses, an IPv6 literal, is matched in the
// condition instead, so the new rule stays scoped to the route's host.
func TestRouteConditionMatchesAHostThatCannotBeAHostsEntry(t *testing.T) {
	h, pub := published(t)
	status(t, h.shipper().post(access("GET", "2001:db8::1", "/health")), http.StatusAccepted)
	r := find(h.routes(pub), "GET", "2001:db8::1", "/health")
	got := decode[struct {
		Text string `json:"text"`
		Host string `json:"host"`
	}](t, pub.do("GET", fmt.Sprintf("/api/observed-routes/%d/condition", r.ID), nil))
	if got.Host != "" || !strings.Contains(got.Text, `http.host eq "2001:db8::1"`) {
		t.Fatalf("condition %+v", got)
	}
}

// A person's rule for one host leaves other hosts unlimited, so it doesn't
// make the same rule proposed for every host a duplicate.
func TestAutopilotCandidateIsNotADuplicateOfAHostRule(t *testing.T) {
	h, pub, agent := autopilotHarness(t)
	c := testConfig()
	r := hostLimit("account", "api.example.com")
	r.Expression, r.Limit = mustParse(`http.request.uri.path eq "/account"`), 20
	c.RateLimitRules = append(c.RateLimitRules, r)
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("Limit account on api"), 201)
	_, cs := agentCase(t, h, pub, agent)
	if p := propose(t, cs, proposal("add_sensor", "account", agentRule(`http.request.uri.path eq "/account"`, "ip"))); slices.Contains(p.Reasons, "duplicate") {
		t.Fatalf("proposal %+v", p)
	}
}

// The model sees which rules are for one host, so it doesn't mistake them for shared ones.
func TestListRulesShowsHosts(t *testing.T) {
	h, pub, _ := autopilotHarness(t)
	c := testConfig()
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "api-body", Hosts: []string{"api.example.com"}, Expression: mustParse(`http.request.uri.path eq "/api-body"`), Settings: snapshot.Settings{BodyLimit: new(int64(512))}})
	c.RateLimitRules = append(c.RateLimitRules, hostLimit("login-api", "api.example.com", "login"))
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("Host rules"), 201)
	out := fmt.Sprint(mustCall(t, h.mcpSession(pub.userToken("config.read"), 0), "list_rules", nil))
	for _, w := range []string{"hosts:[api.example.com]", "replaces:[login]"} {
		if !strings.Contains(out, w) {
			t.Fatalf("list_rules lacks %s: %s", w, out)
		}
	}
}
