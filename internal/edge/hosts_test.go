package edge

import (
	"testing"

	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// hostPolicies is a shared CORS policy for /app/ and a host rule that gives
// api.example.com a wildcard policy there instead.
func hostPolicies() *snapshot.Config {
	c := corsConfig()
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "api-cors", Hosts: []string{"api.example.com"}, Expression: mustParse(`starts_with(http.request.uri.path, "/app/")`), Settings: snapshot.Settings{CORSPolicy: new("public")}})
	return c
}

// A host access rule comes after the rules for every host, so it overrides
// them on its own host only, and Host is matched as the edge normalizes it.
func TestHostAccessRuleOverridesOnlyItsHost(t *testing.T) {
	h := newHarness(t, nil)
	h.load(envelope(hostPolicies()))
	cases := []struct {
		name, host string
		allowed    bool
	}{
		{"the rule's host", "api.example.com", true},
		{"the rule's host in upper case with a port", "API.Example.com:443", true},
		{"another host", "www.example.com", false},
		{"a host no rule names", "unknown.example.net", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// https://evil.example is allowed only by the wildcard policy.
			resp := h.do("OPTIONS", "/app/x", nil, "Host", tc.host, "Origin", "https://evil.example", "Access-Control-Request-Method", "GET")
			resp.Body.Close()
			if got := resp.Header.Get("Access-Control-Allow-Origin") != ""; got != tc.allowed {
				t.Fatalf("origin allowed %v, want %v; headers %v", got, tc.allowed, resp.Header)
			}
		})
	}
}

// A host header rule's set runs after the shared rule's, so its value wins on
// that host and the shared value stays everywhere else.
func TestHostHeaderRuleSetWinsOverTheSharedRule(t *testing.T) {
	h := newHarness(t, nil)
	c := testConfig(1)
	c.RequestHeaderRules = []snapshot.HeaderRule{
		marker("shared-tenant", "true", "X-Tenant", "shared"),
		marker("api-tenant", "true", "X-Tenant", "api"),
	}
	c.RequestHeaderRules[1].Hosts = []string{"api.example.com"}
	h.load(envelope(c))
	for host, want := range map[string]string{"api.example.com": "api", "www.example.com": "shared"} {
		h.do("GET", "/", nil, "Host", host).Body.Close()
		h.mu.Lock()
		got := h.lastApp.Header.Get("X-Tenant")
		h.mu.Unlock()
		if got != want {
			t.Errorf("X-Tenant on %s = %q, want %q", host, got, want)
		}
	}
}

// A host rule replacing the shared login rule raises the limit for that
// host's POST /login only. Other paths on the host and every other host keep
// the shared limit, counted in Valkey.
func TestHostRateLimitRuleReplacesTheSharedRuleOnItsLogin(t *testing.T) {
	h := valkeyHarness(t, nil)
	c := testConfig(1)
	shared, own := uniq("login"), uniq("api-login")
	c.RateLimitRules = []snapshot.RateLimitRule{
		rlRule(shared, `starts_with(http.request.uri.path, "/login")`, "sliding_window", 2, "ip"),
		rlRule(own, `http.request.method eq "POST" and http.request.uri.path eq "/login"`, "sliding_window", 5, "ip"),
	}
	c.RateLimitRules[1].Hosts = []string{"api.example.com"}
	c.RateLimitRules[1].Replaces = []string{shared}
	h.load(envelope(c))

	other := []string{"Host", "www.example.com", "CloudFront-Viewer-Address", "198.51.100.8:1"}
	if got := h.statuses(3, "POST", "/login", other...); !eqInts(got, 200, 200, 429) {
		t.Fatalf("POST /login on another host: %v, want the shared limit of 2", got)
	}
	if got := h.statuses(3, "GET", "/login"); !eqInts(got, 200, 200, 429) {
		t.Fatalf("GET /login on the host: %v, want the shared limit of 2", got)
	}
	if got := h.statuses(6, "POST", "/login"); !eqInts(got, 200, 200, 200, 200, 200, 429) {
		t.Fatalf("POST /login on the host: %v, want the host limit of 5", got)
	}
	if s := h.ruleStats(0); s.limited.Load() != 2 {
		t.Fatalf("shared rule limited %d requests, want the 2 from GET and the other host", s.limited.Load())
	}
}
