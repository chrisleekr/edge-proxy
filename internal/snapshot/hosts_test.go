package snapshot

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
)

const apiHost = "api.example.com"

// addHostRules adds an access rule, a rate-limit rule replacing login-per-ip
// and a header rule, all for apiHost.
func addHostRules(c *Config) {
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "api-cors", Hosts: []string{apiHost}, Expression: expr.True(), Settings: Settings{CORSPolicy: new("public")}})
	c.RateLimitRules = append(c.RateLimitRules, RateLimitRule{ID: "api-login", Hosts: []string{apiHost}, Replaces: []string{"login-per-ip"},
		Expression: mustParse(`http.request.method eq "POST" and http.request.uri.path eq "/v1/login"`), Algorithm: "sliding_window", Limit: 50, Period: dur("1m"),
		Key: []string{"ip"}, OnMissingKey: "fallback_ip", Action: "block", FailMode: "open"})
	c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "api-tenant", Hosts: []string{apiHost}, Expression: expr.True(), Ops: []HeaderOp{{Op: "set", Name: "X-Tenant", Value: "api"}}})
}

func hostAccessRule(hosts ...string) func(c *Config) {
	return func(c *Config) {
		c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "host-cors", Hosts: hosts, Expression: expr.True(), Settings: Settings{CORSPolicy: new("public")}})
	}
}

func hostLimit(r RateLimitRule) func(c *Config) {
	return func(c *Config) {
		r.ID, r.Algorithm, r.Limit, r.Period = "host-login", "sliding_window", 50, dur("1m")
		r.Key, r.OnMissingKey, r.FailMode = []string{"ip"}, "fallback_ip", "open"
		if r.Action == "" {
			r.Action = "block"
		}
		if r.Expression.Field == "" && r.Expression.Combinator == "" {
			r.Expression = mustParse(`http.request.uri.path eq "/v1/login"`)
		}
		c.RateLimitRules = append(c.RateLimitRules, r)
	}
}

func TestCompileRejectsHosts(t *testing.T) {
	const form = "must be a host name such as api.example.com or an IPv4 address"
	bad := func(host, msg string) rejectCase {
		return rejectCase{"host " + host, hostAccessRule(host), nil, "config_rules[3].hosts[0]", msg}
	}
	many := func(c *Config) {
		var hs []string
		for i := range MaxListLen + 1 {
			hs = append(hs, fmt.Sprintf("h%d.example.com", i))
		}
		hostAccessRule(hs...)(c)
	}
	runRejects(t, []rejectCase{
		bad("API.example.com", "must be lowercase"),
		bad("api.example.com:443", form),
		bad("api.example.com.", form),
		bad("münchen.example.com", "punycode"),
		bad("*.example.com", form),
		bad("a b.example.com", form),
		bad("", "1 to 253 characters"),
		bad("[::1]", form),
		bad("2001:db8::1", form),
		{"the same host twice", hostAccessRule(apiHost, apiHost), nil, "config_rules[3].hosts[1]", "duplicate"},
		{"more than 100 hosts", many, nil, "config_rules[3].hosts", "at most 100"},
		{"rate-limit rule with a bad host", hostLimit(RateLimitRule{Hosts: []string{"API.example.com"}}), nil, "rate_limit_rules[4].hosts[0]", "must be lowercase"},
		{"header rule with a bad host", func(c *Config) {
			c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "h", Hosts: []string{"a.com:80"}, Expression: expr.True(), Ops: []HeaderOp{{Op: "remove", Name: "X-Debug"}}})
		}, nil, "request_header_rules[3].hosts[0]", form},
		{"access rule requiring another host", func(c *Config) {
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "x", Hosts: []string{apiHost}, Expression: mustParse(`http.host eq "other.example.com"`), Settings: Settings{CORSPolicy: new("public")}})
		}, nil, "config_rules[3].expression", "none of the rule's hosts is"},
		{"rate-limit rule requiring another host", hostLimit(RateLimitRule{Hosts: []string{apiHost}, Expression: mustParse(`http.host in {"x.example.com" "y.example.com"}`)}), nil, "rate_limit_rules[4].expression", "none of the rule's hosts is"},
		{"header rule requiring another host", func(c *Config) {
			c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "h", Hosts: []string{apiHost}, Expression: mustParse(`http.host eq "other.example.com" and ssl`), Ops: []HeaderOp{{Op: "remove", Name: "X-Debug"}}})
		}, nil, "request_header_rules[3].expression", "none of the rule's hosts is"},
		{"access rule for every host after a host rule", func(c *Config) {
			hostAccessRule(apiHost)(c)
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "late", Expression: expr.True(), Settings: Settings{CORSPolicy: new("app")}})
		}, nil, "config_rules[4]", "follows a host rule"},
		{"header rule for every host after a host rule", func(c *Config) {
			c.RequestHeaderRules = slices.Insert(c.RequestHeaderRules, 1, HeaderRule{ID: "h", Hosts: []string{apiHost}, Expression: expr.True(), Ops: []HeaderOp{{Op: "remove", Name: "X-Debug"}}})
		}, nil, "request_header_rules[2]", "follows a host rule"},
		{"replaces without hosts", func(c *Config) { c.RateLimitRules[2].Replaces = []string{"login-per-ip"} }, nil, "rate_limit_rules[2].replaces", "needs hosts"},
		{"replaces on a rule that expires", hostLimit(RateLimitRule{Hosts: []string{apiHost}, Replaces: []string{"login-per-ip"}, ExpiresAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}), nil, "rate_limit_rules[4].replaces", "that expires"},
		{"replaces a rule that does not exist", hostLimit(RateLimitRule{Hosts: []string{apiHost}, Replaces: []string{"nope"}}), nil, "rate_limit_rules[4].replaces[0]", "names no rate-limit rule"},
		{"replaces a host rule", func(c *Config) {
			hostLimit(RateLimitRule{Hosts: []string{"a.example.com"}})(c)
			c.RateLimitRules = append(c.RateLimitRules, c.RateLimitRules[4])
			c.RateLimitRules[5].ID, c.RateLimitRules[5].Hosts, c.RateLimitRules[5].Replaces = "other", []string{"b.example.com"}, []string{"host-login"}
		}, nil, "rate_limit_rules[5].replaces[0]", "names a host rule"},
		{"replaces the site-wide rule", hostLimit(RateLimitRule{Hosts: []string{apiHost}, Replaces: []string{"site-per-ip"}}), nil, "rate_limit_rules[4].replaces[0]", "per-IP ceiling"},
		{"a log rule replaces a blocking rule", hostLimit(RateLimitRule{Hosts: []string{apiHost}, Replaces: []string{"login-per-ip"}, Action: "log"}), nil, "rate_limit_rules[4].replaces[0]", "only logs is checked after blocking rules"},
		{"the same replaced rule twice", hostLimit(RateLimitRule{Hosts: []string{apiHost}, Replaces: []string{"login-per-ip", "login-per-ip"}}), nil, "rate_limit_rules[4].replaces[1]", "duplicate"},
	})
}

func TestCompileAcceptsHosts(t *testing.T) {
	cases := []struct {
		name   string
		change func(c *Config)
	}{
		{"host access, rate-limit and header rules", addHostRules},
		{"an IPv4 literal host", hostAccessRule("203.0.113.7")},
		{"a punycode host", hostAccessRule("xn--mnchen-3ya.example.com")},
		{"a host with underscore and digits", hostAccessRule("api_2.example.com")},
		{"rule requiring one of its own hosts", func(c *Config) {
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "x", Hosts: []string{apiHost, "www.example.com"}, Expression: mustParse(`http.host eq "www.example.com"`), Settings: Settings{CORSPolicy: new("public")}})
		}},
		{"rule requiring a host or another condition", func(c *Config) {
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "x", Hosts: []string{apiHost}, Expression: mustParse(`http.host eq "other.example.com" or ssl`), Settings: Settings{CORSPolicy: new("public")}})
		}},
		{"rule excluding a host", func(c *Config) {
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "x", Hosts: []string{apiHost}, Expression: mustParse(`http.host ne "other.example.com"`), Settings: Settings{CORSPolicy: new("public")}})
		}},
		{"rate-limit host rule in the middle of the list", func(c *Config) {
			hostLimit(RateLimitRule{Hosts: []string{apiHost}})(c)
			c.RateLimitRules = slices.Insert(c.RateLimitRules[:4:4], 1, c.RateLimitRules[4])
		}},
		{"two host rules replacing the same rule", func(c *Config) {
			hostLimit(RateLimitRule{Hosts: []string{"a.example.com"}, Replaces: []string{"login-per-ip"}})(c)
			c.RateLimitRules = append(c.RateLimitRules, c.RateLimitRules[4])
			c.RateLimitRules[5].ID, c.RateLimitRules[5].Hosts = "host-login-b", []string{"b.example.com"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.change(c)
			if _, _, errs := Compile(c, testDeployment); errs != nil {
				t.Fatal(expr.Issues(errs))
			}
		})
	}
}

func TestHostRuleWithInvalidExpressionReportsOnlyTheExpression(t *testing.T) {
	c := validConfig()
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "x", Hosts: []string{apiHost}, Expression: mustParse(`http.request.uri.path eq "/a"`), Settings: Settings{CORSPolicy: new("missing")}})
	c.ConfigRules[3].Expression = expr.Node{Field: "no.such.field", Operator: "eq", Value: expr.Value{One: "x"}}
	_, _, errs := Compile(c, testDeployment)
	if !hasIssueAt(errs, "config_rules[3].expression", "") || hasIssueAt(errs, "config_rules[3].hosts", "") {
		t.Fatalf("want an expression error and no host error; got %v", expr.Issues(errs))
	}
}

func TestHostRuleMatchingEverythingIsNotSiteWide(t *testing.T) {
	c := validConfig()
	// Two all-host true rules are at the limit; a host rule must not count.
	c.RateLimitRules = append(c.RateLimitRules, RateLimitRule{ID: "site-two", Expression: expr.True(), Algorithm: "fixed_window", Limit: 900, Period: dur("1m"), Key: []string{"ip"}, OnMissingKey: "fallback_ip", Action: "block", FailMode: "open"})
	hostLimit(RateLimitRule{Hosts: []string{apiHost}, Expression: expr.True()})(c)
	out, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	if !slices.Equal(out.SiteWide, []int{0, 4}) {
		t.Fatalf("site-wide rules %v, want [0 4]", out.SiteWide)
	}
	if out.RateLimitRules[5](fakeReq{str: map[string]string{"http.host": "www.example.com"}}) {
		t.Fatal("host rule matched another host")
	}
}

func TestOverwriteWarningIgnoresLaterHostRules(t *testing.T) {
	cases := []struct {
		name  string
		later ConfigRule
		warns bool
	}{
		{"a later rule for every host overwrites it", ConfigRule{ID: "later", Expression: expr.True(), Settings: Settings{CORSPolicy: new("app")}}, true},
		{"a later host rule does not", ConfigRule{ID: "later", Hosts: []string{apiHost}, Expression: expr.True(), Settings: Settings{CORSPolicy: new("app")}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.ConfigRules = []ConfigRule{{ID: "first", Expression: expr.True(), Settings: Settings{CORSPolicy: new("public")}}, tc.later}
			_, warns, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			if got := hasIssueAt(warns, "config_rules[0]", "overwritten by a later rule"); got != tc.warns {
				t.Fatalf("overwrite warning %v, want %v; got %v", got, tc.warns, expr.Issues(warns))
			}
		})
	}
}

func TestHostsNeedSchema16Edges(t *testing.T) {
	cases := []struct {
		name   string
		change func(c *Config)
	}{
		{"access rule", hostAccessRule(apiHost)},
		{"rate-limit rule", hostLimit(RateLimitRule{Hosts: []string{apiHost}})},
		{"header rule", func(c *Config) {
			c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "h", Hosts: []string{apiHost}, Expression: expr.True(), Ops: []HeaderOp{{Op: "remove", Name: "X-Debug"}}})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Schema = 9
			tc.change(c)
			got, _, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			if got.NeedsSchema != HostsSchema {
				t.Fatalf("needs schema %d, want %d", got.NeedsSchema, HostsSchema)
			}
		})
	}
	older := validConfig()
	older.Schema = 9
	if got, _, errs := Compile(older, testDeployment); errs != nil || got.NeedsSchema != 9 {
		t.Fatalf("a config without hosts needs schema 9; got %v, %v", got, expr.Issues(errs))
	}
}

func req(host, method, path string) fakeReq {
	return fakeReq{str: map[string]string{"http.host": host, "http.request.method": method, "http.request.uri.path": path}}
}

var hostRequests = func() []fakeReq {
	var out []fakeReq
	for _, h := range []string{apiHost, "www.example.com", "a.example.com", "b.example.com", ""} {
		for _, m := range []string{"GET", "POST"} {
			for _, p := range []string{"/v1/login", "/v1/orders/1", "/", "/v1/public/x"} {
				out = append(out, req(h, m, p))
			}
		}
	}
	return out
}()

func TestHostRuleMatchesOnlyItsHosts(t *testing.T) {
	c := validConfig()
	addHostRules(c)
	out, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	for _, h := range []string{apiHost, "www.example.com", ""} {
		want := h == apiHost
		if got := out.ConfigRules[3](req(h, "GET", "/")); got != want {
			t.Errorf("access rule on host %q: %v, want %v", h, got, want)
		}
		if got := out.HeaderRules[3](req(h, "GET", "/")); got != want {
			t.Errorf("header rule on host %q: %v, want %v", h, got, want)
		}
	}
}

func TestReplacedRuleMatcherIsItsOwnScopeAndNeverStandsDown(t *testing.T) {
	c := validConfig()
	addHostRules(c)
	c.RateLimitRules[1].Expression = mustParse(`starts_with(http.request.uri.path, "/v1/login")`)
	out, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	// Standing down is the edge's decision, made only where a replacing rule
	// is checked, so the compiled matcher of the replaced rule ignores it.
	cases := []struct {
		name                   string
		r                      fakeReq
		sharedLogin, hostLogin bool
	}{
		{"POST login on the host", req(apiHost, "POST", "/v1/login"), true, true},
		{"GET login on the host", req(apiHost, "GET", "/v1/login"), true, false},
		{"POST login on another host", req("www.example.com", "POST", "/v1/login"), true, false},
		{"POST login with no Host", req("", "POST", "/v1/login"), true, false},
		{"another path on the host", req(apiHost, "POST", "/v1/orders/1"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := out.RateLimitRules[1](tc.r); got != tc.sharedLogin {
				t.Errorf("shared login rule: %v, want %v", got, tc.sharedLogin)
			}
			if got := out.RateLimitRules[4](tc.r); got != tc.hostLogin {
				t.Errorf("host login rule: %v, want %v", got, tc.hostLogin)
			}
		})
	}
}

// Route flow classifies the Scoped expressions while the edge runs the
// compiled closures, so they must match the same requests.
func TestScopedExpressionsAgreeWithCompiledMatchers(t *testing.T) {
	c := validConfig()
	addHostRules(c)
	// A second host rule replacing the same rule, a host rule listing two
	// hosts, and a replaced rule that is not the login rule.
	hostLimit(RateLimitRule{Hosts: []string{"a.example.com", "b.example.com"}, Replaces: []string{"login-per-ip", "api-key"}, Expression: mustParse(`http.request.method eq "GET"`)})(c)
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "two", Hosts: []string{"a.example.com", "b.example.com"}, Expression: mustParse(`starts_with(http.request.uri.path, "/v1/")`), Settings: Settings{CORSPolicy: new("app")}})
	out, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	env := func(p expr.Phase) expr.Env {
		return expr.Env{Phase: p, ViewerAvailable: func(string) bool { return true }}
	}
	check := func(kind string, i int, m expr.Matcher, n expr.Node, p expr.Phase) {
		want, is := expr.Compile(n, env(p))
		if is != nil {
			t.Fatalf("%s %d: scoped expression doesn't compile: %v", kind, i, expr.Issues(is))
		}
		for _, r := range hostRequests {
			if got, w := m(r), want(r); got != w {
				t.Errorf("%s %d on %v: compiled %v, expression %v", kind, i, r.str, got, w)
			}
		}
	}
	for i, r := range c.ConfigRules {
		check("config rule", i, out.ConfigRules[i], Scoped(r.Expression, r.Hosts), expr.PhaseConfig)
	}
	for i, r := range c.RequestHeaderRules {
		check("header rule", i, out.HeaderRules[i], Scoped(r.Expression, r.Hosts), expr.PhaseRequestHeaders)
	}
	for i, r := range c.RateLimitRules {
		check("rate-limit rule", i, out.RateLimitRules[i], Scoped(r.Expression, r.Hosts), expr.PhaseRateLimit)
	}
	// ScopedRateLimit narrows a replaced rule to where it may stand down: it
	// matches nothing the compiled rule does not, and equals it when no rule
	// replaces the rule.
	for i, n := range ScopedRateLimit(c.RateLimitRules) {
		want, is := expr.Compile(n, env(expr.PhaseRateLimit))
		if is != nil {
			t.Fatalf("rate-limit rule %d: ScopedRateLimit doesn't compile: %v", i, expr.Issues(is))
		}
		replaced := slices.ContainsFunc(c.RateLimitRules, func(o RateLimitRule) bool { return slices.Contains(o.Replaces, c.RateLimitRules[i].ID) })
		for _, r := range hostRequests {
			got, scoped := out.RateLimitRules[i](r), want(r)
			if scoped && !got || !replaced && got != scoped {
				t.Errorf("rate-limit rule %d on %v: compiled %v, ScopedRateLimit %v, replaced %v", i, r.str, got, scoped, replaced)
			}
		}
	}
	if !strings.Contains(expr.Render(Scoped(c.ConfigRules[0].Expression, nil)), "starts_with") {
		t.Fatal("a rule without hosts keeps its own expression")
	}
}

// A bad expression on either side of a replacement is reported at that rule
// and does not panic while the replacement is built.
func TestInvalidExpressionOnAReplacementIsReportedAtItsRule(t *testing.T) {
	bad := expr.Node{Field: "no.such.field", Operator: "eq", Value: expr.Value{One: "x"}}
	cases := []struct {
		name string
		path string
		bad  func(c *Config)
	}{
		{"replaced rule", "rate_limit_rules[1].expression", func(c *Config) { c.RateLimitRules[1].Expression = bad }},
		{"replacing rule", "rate_limit_rules[4].expression", func(c *Config) { c.RateLimitRules[4].Expression = bad }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			hostLimit(RateLimitRule{Hosts: []string{apiHost}, Replaces: []string{"login-per-ip"}})(c)
			tc.bad(c)
			out, _, errs := Compile(c, testDeployment)
			if out != nil || !hasIssueAt(errs, tc.path, "") {
				t.Fatalf("want an error at %s; got %v", tc.path, expr.Issues(errs))
			}
		})
	}
}

// 100 long hosts render to more than the expression text limit, but a host
// list is a set lookup, so every rule kind still compiles and matches
// exactly those hosts.
func TestHundredLongHostsCompileAndMatchOnlyThoseHosts(t *testing.T) {
	var hosts []string
	for i := range 100 {
		hosts = append(hosts, fmt.Sprintf("tenant-%03d.%s.example.com", i, strings.Repeat("a", 40)))
	}
	if n := len(expr.Render(hostIn(hosts))); n <= expr.MaxTextLen {
		t.Fatalf("hosts render to %d characters, want over %d", n, expr.MaxTextLen)
	}
	c := validConfig()
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "long-cors", Hosts: hosts, Expression: expr.True(), Settings: Settings{CORSPolicy: new("public")}})
	c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "long-tenant", Hosts: hosts, Expression: expr.True(), Ops: []HeaderOp{{Op: "remove", Name: "X-Debug"}}})
	hostLimit(RateLimitRule{Hosts: hosts, Expression: expr.True()})(c)
	out, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	for host, want := range map[string]bool{hosts[0]: true, hosts[99]: true, "tenant-100." + strings.Repeat("a", 40) + ".example.com": false, "www.example.com": false, "": false} {
		r := req(host, "GET", "/")
		for kind, m := range map[string]expr.Matcher{"access": out.ConfigRules[3], "header": out.HeaderRules[3], "rate-limit": out.RateLimitRules[4]} {
			if m == nil {
				t.Fatalf("%s rule compiled to a nil matcher", kind)
			}
			if got := m(r); got != want {
				t.Errorf("%s rule on host %q: %v, want %v", kind, host, got, want)
			}
		}
	}
}
