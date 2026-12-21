package snapshot

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/chrisleekr/edge-proxy/internal/expr"
)

// signInRule limits sign-ins by key.
func signInRule(key ...string) RateLimitRule {
	return RateLimitRule{ID: "sign-in", Expression: mustParse(`http.request.uri.path eq "/login"`), Algorithm: "sliding_window", Limit: 10, Period: dur("1h"), Key: key, OnMissingKey: "fallback_ip", Action: "block", FailMode: "open"}
}

// distinctRule limits how many different values of one thing a key may send.
func distinctRule(of string, key ...string) RateLimitRule {
	r := signInRule(key...)
	r.Algorithm, r.DistinctOf = "distinct", of
	return r
}

// withRateRules replaces the rate-limit rules with one site-wide rule per
// client IP, the partner a client-chosen key needs, followed by rules.
func withRateRules(c *Config, rules ...RateLimitRule) {
	c.RateLimitRules = append(c.RateLimitRules[:1:1], rules...)
}

// The edge parses the body once for the paths conditions read and the paths
// rules count by, so each list holds a path once, and neither holds the other's.
func TestCompiledCollectsBodyKeyPaths(t *testing.T) {
	c := validConfig()
	read := signInRule("body_form:email")
	read.ID, read.Expression = "read", mustParse(`http.request.body.json["role"] in {"admin"}`)
	withRateRules(c, read, signInRule("body_json:username", "ip"), distinctRule("body_json:account.id", "body_json:username"))
	c.RateLimitRules[3].ID = "distinct"
	got, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	if !slices.Equal(got.BodyJSONKeys, []string{"account.id", "username"}) || !slices.Equal(got.BodyFormKeys, []string{"email"}) {
		t.Errorf("rules count by JSON %v and form %v", got.BodyJSONKeys, got.BodyFormKeys)
	}
	if !slices.Equal(got.BodyJSON, []string{"role"}) || len(got.BodyForm) != 0 {
		t.Errorf("conditions read JSON %v and form %v", got.BodyJSON, got.BodyForm)
	}
}

// An edge that predates body keys refuses the whole policy, so admin must know
// to hold the publish until every edge can read it.
func TestBodyKeyNeedsSchema17Edges(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule RateLimitRule
	}{
		{"key on a JSON field", signInRule("body_json:username")},
		{"key on a form field", signInRule("body_form:username")},
		{"distinct JSON field values", distinctRule("body_json:username", "asnum")},
		{"distinct form field values", distinctRule("body_form:username", "asnum")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Schema = 9
			withRateRules(c, tc.rule)
			got, _, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			if got.NeedsSchema != 17 {
				t.Fatalf("needs schema %d, want 17", got.NeedsSchema)
			}
		})
	}
}

// A body key or distinct_of that can never hold a value, or that a client can
// rotate freely, is refused on save with the reason.
func TestBodyKeyRefusals(t *testing.T) {
	const deep = "a.b.c.d.e.f.g.h.i"
	for _, tc := range []struct{ name, part, msg string }{
		{"JSON field without a name", "body_json", "body_json needs a name"},
		{"JSON field with an empty name", "body_json:", "body_json needs a name"},
		{"form field without a name", "body_form", "body_form needs a name"},
		{"JSON path with an empty part", "body_json:user..email", "has an empty part"},
		{"form path with an empty part", "body_form:user.", "has an empty part"},
		{"JSON path of nine parts", "body_json:" + deep, "has 9 parts; at most 8 are allowed"},
		{"form path of nine parts", "body_form:" + deep, "has 9 parts; at most 8 are allowed"},
		{"form path with brackets", "body_form:user[email]", "has a bracket"},
		{"form path with an array index", "body_form:user.0", "names an array index"},
	} {
		runRejects(t, []rejectCase{
			{tc.name + " as a key", func(c *Config) { withRateRules(c, signInRule("ip", tc.part)) }, nil, "rate_limit_rules[1].key[1]", tc.msg},
			{tc.name + " as distinct_of", func(c *Config) { withRateRules(c, distinctRule(tc.part, "ip")) }, nil, "rate_limit_rules[1].distinct_of", tc.msg},
		})
	}

	// Clients choose the value, and a network is shared by many clients.
	const alone = "keys only on client-controlled values; add ip or jwt_claim"
	onlyRule := func(key ...string) func(c *Config) {
		return func(c *Config) { c.RateLimitRules = []RateLimitRule{signInRule(key...)} }
	}
	runRejects(t, []rejectCase{
		{"JSON field with no partner", onlyRule("body_json:username"), nil, "rate_limit_rules[0].key", alone},
		{"form field with no partner", onlyRule("body_form:username"), nil, "rate_limit_rules[0].key", alone},
		{"JSON field with only the network", onlyRule("body_json:username", "asnum"), nil, "rate_limit_rules[0].key", alone},
	})

	for _, tc := range []struct {
		name   string
		change func(c *Config)
	}{
		{"JSON field with the client IP", onlyRule("body_json:username", "ip")},
		{"form field with a JWT claim", onlyRule("body_form:username", "jwt_claim:sub")},
		{"JSON field alone beside a site-wide rule per IP", func(c *Config) { withRateRules(c, signInRule("body_json:username")) }},
		{"nested JSON path of eight parts", func(c *Config) { withRateRules(c, signInRule("body_json:a.b.c.d.e.f.g.h")) }},
		{"JSON path with a numeric name", func(c *Config) { withRateRules(c, signInRule("body_json:user.0")) }},
		{"nested form path as distinct_of", func(c *Config) { withRateRules(c, distinctRule("body_form:user.email", "ip")) }},
	} {
		t.Run(tc.name+" is accepted", func(t *testing.T) {
			c := validConfig()
			tc.change(c)
			if _, _, errs := Compile(c, testDeployment); errs != nil {
				t.Fatal(expr.Issues(errs))
			}
		})
	}
}

// Parts that no one body can hold together make a rule that never counts by
// them: it counts by IP, counts nothing or refuses everything, as
// on_missing_key says.
func TestBodyKeyPartsThatNeverMeetAreRefused(t *testing.T) {
	const kinds, nested = "one body is never both; use one rule for each", "a field holds a value or other fields, never both"
	rule := func(r RateLimitRule) func(c *Config) { return func(c *Config) { withRateRules(c, r) } }
	runRejects(t, []rejectCase{
		{"JSON with form", rule(signInRule("body_json:username", "ip", "body_form:username")), nil, "rate_limit_rules[1].key[2]", kinds},
		{"form key counting different JSON values", rule(distinctRule("body_json:username", "body_form:username")), nil, "rate_limit_rules[1].distinct_of", kinds},
		{"JSON field with its child", rule(signInRule("body_json:user", "body_json:user.email")), nil, "rate_limit_rules[1].key[1]", nested},
		{"form child with its grandparent", rule(signInRule("body_form:user.contact.email", "body_form:user")), nil, "rate_limit_rules[1].key[1]", nested},
		{"JSON child counting different values of its parent", rule(distinctRule("body_json:user", "body_json:user.email")), nil, "rate_limit_rules[1].distinct_of", nested},
	})
	for _, tc := range []struct {
		name string
		rule RateLimitRule
	}{
		{"two fields of one object", signInRule("body_json:user.email", "body_json:user.name")},
		{"a field whose name starts with the other's", signInRule("body_json:user", "body_json:username")},
	} {
		t.Run(tc.name+" are accepted", func(t *testing.T) {
			c := validConfig()
			withRateRules(c, tc.rule)
			if _, _, errs := Compile(c, testDeployment); errs != nil {
				t.Fatal(expr.Issues(errs))
			}
		})
	}
}

// Every bad pair of an oversized key would be one stored error, so a small
// request could fill admin's memory. The length error is enough.
func TestBodyKeyOverThePartLimitReportsOnlyTheLimit(t *testing.T) {
	c := validConfig()
	withRateRules(c, signInRule(slices.Repeat([]string{"body_json:username", "body_form:username"}, 50)...))
	_, _, errs := Compile(c, testDeployment)
	if len(errs) != 1 || errs[0].Path != "rate_limit_rules[1].key" {
		t.Fatalf("%d errors, want only the one on the key's length", len(errs))
	}
}

// A client that sends a body the edge can't read avoids a count by body field,
// so saving such a rule asks for the access rule that refuses those bodies.
func TestBodyKeyWithoutAStateRuleWarns(t *testing.T) {
	mode := func(r RateLimitRule, onMissing string) RateLimitRule { r.OnMissingKey = onMissing; return r }
	logOnly := func(r RateLimitRule) RateLimitRule { r.Action = "log"; return r }
	for _, tc := range []struct {
		name      string
		rule      RateLimitRule
		condition string // of an access rule, or "" for none
		want      string // the warning's path, or ""
	}{
		{"fallback_ip", signInRule("body_json:username", "asnum"), "", "rate_limit_rules[1].key"},
		{"skip", mode(signInRule("body_form:username"), "skip"), "", "rate_limit_rules[1].key"},
		{"reject refuses those bodies", mode(signInRule("body_json:username"), "reject"), "", ""},
		{"reject in a rule that only logs refuses nothing", logOnly(mode(signInRule("body_json:username"), "reject")), "", "rate_limit_rules[1].key"},
		{"distinct values under reject", mode(distinctRule("body_json:username", "ip"), "reject"), "", "rate_limit_rules[1].distinct_of"},
		{"distinct networks per account under reject", mode(distinctRule("asnum", "body_json:username"), "reject"), "", ""},
		{"access rule checks the state", signInRule("body_json:username"), `http.request.uri.path eq "/login" and http.request.body.state in {"oversize" "unparsed"}`, ""},
		{"access rule checks something else", signInRule("body_json:username"), `http.request.uri.path eq "/login" and http.request.body.size gt 100`, "rate_limit_rules[1].key"},
		{"no body field", signInRule("ip"), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			withRateRules(c, tc.rule)
			if tc.condition != "" {
				c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "unreadable", Expression: mustParse(tc.condition), Settings: Settings{Block: new("block")}})
			}
			_, warns, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			got := ""
			for _, w := range warns {
				if strings.Contains(w.Msg, "no access rule checks http.request.body.state") {
					got += w.Path
				}
			}
			if got != tc.want {
				t.Fatalf("warned at %q, want %q; warnings %v", got, tc.want, expr.Issues(warns))
			}
		})
	}
}

// A body key on a rule that matches every request would make the edge buffer
// every request body, uploads included.
func TestBodyKeyOnARuleMatchingEveryRequestIsRefused(t *testing.T) {
	everyRequest := func(r RateLimitRule, change func(r *RateLimitRule)) func(c *Config) {
		return func(c *Config) {
			r.Expression = expr.True()
			if change != nil {
				change(&r)
			}
			withRateRules(c, r)
		}
	}
	const path, msg = "rate_limit_rules[1].expression", `http.request.uri.path eq "/login"`
	runRejects(t, []rejectCase{
		{"JSON key", everyRequest(signInRule("body_json:username", "ip"), nil), nil, path, msg},
		{"form key", everyRequest(signInRule("body_form:username", "ip"), nil), nil, path, msg},
		{"distinct JSON field values", everyRequest(distinctRule("body_json:username", "ip"), nil), nil, path, msg},
		{"JSON key on one host", everyRequest(signInRule("body_json:username", "ip"), func(r *RateLimitRule) { r.Hosts = []string{"a.com"} }), nil, path, msg},
		{"JSON key counting statuses", everyRequest(signInRule("body_json:username", "ip"), func(r *RateLimitRule) { r.CountStatuses = []string{"401"} }), nil, path, msg},
		{"JSON key with true inside a group", everyRequest(signInRule("body_json:username", "ip"), func(r *RateLimitRule) {
			r.Expression = expr.Node{Combinator: "and", Rules: []expr.Node{expr.True()}}
		}), nil, path, msg},
	})
	t.Run("JSON key on one host with a path condition is accepted", func(t *testing.T) {
		c := validConfig()
		r := signInRule("body_json:username", "ip")
		r.Hosts = []string{"a.com"}
		withRateRules(c, r)
		if _, _, errs := Compile(c, testDeployment); errs != nil {
			t.Fatal(expr.Issues(errs))
		}
	})
}

// The edge counts by the field the client's Content-Type and Content-Encoding
// describe, so a header rule may not make the upstream read another body.
func TestBodyKeyStopsHeaderRulesRewritingBodyFraming(t *testing.T) {
	n := len(validConfig().RequestHeaderRules)
	const msg = "while rules read the request body: the upstream would parse a different body than the rules read"
	frame := func(r RateLimitRule, op HeaderOp) func(c *Config) {
		return func(c *Config) {
			withRateRules(c, r)
			c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "frame", Expression: mustParse(`http.host eq "a.com"`), Ops: []HeaderOp{op}})
		}
	}
	setType := HeaderOp{Op: "set", Name: "Content-Type", Value: "text/plain"}
	dropEncoding := HeaderOp{Op: "remove", Name: "Content-Encoding"}
	name := fmt.Sprintf("request_header_rules[%d].ops[0].name", n)
	runRejects(t, []rejectCase{
		{"set Content-Type with a JSON key", frame(signInRule("body_json:username"), setType), nil, name, "can't set Content-Type " + msg},
		{"remove Content-Encoding with a form key", frame(signInRule("body_form:username"), dropEncoding), nil, name, "can't remove Content-Encoding " + msg},
		{"set Content-Type with distinct JSON field values", frame(distinctRule("body_json:username", "ip"), setType), nil, name, "can't set Content-Type " + msg},
		{"forward filter dropping Content-Type with a JSON key", func(c *Config) {
			withRateRules(c, signInRule("body_json:username"))
			c.Global.RequestHeaders.Forward = Forward{Mode: "denylist", Names: []string{"Content-Type"}}
		}, nil, "global.request_headers.forward.mode", "can't drop Content-Type in a forward filter " + msg},
	})
	t.Run("set an unrelated header with a JSON key is accepted", func(t *testing.T) {
		c := validConfig()
		frame(signInRule("body_json:username"), HeaderOp{Op: "set", Name: "X-Tenant", Value: "a"})(c)
		if _, _, errs := Compile(c, testDeployment); errs != nil {
			t.Fatal(expr.Issues(errs))
		}
	})
}

// A body field is an ordinary key part: it joins every other kind, under every
// algorithm, and can be what distinct counts for every kind of key. Only a JSON
// field with a form field is refused, since one body is never both.
func TestBodyKeyCombinesWithEveryKindAndAlgorithm(t *testing.T) {
	d := testDeployment
	d.ViewerFields = append(slices.Clone(d.ViewerFields), "tls.client.ja4")
	for _, body := range []string{"body_json:username", "body_form:username"} {
		for _, kind := range KeyKinds {
			if kind == "constant" { // always stands alone
				continue
			}
			other := kind
			if slices.Contains(NamedKeyKinds, kind) {
				other += ":tenant"
			}
			jsonWithForm := kind == "body_form" && body == "body_json:username" || kind == "body_json" && body == "body_form:username"
			check := func(t *testing.T, r RateLimitRule) {
				t.Helper()
				c := validConfig()
				withRateRules(c, r)
				_, _, errs := Compile(c, d)
				if jsonWithForm {
					if len(errs) != 1 || !strings.Contains(errs[0].Msg, "one body is never both") {
						t.Errorf("key %v, distinct_of %q: %v, want only the refusal of a JSON field with a form field", r.Key, r.DistinctOf, expr.Issues(errs))
					}
				} else if errs != nil {
					t.Errorf("key %v, distinct_of %q: %v", r.Key, r.DistinctOf, expr.Issues(errs))
				}
			}
			for _, algo := range Algorithms {
				t.Run(strings.Join([]string{body, other, algo}, " "), func(t *testing.T) {
					r := signInRule(body, other)
					r.Algorithm = algo
					switch algo {
					case "token_bucket", "leaky_bucket":
						r.Burst = 10
					case "distinct":
						r.DistinctOf = "path"
						check(t, distinctRule(body, other))
					}
					check(t, r)
				})
			}
		}
	}
}
