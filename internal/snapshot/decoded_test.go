package snapshot

import (
	"slices"
	"strings"
	"testing"

	"github.com/chrisleekr/edge-proxy/internal/expr"
)

// An edge that predates the decoded fields refuses the whole policy, so admin
// must know to hold the publish until every edge can read them.
func TestDecodedFieldsNeedSchema18Edges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(c *Config)
		want   int
	}{
		{"rule on the raw query only", func(c *Config) {
			useValueList(c, "sqli", `http.request.uri.query wildcard "*pg_sleep*"`)
		}, 9},
		{"rule on the decoded query", func(c *Config) {
			useValueList(c, "sqli", `http.request.uri.query.decoded wildcard "*pg_sleep*"`)
		}, DecodedSchema},
		{"rule on the decoded body", func(c *Config) {
			useValueList(c, "sqli", `http.request.body.decoded wildcard "*pg_sleep*" or http.request.body.state ne "ok"`)
		}, DecodedSchema},
		{"header rule on the decoded query", func(c *Config) {
			c.RequestHeaderRules = append(c.RequestHeaderRules, HeaderRule{ID: "tag-sqli", Expression: mustParse(`http.request.uri.query.decoded contains "pg_sleep"`), Ops: []HeaderOp{{Op: "set", Name: "X-Suspect", Value: "sqli"}}})
		}, DecodedSchema},
		{"rate-limit rule on the decoded body", func(c *Config) {
			addBodyRateRule(c, `http.request.body.decoded contains "pg_sleep" or http.request.body.state ne "ok"`)
		}, DecodedSchema},
		{"value list on the decoded query", func(c *Config) {
			withValueList(c, "tokens", expr.ValueList{Field: expr.QueryDecodedField, Values: []string{"pg_sleep"}})
		}, DecodedSchema},
		{"value list on the decoded body", func(c *Config) {
			withValueList(c, "tokens", expr.ValueList{Field: expr.BodyDecodedField, Values: []string{"pg_sleep"}})
		}, DecodedSchema},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Schema = 9
			tc.change(c)
			got, _, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			if got.NeedsSchema != tc.want {
				t.Fatalf("needs schema %d, want %d", got.NeedsSchema, tc.want)
			}
		})
	}
}

// Each decoded field takes only a list of its own kind: query values are one
// argument's values, not the whole decoded query.
func TestDecodedFieldsRefuseAListOfAnotherKind(t *testing.T) {
	runRejects(t, []rejectCase{
		{"query values list on the decoded query", func(c *Config) {
			withValueList(c, "args", expr.ValueList{Field: "http.request.uri.args", Values: []string{"pg_sleep"}})
			useValueList(c, "sqli", `http.request.uri.query.decoded contains $args`)
		}, nil, "config_rules[3].expression.rules[0]", "holds values for http.request.uri.args, not http.request.uri.query.decoded"},
		{"JSON body values list on the decoded body", func(c *Config) {
			withValueList(c, "roles", expr.ValueList{Field: expr.BodyJSONField, Values: []string{"pg_sleep"}})
			useValueList(c, "sqli", `http.request.body.decoded contains $roles`)
		}, nil, "config_rules[3].expression.rules[0]", "holds values for http.request.body.json, not http.request.body.decoded"},
	})
}

// A client writes its own query and body, so excluding traffic on either is
// spoofable.
func TestDecodedFieldExclusionWarnsAsClientControlled(t *testing.T) {
	for _, tc := range []struct{ field, src string }{
		{expr.QueryDecodedField, `http.request.uri.path eq "/search" and not (http.request.uri.query.decoded contains "safe=1")`},
		{expr.BodyDecodedField, `not (http.request.body.decoded contains "safe=1") or http.request.body.state ne "ok"`},
	} {
		t.Run(tc.field, func(t *testing.T) {
			c := validConfig()
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "blk", Expression: mustParse(tc.src), Settings: Settings{Block: new("block")}})
			_, warns, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			if !slices.ContainsFunc(warns, func(w expr.Issue) bool { return strings.Contains(w.Msg, "client-controlled "+tc.field+";") }) {
				t.Fatalf("warnings %v, want a client-controlled warning for %s", warns, tc.field)
			}
		})
	}
}

// Header rules run while the body streams upstream, so they can't read the
// decoded body; the decoded query is there already.
func TestDecodedBodyIsRefusedInHeaderRules(t *testing.T) {
	c := validConfig()
	errs, _ := CheckExpression(mustParse(`http.request.body.decoded contains "pg_sleep"`), expr.PhaseRequestHeaders, c, testDeployment)
	if !hasIssue(errs, "not available in the request_headers phase") {
		t.Fatalf("errs %v, want the decoded body refused in header rules", errs)
	}
	if errs, _ := CheckExpression(mustParse(`http.request.uri.query.decoded contains "pg_sleep"`), expr.PhaseRequestHeaders, c, testDeployment); len(errs) != 0 {
		t.Fatalf("errs %v, want the decoded query accepted in header rules", errs)
	}
}

// The edge reads the body up to the body_limit that access rules resolve, so a
// rule that sets body_limit can't depend on the decoded body either.
func TestAccessRuleCannotReadDecodedBodyAndSetBodyLimit(t *testing.T) {
	runRejects(t, []rejectCase{
		{"decoded body and body_limit in one access rule", func(c *Config) {
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "big", Expression: mustParse(`http.request.body.decoded contains "pg_sleep"`), Settings: Settings{BodyLimit: new(int64(1024))}})
		}, nil, "config_rules[3]", "can't both read the request body and set body_limit"},
	})
}

// A body the edge can't parse gives no decoded text, so a rule that reads it
// without testing the state silently skips that body.
func TestDecodedBodyWithoutStateWarns(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		warn      bool
	}{
		{"decoded body without a state check", `http.request.body.decoded contains "pg_sleep"`, true},
		{"decoded body with a state check", `http.request.body.decoded contains "pg_sleep" or http.request.body.state in {"oversize" "unparsed"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			addBodyRateRule(c, tc.src)
			_, warns, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			got := slices.ContainsFunc(warns, func(w expr.Issue) bool {
				return w.Path == "rate_limit_rules[4].expression" && strings.Contains(w.Msg, "without checking http.request.body.state")
			})
			if got != tc.warn {
				t.Fatalf("warnings %v, want state warning = %v", warns, tc.warn)
			}
		})
	}
}

// The edge reserves room for the decoded body text only when a rule can read it,
// so other body rules cost no more than before.
func TestCompiledBodyDecodedOnlyWhenARuleReadsIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(c *Config)
		want   bool
	}{
		{"no body rule", func(*Config) {}, false},
		{"a JSON body rule", func(c *Config) {
			addBodyRateRule(c, `http.request.body.json["role"] eq "x" or http.request.body.state ne "ok"`)
		}, false},
		{"a list on the decoded body that no rule uses", func(c *Config) {
			withValueList(c, "tokens", expr.ValueList{Field: expr.BodyDecodedField, Values: []string{"pg_sleep"}})
		}, false},
		{"an access rule on the decoded body", func(c *Config) {
			useValueList(c, "sqli", `http.request.body.decoded contains "pg_sleep" or http.request.body.state ne "ok"`)
		}, true},
		{"a rate-limit rule on the decoded body", func(c *Config) {
			addBodyRateRule(c, `http.request.body.decoded contains "pg_sleep" or http.request.body.state ne "ok"`)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.change(c)
			got, _, errs := Compile(c, testDeployment)
			if errs != nil {
				t.Fatal(expr.Issues(errs))
			}
			if got.BodyDecoded != tc.want {
				t.Fatalf("BodyDecoded = %v, want %v", got.BodyDecoded, tc.want)
			}
		})
	}
}

// Only a ban over 24 hours holds the publish back for older edges: they take a
// shorter one, and refuse the whole policy for a longer one.
func TestABanOverADayNeedsSchema19Edges(t *testing.T) {
	for ban, want := range map[string]int{"24h": BanSchema, "24h0m1s": LongBanSchema, "720h": LongBanSchema} {
		c := validConfig()
		c.Schema = BanSchema
		addTrap(c, new("block"), ban)
		got, _, errs := Compile(c, testDeployment)
		if errs != nil {
			t.Fatal(expr.Issues(errs))
		}
		if got.NeedsSchema != want {
			t.Errorf("a ban of %s needs schema %d, want %d", ban, got.NeedsSchema, want)
		}
	}
}
