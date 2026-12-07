package snapshot

import (
	"slices"
	"strings"
	"testing"

	"github.com/chrisleekr/edge-proxy/internal/expr"
)

func addBodyRateRule(c *Config, src string) {
	c.RateLimitRules = append(c.RateLimitRules, RateLimitRule{ID: "body", Expression: mustParse(src), Algorithm: "fixed_window", Limit: 10, Period: dur("1m"), Key: []string{"ip"}, OnMissingKey: "fallback_ip", Action: "block", FailMode: "open"})
}

// A policy of any schema may read the body, and then needs edges that read it.
func TestBodyFieldsNeedSchema15Edges(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want int
	}{
		{"schema 9 policy without a body field", `http.host eq "a.com"`, 9},
		{"schema 9 policy reading a JSON field", `http.request.body.json["user.role"] eq "x" or http.request.body.state eq "oversize"`, BodySchema},
		{"schema 9 policy reading only the body size", `http.request.body.size gt 100`, BodySchema},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Schema = 9
			addBodyRateRule(c, tc.src)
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

// The edge reads the body up to the body_limit that access rules resolve, so
// a rule that sets body_limit can't depend on the body.
func TestAccessRuleCannotReadBodyAndSetBodyLimit(t *testing.T) {
	runRejects(t, []rejectCase{
		{"body field and body_limit in one access rule", func(c *Config) {
			c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "big", Expression: mustParse(`http.request.body.size gt 5`), Settings: Settings{BodyLimit: new(int64(1024))}})
		}, nil, "config_rules[3]", "can't both read the request body and set body_limit"},
	})
	c := validConfig()
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "blk", Expression: mustParse(`http.request.body.size gt 5`), Settings: Settings{Block: new("block")}})
	if _, _, errs := Compile(c, testDeployment); errs != nil {
		t.Fatalf("a body rule without body_limit was refused: %v", expr.Issues(errs))
	}
}

// A body the edge can't parse gives no values, so a rule that reads values
// without testing the state silently skips it.
func TestBodyValuesWithoutStateWarn(t *testing.T) {
	cases := []struct {
		name string
		src  string
		warn bool
	}{
		{"JSON value without a state check", `http.request.body.json["role"] eq "x"`, true},
		{"form value without a state check", `http.request.body.form["role"] eq "x"`, true},
		{"JSON value with a state check", `http.request.body.json["role"] eq "x" or http.request.body.state in {"oversize" "unparsed"}`, false},
		{"size only", `http.request.body.size gt 5`, false},
	}
	for _, tc := range cases {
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

// A client writes its own body, so excluding traffic on it is spoofable.
func TestBodyFieldExclusionWarnsAsClientControlled(t *testing.T) {
	c := validConfig()
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "blk", Expression: mustParse(`http.request.body.json["a"] ne "x" or http.request.body.state ne "ok"`), Settings: Settings{Block: new("block")}})
	_, warns, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	if !slices.ContainsFunc(warns, func(w expr.Issue) bool { return strings.Contains(w.Msg, "client-controlled http.request.body") }) {
		t.Fatalf("warnings %v, want a client-controlled warning", warns)
	}
}

// The edge parses the body once, so the compiled config lists each key any
// rule reads, across phases, once.
func TestCompiledCollectsBodyKeys(t *testing.T) {
	c := validConfig()
	c.ConfigRules = append(c.ConfigRules, ConfigRule{ID: "a", Expression: mustParse(`http.request.body.json["user.role"] eq "x" or http.request.body.form["b"] eq "y"`), Settings: Settings{Block: new("log")}})
	addBodyRateRule(c, `http.request.body.json["user.role"] eq "z" or http.request.body.json["a"] eq "z" or http.request.body.form["b"] eq "z"`)
	got, _, errs := Compile(c, testDeployment)
	if errs != nil {
		t.Fatal(expr.Issues(errs))
	}
	if want := []string{"a", "user.role"}; !slices.Equal(got.BodyJSON, want) {
		t.Errorf("BodyJSON = %v, want %v", got.BodyJSON, want)
	}
	if want := []string{"b"}; !slices.Equal(got.BodyForm, want) {
		t.Errorf("BodyForm = %v, want %v", got.BodyForm, want)
	}
}
