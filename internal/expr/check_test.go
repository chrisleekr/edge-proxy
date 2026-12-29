package expr

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func rule(field, op, v string) Node {
	return Node{Field: field, Operator: op, Value: Value{One: v}}
}

func listRule(field, op string, items ...string) Node {
	return Node{Field: field, Operator: op, Value: Value{List: items, IsList: true}}
}

func and(rules ...Node) Node { return Node{Combinator: "and", Rules: rules} }

var allViewer = func(string) bool { return true }

// Valid rules from the builder pass without issues.
func TestCheckAcceptsValidRules(t *testing.T) {
	env := Env{Phase: PhaseRateLimit, ViewerAvailable: allViewer, AllowRegex: true}
	valid := []Node{
		True(),
		rule("http.host", "eq", "example.com"),
		{Field: "http.request.headers", Key: "x-api-key", Operator: "contains", Value: Value{One: "k"}},
		listRule("ip.src", "in", "10.0.0.0/8", "192.0.2.1", "2001:db8::/32"),
		rule("ip.src", "eq", "192.0.2.1"),
		listRule("ip.src.asnum", "not_in", "64500", "64501"),
		rule("ip.src.asnum", "lt", "100"),
		{Field: "ssl", Operator: "is_false"},
		rule("http.user_agent", "matches", "(?i)^curl/"),
		rule("http.host", "wildcard", `*.example.com\*`),
		rule("edge.locale", "eq", "ko"),
		// Case-insensitive operators and regex may use any case.
		rule("http.host", "wildcard", "*.Example.com"),
		rule("ip.src.country", "matches", "^(?i)au$"),
		rule("http.request.method", "strict_wildcard", "P*"),
		listRule("http.request.method", "in", "GET", "M-SEARCH"),
		{Field: "http.request.cookies", Key: "__Host-sid", Operator: "eq", Value: Value{One: "s"}},
		{Field: "http.request.uri.args", Key: "a b", Operator: "eq", Value: Value{One: "x"}},
		{Field: "http.request.jwt.claims", Key: "sub", Operator: "eq", Value: Value{One: "u1"}},
		// Only comparisons anchored at the start of a path need its "/".
		rule("http.request.uri.path", "ends_with", "search"),
		rule("http.request.uri.path", "contains", "search"),
		rule("http.request.uri.path", "strict_wildcard", "*/search"),
		rule("http.request.uri.path", "matches", "search$"),
	}
	for _, n := range valid {
		if err := Check(n, env); err != nil {
			t.Errorf("Check(%s) = %v, want nil", Render(n), err)
		}
	}
}

// Each mistake an operator can make in the builder is reported against the
// rule it belongs to, and nothing invalid passes.
func TestCheckRejectsInvalidRules(t *testing.T) {
	env := Env{Phase: PhaseRateLimit, ViewerAvailable: allViewer}
	// About 300 IPv4 ranges: the text limit, not an item count, bounds a set.
	big := make([]string, 300)
	for i := range big {
		big[i] = fmt.Sprintf("10.0.%d.0/24", i%256)
	}
	cases := []struct {
		name string
		n    Node
		env  *Env
		msg  string
	}{
		{"unknown field", rule("http.nope", "eq", "a"), nil, `unknown field "http.nope"`},
		// Group fields on a condition would be stored but never run: a stored
		// "not" that the edge ignores is a rule that does the opposite.
		{"negated condition", Node{Field: "http.host", Operator: "eq", Value: Value{One: "a"}, Not: true}, nil, "group fields"},
		{"condition with child rules", Node{Field: "http.host", Operator: "eq", Value: Value{One: "a"}, Rules: []Node{}}, nil, "group fields"},
		{"condition with a combinator", Node{Field: "http.host", Operator: "eq", Value: Value{One: "a"}, Combinator: "or"}, nil, "group fields"},
		// Read as a group, a condition with no field would lose its operator and value and match every request.
		{"condition without a field", Node{Operator: "eq", Value: Value{One: "/admin"}}, nil, `unknown field ""`},
		{"condition without a field inside a group", Node{Combinator: "or", Rules: []Node{rule("http.host", "eq", "a"), {Key: "x"}}}, nil, `unknown field ""`},
		// strings.ToLower folds the Kelvin sign to "k", which would make a real header name out of a key that is not a token.
		{"header name with a Kelvin sign", Node{Field: "http.request.headers", Key: "x-to\u212aen", Operator: "eq", Value: Value{One: "a"}}, nil, "header and cookie names contain only"},
		{"mapped range shorter than /96", listRule("ip.src", "in", "::ffff:1.2.3.4/90"), nil, "can never match an IPv4 client"},
		{"viewer field with no source configured", rule("ip.src.country", "eq", "AU"), &Env{Phase: PhaseConfig}, "no trusted source configured"},
		{"viewer field the deployment lacks", rule("ip.src.asnum", "eq", "1"), &Env{Phase: PhaseConfig, ViewerAvailable: func(f string) bool { return f == "ip.src.country" }}, "no trusted source configured"},
		{"jwt claim in config phase", Node{Field: "http.request.jwt.claims", Key: "sub", Operator: "eq", Value: Value{One: "a"}}, &Env{Phase: PhaseConfig}, "not available in the config phase"},
		{"locale in config phase", rule("edge.locale", "eq", "ko"), &Env{Phase: PhaseConfig}, "not available in the config phase"},
		{"keyed field without a name", rule("http.request.headers", "eq", "a"), nil, "needs a name"},
		{"plain field with a name", Node{Field: "http.host", Key: "x", Operator: "eq", Value: Value{One: "a"}}, nil, "doesn't take a name"},
		{"name too long", Node{Field: "http.request.cookies", Key: strings.Repeat("k", MaxKeyLen+1), Operator: "eq", Value: Value{One: "a"}}, nil, "name is longer"},
		{"name with control characters", Node{Field: "http.request.cookies", Key: "a\nb", Operator: "eq", Value: Value{One: "a"}}, nil, "name contains control"},
		{"unknown operator", rule("http.host", "like", "a"), nil, `unknown operator "like"`},
		{"operator wrong for type", rule("ip.src", "contains", "1"), nil, `can't be used with field "ip.src"`},
		{"bool operator with a value", Node{Field: "ssl", Operator: "is_true", Value: Value{One: "x"}}, nil, "takes no value"},
		{"in without a list", rule("http.host", "in", "a"), nil, "needs a list"},
		{"in with an empty list", listRule("http.host", "in"), nil, "at least 1 value"},
		{"ip list too long as text", listRule("ip.src", "in", big...), nil, "characters as text"},
		{"bad item in an ip list", listRule("ip.src", "in", "10.0.0.0/8", "nope"), nil, `"nope" is not an IP address or CIDR range`},
		{"single operator given a list", listRule("http.host", "eq", "a"), nil, "takes a single value"},
		{"cidr where one ip is expected", rule("ip.src", "eq", "10.0.0.0/8"), nil, "is not an IP address"},
		{"non-integer asn", rule("ip.src.asnum", "gt", "1.5"), nil, "is not an integer"},
		{"value too long", rule("http.host", "eq", strings.Repeat("a", MaxValueLen+1)), nil, "value is longer"},
		{"value with control characters", rule("http.host", "eq", "a\x00"), nil, "value contains control"},
		{"regex disabled", rule("http.user_agent", "matches", "a"), nil, "matches operator is disabled"},
		{"regex too long", rule("http.user_agent", "matches", strings.Repeat("a", MaxRegexLen+1)), &Env{Phase: PhaseRateLimit, AllowRegex: true}, "regex is longer"},
		{"invalid regex", rule("http.user_agent", "matches", "("), &Env{Phase: PhaseRateLimit, AllowRegex: true}, "invalid regex"},
		{"bad wildcard escape", rule("http.host", "wildcard", `a\b`), nil, `only \* and \\ may follow`},
		{"uppercase hostname", rule("http.host", "eq", "API.example.com"), nil, `values are lowercase, use "api.example.com"`},
		{"uppercase hostname in a list", listRule("http.host", "in", "a.com", "B.com"), nil, "values are lowercase"},
		{"uppercase hostname with strict wildcard", rule("http.host", "strict_wildcard", "*.Example.com"), nil, "values are lowercase"},
		{"lowercase country", rule("ip.src.country", "eq", "au"), nil, `values are uppercase, use "AU"`},
		{"lowercase continent in a list", listRule("ip.src.continent", "not_in", "EU", "na"), nil, "values are uppercase"},
		{"method with a space", rule("http.request.method", "eq", "GET POST"), nil, "http.request.method values contain only"},
		{"lowercase method", listRule("http.request.method", "in", "GET", "post"), nil, `values are uppercase, use "POST"`},
		{"empty method", rule("http.request.method", "ne", ""), nil, "http.request.method values contain only"},
		{"path without its leading slash", rule("http.request.uri.path", "eq", "search"), nil, `paths start with "/", such as "/search"`},
		{"path prefix without its leading slash", rule("http.request.uri.path", "not_starts_with", "api/"), nil, `paths start with "/"`},
		{"empty path", rule("http.request.uri.path", "eq", ""), nil, `paths start with "/"`},
		{"path list item without its leading slash", listRule("http.request.uri.path", "in", "/login", "signup"), nil, `"signup" can never match`},
		{"path wildcard without its leading slash", rule("http.request.uri.path", "wildcard", "search*"), nil, `paths start with "/"`},
		{"header name with a space", Node{Field: "http.request.headers", Key: "x api", Operator: "eq", Value: Value{One: "a"}}, nil, "header and cookie names contain only"},
		{"cookie name with a semicolon", Node{Field: "http.request.cookies", Key: "a;b", Operator: "eq", Value: Value{One: "a"}}, nil, "header and cookie names contain only"},
		{"name with invalid UTF-8", Node{Field: "http.request.uri.args", Key: "a\xff", Operator: "eq", Value: Value{One: "a"}}, nil, "name is not valid UTF-8"},
		{"value with invalid UTF-8", rule("http.user_agent", "eq", "a\xff"), nil, "value is not valid UTF-8"},
		{"zoned ip", rule("ip.src", "eq", "fe80::1%eth0"), nil, "client IPs have no zone"},
		{"zoned ip in a list", listRule("ip.src", "in", "fe80::1%eth0"), nil, "client IPs have no zone"},
		{"double star wildcard", rule("http.request.uri.path", "wildcard", "/a/**"), nil, `can't contain "**"`},
		{"bad combinator", Node{Combinator: "xor", Rules: []Node{rule("http.host", "eq", "a"), rule("http.host", "eq", "b")}}, nil, `combinator must be`},
		{"too many conditions", and(repeatRule(MaxConditions + 1)...), nil, "conditions; at most 32"},
		{"too long as text", rule("http.host", "eq", strings.Repeat("a", MaxValueLen)), nil, "characters as text"},
		{"too deep", deepAST(MaxDepth + 1), nil, "nesting deeper"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := env
			if tc.env != nil {
				e = *tc.env
			}
			is := Issues(Check(tc.n, e))
			if !strings.Contains(is.Error(), tc.msg) {
				t.Fatalf("issues %q do not mention %q", is.Error(), tc.msg)
			}
			if _, err := Compile(tc.n, e); err == nil {
				t.Fatal("Compile accepted an expression Check rejected")
			}
		})
	}
}

// Every issue carries the path of its rule, so the UI can highlight the row.
func TestCheckIssuePaths(t *testing.T) {
	n := and(rule("http.host", "eq", "ok"), Node{Combinator: "or", Rules: []Node{rule("http.nope", "eq", "a"), rule("ip.src", "eq", "x")}})
	is := Check(n, Env{Phase: PhaseConfig})
	if len(is) != 2 {
		t.Fatalf("Check = %v, want 2 issues", is)
	}
	if is[0].Path != "expression.rules[1].rules[0]" || is[1].Path != "expression.rules[1].rules[1]" {
		t.Fatalf("paths = %q, %q", is[0].Path, is[1].Path)
	}
}

func repeatRule(n int) []Node {
	out := make([]Node, n)
	for i := range out {
		out[i] = rule("http.host", "eq", "a")
	}
	return out
}

// Admin shows a stored expression as text and parses it back on save, so the
// deepest expression Check allows must render within the parser's nesting
// limit. A negated top group adds "not (", the most parentheses Render writes.
func TestDeepestAllowedExpressionRendersToParseableText(t *testing.T) {
	n := deepAST(MaxDepth)
	n.Not = true
	if is := Check(n, testEnv); is != nil {
		t.Fatalf("Check = %v, want none", is)
	}
	text := Render(n)
	again, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse(%q): %v", text, err)
	}
	if Render(again) != text {
		t.Fatalf("round trip changed %q to %q", text, Render(again))
	}
}

// deepAST nests groups with two children each, so Normalize can't collapse them.
func deepAST(depth int) Node {
	n := and(rule("http.host", "eq", "a"), rule("http.host", "eq", "b"))
	for i := 1; i < depth; i++ {
		n = Node{Combinator: "or", Rules: []Node{n, rule("http.host", "eq", "c")}}
	}
	return n
}

// The AST JSON is the react-querybuilder tree shape the admin UI edits
// directly: combinator / not / rules, and field / operator / value.
func TestJSONShapeMatchesBuilder(t *testing.T) {
	in := `{"combinator":"or","not":true,"rules":[` +
		`{"field":"http.request.headers","key":"x-api-key","operator":"eq","value":"k"},` +
		`{"field":"ip.src","operator":"in","value":["10.0.0.0/8"]},` +
		`{"field":"ssl","operator":"is_true"}]}`
	var n Node
	if err := json.Unmarshal([]byte(in), &n); err != nil {
		t.Fatal(err)
	}
	if got := Render(n); got != `not (http.request.headers["x-api-key"] eq "k" or ip.src in {10.0.0.0/8} or ssl)` {
		t.Fatalf("Render = %q", got)
	}
	out, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != in {
		t.Fatalf("JSON round trip:\n got %s\nwant %s", out, in)
	}
	if err := json.Unmarshal([]byte(`{"field":"ssl","operator":"eq","value":5}`), &n); err == nil {
		t.Fatal("a numeric value was accepted")
	}
}

// "All incoming requests" is the empty group, and only that.
func TestTrueExpression(t *testing.T) {
	tr := True()
	if !tr.IsTrue() || Render(tr) != "true" {
		t.Fatal("True() is not the match-everything expression")
	}
	neg := Node{Combinator: "and", Not: true}
	if neg.IsTrue() {
		t.Fatal("not (true) reported as true")
	}
	r := rule("http.host", "eq", "a")
	if r.IsTrue() {
		t.Fatal("a rule reported as true")
	}
}

// The schema tables the UI loads are complete and consistent.
func TestSchemaLookups(t *testing.T) {
	if _, ok := LookupField("http.host"); !ok {
		t.Fatal("http.host missing")
	}
	if _, ok := LookupOp("strict_wildcard"); !ok {
		t.Fatal("strict_wildcard missing")
	}
	for _, f := range Fields {
		ok := false
		for _, o := range Operators {
			ok = ok || o.accepts(f.Type)
		}
		if !ok {
			t.Errorf("field %s has no usable operator", f.Name)
		}
	}
}

// The admin schema API sends operators with type names the UI matches
// against field types.
func TestOperatorSchemaJSON(t *testing.T) {
	b, _ := json.Marshal([]OpDef{Operators[0], Operators[len(Operators)-1]})
	want := `[{"name":"eq","label":"equals","list":false,"no_value":false,"types":["string","string_list","ip","int"]},` +
		`{"name":"is_false","label":"is false","negates":"is_true","list":false,"no_value":true,"types":["bool"]}]`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
}

// client.signals names come from a fixed list, and some can only fire with
// a viewer field the deployment may lack. A literal that can never match,
// whether an unknown signal, a signal without its source, or a fingerprint
// of the wrong shape, is rejected; everything a rule can really match passes.
func TestClientSignalsRejectLiteralsThatCanNeverMatch(t *testing.T) {
	const chromeJA4 = "t13d1516h2_8daaf6152771_02713d6af862"
	const ja3 = "e7d705a3286e19ea42f587b344ee6865"
	none := Env{Phase: PhaseConfig}
	all := Env{Phase: PhaseConfig, ViewerAvailable: allViewer}
	only := func(fields ...string) Env {
		return Env{Phase: PhaseConfig, ViewerAvailable: func(f string) bool { return slices.Contains(fields, f) }}
	}
	cases := []struct {
		name string
		n    Node
		env  Env
		msg  []string // empty means accepted
	}{
		{"signals that need no viewer field", listRule("client.signals", "in", "ua_tool", "ua_missing", "ua_headless", "browser_no_accept_language"), none, nil},
		{"verified crawler flag", Node{Field: "client.verified_bot", Operator: "is_false"}, only("client.verified_bot"), nil},
		{"verified crawler flag without VERIFIED_BOT_SOURCES", Node{Field: "client.verified_bot", Operator: "is_true"}, none, []string{"client.verified_bot needs VERIFIED_BOT_SOURCES"}},
		{"signal whose sources are configured", rule("client.signals", "eq", "browser_http1"), all, nil},
		{"negated signal list", listRule("client.signals", "not_in", "browser_tls_mismatch", "client_hints_mismatch"), all, nil},
		{"full JA4 fingerprint", rule("tls.client.ja4", "eq", chromeJA4), all, nil},
		{"JA4 prefix", rule("tls.client.ja4", "starts_with", "t13d"), all, nil},
		{"full JA3 fingerprint", listRule("tls.client.ja3", "in", ja3), all, nil},
		{"IP list names in lower case", listRule("client.ip_lists", "in", "aws", "firehol-abusers"), none, nil},
		{"IP list name with an uppercase letter", listRule("client.ip_lists", "in", "AWS"), none, []string{`"AWS" is not an IP list name`}},
		{"unknown signal", listRule("client.signals", "in", "ua_tool", "ua_robot"), none, []string{`unknown signal "ua_robot"`}},
		{"HTTP/1 signal without the HTTP version", rule("client.signals", "eq", "browser_http1"), only("ssl", "tls.client.ja4"), []string{`"browser_http1" can never match`, "http.request.version"}},
		// Browsers negotiate HTTP/2 only over TLS, so HTTP/1 says nothing without it.
		{"HTTP/1 signal without HTTPS", rule("client.signals", "eq", "browser_http1"), only("http.request.version", "tls.client.ja4"), []string{`"browser_http1" can never match`, "ssl"}},
		{"TLS signal without the JA4 fingerprint", rule("client.signals", "eq", "browser_tls_mismatch"), only("ssl", "http.request.version"), []string{`"browser_tls_mismatch" can never match`, "tls.client.ja4"}},
		// Browsers send Sec-Fetch-* and client hints only in secure contexts.
		{"Sec-Fetch signal without HTTPS", rule("client.signals", "eq", "browser_no_sec_fetch"), only("http.request.version"), []string{`"browser_no_sec_fetch" can never match`, "ssl"}},
		{"client hints signal without HTTPS", listRule("client.signals", "in", "chromium_no_client_hints"), none, []string{`"chromium_no_client_hints" can never match`, "ssl"}},
		{"outdated browser signal with a floor set", rule("client.signals", "eq", "browser_outdated"), Env{Phase: PhaseConfig, BrowserFloor: true}, nil},
		{"outdated browser signal without a floor", rule("client.signals", "eq", "browser_outdated"), all, []string{`"browser_outdated" can never match`, "global.browser_floor"}},
		{"substring match on signal names", rule("client.signals", "contains", "ua_"), none, []string{`operator "contains" can't be used with field "client.signals"`}},
		{"JA4 of the wrong shape", rule("tls.client.ja4", "eq", "not-a-fingerprint"), all, []string{`"not-a-fingerprint" can never match`, "JA4"}},
		{"JA4 with an uppercase hash", listRule("tls.client.ja4", "in", "t13d1516h2_8DAAF6152771_02713d6af862"), all, []string{"can never match", "JA4"}},
		{"JA3 of the wrong shape", rule("tls.client.ja3", "eq", "e7d705a3"), all, []string{`"e7d705a3" can never match`, "JA3"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			is := Issues(Check(tc.n, tc.env))
			if len(tc.msg) == 0 {
				if len(is) != 0 {
					t.Fatalf("Check(%s) = %v, want nil", Render(tc.n), is)
				}
				if _, errs := Compile(tc.n, tc.env); errs != nil {
					t.Fatalf("Compile(%s) = %v", Render(tc.n), Issues(errs))
				}
				return
			}
			for _, m := range tc.msg {
				if !strings.Contains(is.Error(), m) {
					t.Fatalf("issues %q do not mention %q", is.Error(), m)
				}
			}
		})
	}
}

func bodyJSON(key string) Node {
	return Node{Field: BodyJSONField, Key: key, Operator: "eq", Value: Value{One: "a"}}
}

// A body field key is a dotted path of at most MaxBodyPathDepth parts.
func TestCheckBodyKeys(t *testing.T) {
	env := Env{Phase: PhaseRateLimit}
	cases := []struct {
		name string
		n    Node
		msg  string
	}{
		{"nested JSON path", bodyJSON("user.role"), ""},
		{"form path at the depth limit", Node{Field: BodyFormField, Key: "a.b.c.d.e.f.g.h", Operator: "eq", Value: Value{One: "a"}}, ""},
		{"leading dot", bodyJSON(".role"), "has an empty part"},
		{"trailing dot", bodyJSON("role."), "has an empty part"},
		{"double dot", bodyJSON("user..role"), "has an empty part"},
		{"form path one part too deep", Node{Field: BodyFormField, Key: "a.b.c.d.e.f.g.h.i", Operator: "eq", Value: Value{One: "a"}}, "has 9 parts; at most 8"},
		{"form path with a bracket", Node{Field: BodyFormField, Key: "user[role]", Operator: "eq", Value: Value{One: "a"}}, `"user[role]" has a bracket`},
		{"form path with a closing bracket in a later part", Node{Field: BodyFormField, Key: "user.role]", Operator: "eq", Value: Value{One: "a"}}, `"role]" has a bracket`},
		{"form path naming an array index", Node{Field: BodyFormField, Key: "items.0", Operator: "eq", Value: Value{One: "a"}}, `"0" names an array index`},
		{"form path starting with digits is a name", Node{Field: BodyFormField, Key: "12.role", Operator: "eq", Value: Value{One: "a"}}, ""},
		{"JSON path with a bracket is a plain key", Node{Field: BodyJSONField, Key: "a[0]", Operator: "eq", Value: Value{One: "a"}}, ""},
		{"JSON path with a digit part is an object key", bodyJSON("items.0"), ""},
		{"body size takes no name", Node{Field: BodySizeField, Key: "x", Operator: "gt", Value: Value{One: "1"}}, "doesn't take a name"},
		{"body size eq a negative length", Node{Field: BodySizeField, Operator: "eq", Value: Value{One: "-1"}}, "can never match"},
		{"body size ne a negative length", Node{Field: BodySizeField, Operator: "ne", Value: Value{One: "-1"}}, "can never match"},
		{"body size in a list with a negative length", Node{Field: BodySizeField, Operator: "in", Value: Value{IsList: true, List: []string{"0", "-5"}}}, "can never match"},
		{"body size gt a negative length", Node{Field: BodySizeField, Operator: "gt", Value: Value{One: "-1"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			is := Issues(Check(tc.n, env))
			if tc.msg == "" && is != nil || !strings.Contains(is.Error(), tc.msg) {
				t.Fatalf("issues %q, want %q", is.Error(), tc.msg)
			}
		})
	}
}

func TestCheckBodyState(t *testing.T) {
	env := Env{Phase: PhaseConfig}
	for _, s := range BodyStates {
		if is := Check(rule(BodyStateField, "eq", s), env); is != nil {
			t.Errorf("state %q refused: %v", s, Issues(is))
		}
	}
	is := Issues(Check(listRule(BodyStateField, "in", "ok", "huge"), env))
	if !strings.Contains(is.Error(), `unknown body state "huge"; use ok, absent`) {
		t.Fatalf("issues %q", is.Error())
	}
}

// Header rules run while the body streams upstream, so they can't read it.
func TestBodyFieldsByPhase(t *testing.T) {
	for _, tc := range []struct {
		phase Phase
		ok    bool
	}{{PhaseConfig, true}, {PhaseRateLimit, true}, {PhaseRequestHeaders, false}} {
		t.Run(string(tc.phase), func(t *testing.T) {
			is := Check(rule(BodyStateField, "eq", "ok"), Env{Phase: tc.phase})
			if tc.ok && is != nil || !tc.ok && !strings.Contains(Issues(is).Error(), "not available in the request_headers phase") {
				t.Fatalf("issues %v", Issues(is))
			}
		})
	}
}

// Each body condition counts toward the limit like any other.
func TestBodyConditionsCountTowardLimit(t *testing.T) {
	body := func(n int) Node {
		out := make([]Node, n)
		for i := range out {
			out[i] = bodyJSON("a")
		}
		return and(out...)
	}
	env := Env{Phase: PhaseRateLimit}
	if is := Check(body(MaxConditions), env); is != nil {
		t.Fatalf("32 body conditions refused: %v", Issues(is))
	}
	if is := Issues(Check(body(MaxConditions+1), env)); !strings.Contains(is.Error(), "33 conditions; at most 32") {
		t.Fatalf("issues %q", is.Error())
	}
}
