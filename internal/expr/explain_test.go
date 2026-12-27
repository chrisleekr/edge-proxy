package expr

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func allReadable(*Condition) bool { return true }

func noBody(c *Condition) bool { return c.Field.Source != SourceBody }

// said writes each deciding condition as its text and what it said.
func said(ds []Decided) string {
	words := map[Truth]string{No: "no", Yes: "yes", Unknown: "unknown"}
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = strings.TrimSpace(Render(d.Node)) + " " + words[d.Truth]
	}
	return strings.Join(out, "; ")
}

// A person asks why a request matched a rule or didn't. The body is gone by
// then, so a condition on it can't be answered.
func TestExplainNamesTheConditionsThatDecided(t *testing.T) {
	req := &fakeReq{str: map[string]string{"http.host": "shop.example.com", "http.request.uri.path": "/search", "http.request.method": "GET"}}
	for _, tc := range []struct {
		name, src string
		want      Truth
		why       string
	}{
		{"every condition of an and that holds", `http.host eq "shop.example.com" and http.request.uri.path eq "/search"`, Yes, `http.host eq "shop.example.com" yes; http.request.uri.path eq "/search" yes`},
		{"the first condition of an and that failed", `http.host eq "shop.example.com" and http.request.uri.path eq "/a" and http.request.method eq "POST"`, No, `http.request.uri.path eq "/a" no`},
		{"the first condition of an or that holds", `http.request.uri.path eq "/a" or http.request.uri.path eq "/search" or http.request.method eq "GET"`, Yes, `http.request.uri.path eq "/search" yes`},
		{"every condition of an or that failed", `http.request.uri.path eq "/a" or http.request.uri.path eq "/b"`, No, `http.request.uri.path eq "/a" no; http.request.uri.path eq "/b" no`},
		{"a negated group is decided by what holds inside it", `not (http.request.uri.path eq "/search" or http.request.method eq "POST")`, No, `http.request.uri.path eq "/search" yes`},
		{"a condition on the body can't be read", `http.host eq "shop.example.com" and http.request.body.decoded contains "x"`, Unknown, `http.request.body.decoded contains "x" unknown`},
		{"not of what can't be read can't be told either", `not (http.request.body.decoded contains "x")`, Unknown, `http.request.body.decoded contains "x" unknown`},
		{"another condition decides an and without the body", `http.request.body.decoded contains "x" and http.request.method eq "POST"`, No, `http.request.method eq "POST" no`},
		{"another condition decides an or without the body", `http.request.body.decoded contains "x" or http.request.method eq "GET"`, Yes, `http.request.method eq "GET" yes`},
		{"a rule for every request", `true`, Yes, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := Parse(tc.src)
			if err != nil {
				t.Fatal(err)
			}
			x := NewExplainer(n, nil)
			got, why := x.Explain(req, noBody)
			if got != tc.want || said(why) != tc.why {
				t.Fatalf("got %d %q, want %d %q", got, said(why), tc.want, tc.why)
			}
			if x.Eval(req, noBody) != got {
				t.Fatal("Eval disagrees with Explain")
			}
		})
	}
}

// The matched part is what a person sees highlighted in the request.
func TestFindMarksWhatMatched(t *testing.T) {
	lists := map[string]ValueList{
		"attack-query": {Field: QueryDecodedField, Values: []string{"*union*select*", "q=*select*", "*waitfor delay*"}},
		"eu":           {Field: "ip.src.country", Values: []string{"DE", "FR"}},
	}
	req := &fakeReq{
		str: map[string]string{
			QueryDecodedField: "q=1; WAITFOR DELAY '0:0:5'", "http.request.uri.path": "/wp-admin/setup.php", "ip.src.country": "FR",
			"http.request.version": "2.0",
		},
		lists: map[string][]string{"http.request.headers|X-Tool": {"fine", "sqlmap/1.7"}},
		ip:    netip.MustParseAddr("192.0.2.7"),
		ints:  map[string]int64{"ip.src.asnum": 64500},
		bools: map[string]bool{"ssl": true},
	}
	list := func(field, op, name string) Node { return valueListRule(field, op, name) }
	for _, tc := range []struct {
		name string
		n    Node
		// want is the value with the marked part in brackets, then the pattern.
		want, pattern string
	}{
		{"the list entry that matched, whatever its case", list(QueryDecodedField, "wildcard", "attack-query"), "q=1; [WAITFOR DELAY] '0:0:5'", "*waitfor delay*"},
		{"a negated condition shows what it found", list(QueryDecodedField, "not_contains", "attack-query"), "", ""},
		{"from the first literal piece to the last", rule("http.request.uri.path", "strict_wildcard", "*admin*.php"), "/wp-[admin/setup.php]", "*admin*.php"},
		{"a wildcard from the start", rule("http.request.uri.path", "wildcard", "/wp-*"), "[/wp-]admin/setup.php", "/wp-*"},
		{"a wildcard to the end only", rule("http.request.uri.path", "wildcard", "*.php"), "/wp-admin/setup[.php]", "*.php"},
		{"a wildcard without a star", rule("http.request.uri.path", "wildcard", "/WP-admin/setup.php"), "[/wp-admin/setup.php]", "/WP-admin/setup.php"},
		{"a wildcard that is only a star", rule("http.request.uri.path", "wildcard", "*"), "[/wp-admin/setup.php]", "*"},
		{"contains", rule("http.request.uri.path", "contains", "admin"), "/wp-[admin]/setup.php", "admin"},
		{"does not contain, when it does", rule("http.request.uri.path", "not_contains", "admin"), "/wp-[admin]/setup.php", "admin"},
		{"starts with", rule("http.request.uri.path", "starts_with", "/wp"), "[/wp]-admin/setup.php", "/wp"},
		{"ends with", rule("http.request.uri.path", "ends_with", ".php"), "/wp-admin/setup[.php]", ".php"},
		{"a regular expression marks the whole value", rule("http.request.uri.path", "matches", `setup\.php$`), "[/wp-admin/setup.php]", `setup\.php$`},
		{"equals", rule("http.request.uri.path", "eq", "/wp-admin/setup.php"), "[/wp-admin/setup.php]", ""},
		{"a version written as the browser does", rule("http.request.version", "eq", "HTTP/2"), "[2.0]", ""},
		{"a value in a list", list("ip.src.country", "in", "eu"), "[FR]", ""},
		{"not in a list, when it is", list("ip.src.country", "not_in", "eu"), "[FR]", ""},
		{"not in the list", listRule("ip.src.country", "in", "AU"), "", ""},
		{"the header value that matched, of two", Node{Field: "http.request.headers", Key: "x-tool", Operator: "contains", Value: Value{One: "sqlmap"}}, "[sqlmap]/1.7", "sqlmap"},
		{"an address in a range", listRule("ip.src", "in", "192.0.2.0/24"), "[192.0.2.7]", ""},
		{"an address outside it", listRule("ip.src", "in", "198.51.100.0/24"), "", ""},
		{"a number", rule("ip.src.asnum", "ge", "64000"), "[64500]", ""},
		{"a yes or no field has no text", rule("ssl", "is_true", ""), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, is := Compile(tc.n, Env{Phase: PhaseConfig, ViewerAvailable: allViewer, AllowRegex: true, Lists: lists}); is != nil {
				t.Fatal(Issues(is))
			}
			got, ok := NewExplainer(tc.n, lists).Conditions()[0].Find(req)
			if ok != (tc.want != "") {
				t.Fatalf("found %v %+v", ok, got)
			}
			if !ok {
				return
			}
			if s := got.Value[:got.From] + "[" + got.Value[got.From:got.To] + "]" + got.Value[got.To:]; s != tc.want || got.Pattern != tc.pattern {
				t.Fatalf("got %s by %q, want %s by %q", s, got.Pattern, tc.want, tc.pattern)
			}
		})
	}
}

// Whatever rule a person saves, the capture says what the compiled rule does:
// the same answer when everything can be read, and an answer that holds for any
// body when the body can't. A mark exists exactly when the comparison is met.
func FuzzExplainAgreesWithMatcher(f *testing.F) {
	for _, s := range []string{
		`{"combinator":"and","rules":[]}`,
		`{"combinator":"or","not":true,"rules":[{"field":"http.request.headers","key":"X-A","operator":"eq","value":"k"},{"field":"ip.src","operator":"in","value":["10.0.0.0/8"]}]}`,
		`{"combinator":"and","rules":[{"field":"http.request.uri.path","operator":"wildcard","value":"/A/*b*"},{"combinator":"or","not":true,"rules":[{"field":"http.request.body.decoded","operator":"contains","value":"A"},{"field":"ssl","operator":"is_true"}]}]}`,
		`{"combinator":"or","rules":[{"field":"http.request.body.size","operator":"gt","value":"3"},{"field":"http.user_agent","operator":"wildcard","value":"*b"},{"field":"http.user_agent","operator":"wildcard","value":"/a*"}]}`,
		`{"combinator":"or","not":true,"rules":[{"field":"ip.src.country","operator":"not_in","value":{"list":"eu"}},{"field":"http.request.uri.path","operator":"ends_with","value":{"list":"paths"}}]}`,
		`{"field":"http.request.version","operator":"in","value":["HTTP/2","HTTP/1.1"]}`,
	} {
		f.Add([]byte(s), "/A/b", "other", "10.1.2.3")
	}
	env := Env{Phase: PhaseRateLimit, ViewerAvailable: allViewer, AllowRegex: true, Lists: testLists}
	f.Fuzz(func(t *testing.T, data []byte, val, body, ip string) {
		var n Node
		if json.Unmarshal(data, &n) != nil {
			return
		}
		m, is := Compile(n, env)
		if is != nil {
			return
		}
		addr, _ := netip.ParseAddr(ip)
		req := anyReq(val, addr)
		x := NewExplainer(n, testLists)
		for _, c := range x.Conditions() {
			if c.Field.Type == TypeStringList {
				key := c.Node.Key
				if c.Field.LowerKey {
					key = "X-A" // the one header the seeds name
				}
				req.lists[c.Field.Name+"|"+key] = []string{"first", val}
			}
		}
		if got, want := x.Eval(req, allReadable), truth(m(req)); got != want {
			t.Fatalf("%s on %q: explained %d, compiled %d", Render(n), val, got, want)
		}
		for _, c := range x.Conditions() {
			op, _ := LookupOp(c.Node.Operator)
			positive := c.match(req) != (op.Negates != "")
			got, ok := c.Find(req)
			if ok != (positive && c.Field.Type != TypeBool) {
				t.Fatalf("%s on %q: marked %v, met %v", Render(c.Node), val, ok, positive)
			}
			if ok && (got.From < 0 || got.From > got.To || got.To > len(got.Value)) {
				t.Fatalf("%s on %q: mark %d to %d of %d bytes", Render(c.Node), val, got.From, got.To, len(got.Value))
			}
		}
		without, why := x.Explain(req, noBody)
		if without == Unknown {
			if len(why) == 0 {
				t.Fatalf("%s: can't tell, without saying why", Render(n))
			}
			return
		}
		for _, f := range Fields {
			if f.Source == SourceBody {
				req.str[f.Name], req.ints[f.Name] = body, int64(len(body))
				for k := range req.lists {
					if strings.HasPrefix(k, f.Name+"|") {
						req.lists[k] = []string{body}
					}
				}
			}
		}
		if truth(m(req)) != without {
			t.Fatalf("%s: explained %d without the body, but a body changes it", Render(n), without)
		}
	})
}

// The mark finder agrees with the request-path matcher, and what it marks
// starts and ends with the pattern's literal pieces.
func FuzzWildcardMark(f *testing.F) {
	f.Add("/api/*/users/*", "/api/v1/users/42", false)
	f.Add("*waitfor delay*", "q=1 WAITFOR DELAY '0:0:5'", true)
	f.Add("*ab*ab", "abab", false)
	f.Add("*", "", true)
	f.Add("a*a", "a", false)
	f.Add("a*b", "b", false)
	f.Fuzz(func(t *testing.T, pattern, s string, fold bool) {
		w, err := compileWildcard(pattern, fold)
		if err != nil {
			return
		}
		from, to, ok := w.mark(s)
		if ok != w.match(s) {
			t.Fatalf("mark %q on %q = %v, match says %v", pattern, s, ok, !ok)
		}
		if !ok {
			return
		}
		marked := s[from:to]
		if fold {
			marked = asciiLower(marked)
		}
		var pieces []string
		for _, seg := range w.segs {
			if len(seg) > 0 {
				pieces = append(pieces, string(seg))
			}
		}
		if len(pieces) == 0 {
			if from != 0 || to != len(s) {
				t.Fatalf("%q marks %q of %q", pattern, marked, s)
			}
			return
		}
		if !strings.HasPrefix(marked, pieces[0]) || !strings.HasSuffix(marked, pieces[len(pieces)-1]) {
			t.Fatalf("%q marks %q of %q", pattern, marked, s)
		}
	})
}
