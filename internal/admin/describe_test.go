package admin

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// A field, operator, signal or setting without words would leave a rule
// undescribed, so adding one has to come with its words.
func TestDescribeWordsEverything(t *testing.T) {
	seen := map[string]string{}
	for _, f := range expr.Fields {
		for _, op := range expr.Operators {
			if !slices.Contains(op.Types, f.Type) || (f.Exact && !slices.Contains([]string{"eq", "ne", "in", "not_in"}, op.Name)) {
				continue
			}
			n := expr.Node{Field: f.Name, Operator: op.Name}
			if f.Keyed {
				n.Key = "k"
			}
			v := "7"
			if f.Name == expr.SignalsField {
				v = "ua_tool"
			}
			if strings.Contains(op.Name, "wildcard") {
				v = "7*" // without a star it is the text itself, as eq is
			}
			n.Value = expr.Value{One: v}
			if op.List {
				n.Value = expr.Value{List: []string{v, v}, IsList: true}
			}
			nodes := []expr.Node{n}
			if slices.Contains(expr.ListOps(f), op.Name) {
				n.Value = expr.Value{ListName: "names"}
				nodes = append(nodes, n)
			}
			for _, n := range nodes {
				c, ok := describeLeaf(n, map[string]expr.ValueList{"names": {Values: []string{"a", "b"}}})
				name := fmt.Sprintf("%s %s %+v", f.Name, op.Name, n.Value)
				if !ok || c.Text == "" || strings.Contains(c.Text, "  ") {
					t.Errorf("%s has no words: %+v", name, c)
				}
				key := fmt.Sprintf("%+v", c)
				if was, dup := seen[key]; dup && !strings.Contains(name, " eq ") && !strings.Contains(name, " ne ") {
					t.Errorf("%s reads the same as %s: %s", name, was, c.Text)
				}
				seen[key] = name
			}
		}
	}
	for _, s := range expr.Signals {
		if signalText[s.Name] == "" {
			t.Errorf("signal %s has no words", s.Name)
		}
	}
	for _, k := range snapshot.KeyKinds {
		if k != "constant" && keyText[k] == "" {
			t.Errorf("key %s has no words", k)
		}
	}
	for _, k := range snapshot.DistinctOfKinds {
		if partsText[k] == "" {
			t.Errorf("distinct_of %s has no words", k)
		}
	}
	for _, p := range snapshot.PlaceholderNames {
		if placeholderText[p] == "" {
			t.Errorf("placeholder %s has no words", p)
		}
	}
}

// parsed is text as a rule's stored condition.
func parsed(t *testing.T, text string) expr.Node {
	t.Helper()
	n, err := expr.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// attackList has the shape of a list a person keeps of attack patterns.
var attackList = func() map[string]expr.ValueList {
	vals := make([]string, 22)
	for i := range vals {
		vals[i] = fmt.Sprintf("*attack-%d*", i)
	}
	return map[string]expr.ValueList{"attack-query": {Field: expr.QueryDecodedField, Values: vals}, "one-agent": {Field: "http.user_agent", Values: []string{"sqlmap"}}}
}()

func TestDescribeAccessRule(t *testing.T) {
	block, log := new("block"), new("log")
	hour, month := snapshot.Duration(time.Hour), snapshot.Duration(30*24*time.Hour)
	for name, tc := range map[string]struct {
		when     string
		hosts    []string
		settings snapshot.Settings
		kill     snapshot.KillSwitch
		want     string
	}{
		"a decoded query against a list of 22 patterns": {
			when: `http.request.uri.query.decoded wildcard $attack-query`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when the text after ? in its address fits one of the 22 patterns in the list “attack-query”.",
		},
		"a list with one value": {
			when: `http.user_agent contains $one-agent`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when the browser or tool it says it is (User-Agent) contains the only value in the list “one-agent”.",
		},
		"none of a list also matches a request without the field": {
			when: `not http.user_agent contains $one-agent`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when the browser or tool it says it is (User-Agent) does not contain the only value in the list “one-agent” (or it names none).",
		},
		"a long ban is in days": {
			when: `http.request.uri.path eq "/.env"`, settings: snapshot.Settings{Block: block, Ban: &month},
			want: "Refuses a request when its path is “/.env”. It also bans the client address for 30 days.",
		},
		"a ban follows the block": {
			when: `http.request.uri.path eq "/.env"`, settings: snapshot.Settings{Block: block, Ban: &hour},
			want: "Refuses a request when its path is “/.env”. It also bans the client address for 1 hour.",
		},
		"a log only rule refuses nothing": {
			when: `http.request.uri.path eq "/.env"`, settings: snapshot.Settings{Block: log},
			want: "Only records a request when its path is “/.env”. It refuses nothing.",
		},
		"a log only rule that also limits the body does not claim to refuse nothing": {
			when: `http.request.uri.path eq "/up"`, settings: snapshot.Settings{Block: log, BodyLimit: new(int64(1 << 20))},
			want: "Only records a request when its path is “/up”. It also changes what is listed under What happens then.",
		},
		"the kill switch stops a block": {
			when: `true`, settings: snapshot.Settings{Block: block}, kill: snapshot.KillSwitch{Block: true},
			want: "Would refuse every request. The kill switch for blocks is on, so it is only recorded.",
		},
		"the rate limit kill switch leaves a block alone": {
			when: `true`, settings: snapshot.Settings{Block: block}, kill: snapshot.KillSwitch{RateLimit: true, Auth: true},
			want: "Refuses every request.",
		},
		"the kill switch stops a token check": {
			when: `starts_with(http.request.uri.path, "/api/")`, settings: snapshot.Settings{Auth: &snapshot.AuthSetting{Mode: "required"}}, kill: snapshot.KillSwitch{Auth: true},
			want: "Would refuse a request without a valid sign-in token when its path starts with “/api/”. The kill switch for tokens is on, so no token is checked.",
		},
		"only on some hosts": {
			when: `http.request.method eq "PUT"`, hosts: []string{"a.example.com", "b.example.com"}, settings: snapshot.Settings{Block: block},
			want: "On a.example.com, b.example.com: Refuses a request when its method is “PUT”.",
		},
		"an always allow names every protection it skips": {
			when: `client.ip_lists in {"monitors"} and http.request.uri.path eq "/health"`, settings: snapshot.Settings{Allow: true},
			want: "Lets a request skip every block, ban, rate limit and token requirement when the client is on the IP list “monitors”, and its path is “/health”. A token it sends is still checked if another rule checks tokens.",
		},
		"an always allow that needs a token itself still checks one": {
			when: `http.request.uri.path eq "/health"`, settings: snapshot.Settings{Allow: true, Auth: &snapshot.AuthSetting{Mode: "optional"}},
			want: "Lets a request skip every block, ban, rate limit and token requirement when its path is “/health”. A token it sends is still checked. It also changes what is listed under What happens then.",
		},
		"the kill switch for tokens leaves an always allow checking none": {
			when: `http.request.uri.path eq "/health"`, settings: snapshot.Settings{Allow: true}, kill: snapshot.KillSwitch{Auth: true},
			want: "Lets a request skip every block, ban, rate limit and token requirement when its path is “/health”. The kill switch for tokens is on, so no token is checked.",
		},
		"a missing User-Agent is empty text, so it is not among the others": {
			when: `http.user_agent ne ""`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when the browser or tool it says it is (User-Agent) is not empty text.",
		},
		"a missing User-Agent is in a list that holds empty text": {
			when: `not http.user_agent in {"" "curl"}`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when the browser or tool it says it is (User-Agent) is none of “”, “curl”.",
		},
		"either of two paths is one comparison": {
			when: `(http.request.uri.path eq "/login" or http.request.uri.path eq "/login/") and http.request.method eq "POST"`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when its path is one of “/login”, “/login/”, and its method is “POST”.",
		},
		"a pattern without a star is the text in any letter case": {
			when: `http.request.uri.path wildcard "/login"`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when its path is “/login”, in capital or small letters.",
		},
		"different comparisons of one field joined by or": {
			when: `http.request.uri.path eq "/a" or starts_with(http.request.uri.path, "/a/")`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when its path is “/a”, or its path starts with “/a/”.",
		},
		"or across fields is left to the list": {
			when: `http.request.uri.path eq "/a" or http.request.method eq "PUT"`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when it meets the conditions below.",
		},
		"or across two headers is left to the list": {
			when: `http.request.headers["a"] eq "1" or http.request.headers["b"] contains "1"`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when it meets the conditions below.",
		},
		"a negated group is left to the list": {
			when: `not (http.request.uri.path eq "/a" and http.request.method eq "PUT")`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when it meets the conditions below.",
		},
		"four conditions are left to the list": {
			when: `http.request.uri.path eq "/a" and http.request.method eq "PUT" and http.host eq "x.example.com" and ip.src eq 192.0.2.1`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when it meets the conditions below.",
		},
		"a header that is not there also differs from the value": {
			when: `http.request.headers["x-key"] ne "1"`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when it has no header “x-key” that is “1”.",
		},
		"an unknown country is not in the list either": {
			when: `not ip.src.country in {"AU" "NZ"}`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when the client's country is none of “AU”, “NZ” (or it is unknown).",
		},
		"three client signals": {
			when: `client.signals in {"ua_missing" "ua_tool" "ua_headless"}`, settings: snapshot.Settings{Block: block},
			want: "Refuses a request when it names no browser or tool, or it names a scripting tool or scanner, such as curl, or it names a browser run by a script.",
		},
		"a negated empty condition": {
			when: `not true`, settings: snapshot.Settings{Block: block},
			want: "Does nothing: its condition matches no request.",
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := describe(&snapshot.Config{KillSwitch: tc.kill, Global: snapshot.Global{Lists: attackList},
				ConfigRules: []snapshot.ConfigRule{{ID: "r", Hosts: tc.hosts, Expression: parsed(t, tc.when), Settings: tc.settings}}})
			if d.Sentence != tc.want {
				t.Errorf("got  %s\nwant %s", d.Sentence, tc.want)
			}
			if below := strings.Contains(d.Sentence, "conditions below"); below && (d.InSentence || d.Conditions == nil) {
				t.Errorf("the sentence points to a list that is not there: %+v", d)
			}
		})
	}
}

func TestDescribeRateLimit(t *testing.T) {
	minute := snapshot.Duration(time.Minute)
	base := snapshot.RateLimitRule{ID: "r", Algorithm: "sliding_window", Limit: 10, Period: minute, Key: []string{"ip"}, Action: "block"}
	for name, tc := range map[string]struct {
		edit func(*snapshot.RateLimitRule)
		kill bool
		want string
	}{
		"a window":       {edit: func(*snapshot.RateLimitRule) {}, want: "Counts every request. Each client address may send up to 10 of these every minute. Over that, they are refused."},
		"a log only one": {edit: func(r *snapshot.RateLimitRule) { r.Action = "log" }, want: "Counts every request. Each client address may send up to 10 of these every minute. Over that, they are only recorded. It refuses nothing."},
		"one under the kill switch": {edit: func(*snapshot.RateLimitRule) {}, kill: true,
			want: "Counts every request. Each client address may send up to 10 of these every minute. Over that, they would be refused. The kill switch for rate limits is on, so they are only recorded."},
		"a period of more than one unit": {edit: func(r *snapshot.RateLimitRule) { r.Period = snapshot.Duration(90 * time.Second) },
			want: "Counts every request. Each client address may send up to 10 of these every 1 minute 30 seconds. Over that, they are refused."},
		"a bucket with a penalty": {edit: func(r *snapshot.RateLimitRule) {
			r.Algorithm, r.Burst, r.Penalty = "token_bucket", 5, snapshot.Duration(90*time.Second)
		}, want: "Counts every request. Each client address may send up to 10 of these every minute on average, and at most 5 at once. Over that, they are refused for 1 minute 30 seconds."},
		"one shared count": {edit: func(r *snapshot.RateLimitRule) { r.Key = []string{"constant"}; r.Limit = 12000 }, want: "Counts every request. All clients together may send up to 12,000 of these every minute. Over that, they are refused."},
		"different values": {edit: func(r *snapshot.RateLimitRule) { r.Algorithm, r.DistinctOf = "distinct", "query:code" },
			want: "Counts every request. Each client address may use up to 10 different values of the query parameter “code” every minute. Over that, these requests are refused. A matching request with no value of the query parameter “code” is not counted."},
		"different values, refusing a request without its key": {edit: func(r *snapshot.RateLimitRule) {
			r.Algorithm, r.DistinctOf, r.Key, r.OnMissingKey = "distinct", "asnum", []string{"jwt_claim:sub"}, "reject"
		},
			want: "Counts every request. Each sign-in token value “sub” may use up to 10 different networks (AS numbers) every minute. Over that, these requests are refused. A matching request with no network (AS number) is not counted. Any other with no sign-in token value “sub” is refused."},
		"different values, counting by address without its key": {edit: func(r *snapshot.RateLimitRule) {
			r.Algorithm, r.DistinctOf, r.Key, r.OnMissingKey = "distinct", "path", []string{"jwt_claim:sub"}, "fallback_ip"
		},
			want: "Counts every request. Each sign-in token value “sub” may use up to 10 different paths every minute. Over that, these requests are refused. A matching request with no sign-in token value “sub” is counted by client address."},
		"the app's answers": {edit: func(r *snapshot.RateLimitRule) {
			r.CountStatuses = []string{"401", "403"}
			r.Key, r.OnMissingKey = []string{"ip", "header:x-app"}, "fallback_ip"
		},
			want: "Counts the app's answers to every request. Each combination of client address and value of the header “x-app” may get up to 10 answers with status 401, 403 every minute. Over that, later requests are refused. A matching request that lacks part of the combination is counted by client address."},
		"one that refuses a request without its key": {edit: func(r *snapshot.RateLimitRule) { r.Key, r.OnMissingKey = []string{"jwt_claim:sub"}, "reject" },
			want: "Counts every request. Each sign-in token value “sub” may send up to 10 of these every minute. Over that, they are refused. A matching request with no sign-in token value “sub” is refused."},
		"a log only one never refuses for a missing key": {edit: func(r *snapshot.RateLimitRule) {
			r.Key, r.OnMissingKey, r.Action = []string{"jwt_claim:sub"}, "reject", "log"
		},
			want: "Counts every request. Each sign-in token value “sub” may send up to 10 of these every minute. Over that, they are only recorded. It refuses nothing. A matching request with no sign-in token value “sub” is not counted."},
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			tc.edit(&r)
			d := describe(&snapshot.Config{KillSwitch: snapshot.KillSwitch{RateLimit: tc.kill}, RateLimitRules: []snapshot.RateLimitRule{r}})
			if d.Sentence != tc.want {
				t.Errorf("got  %s\nwant %s", d.Sentence, tc.want)
			}
		})
	}
}

// Every rule in the use docs reads as written in testdata, so a change of
// wording is reviewed as text. UPDATE_SENTENCES=1 rewrites the file.
func TestDescribeCookbook(t *testing.T) {
	var out strings.Builder
	seen := map[string]bool{}
	add := func(id string, c snapshot.Config) {
		if seen[id] {
			return
		}
		seen[id] = true
		d := describe(&c)
		fmt.Fprintf(&out, "%s: %s\n", id, d.Sentence)
		var lines func(c condition, in string)
		lines = func(c condition, in string) {
			fmt.Fprintf(&out, "%s- %s\n", in, c.Text)
			for _, r := range c.Rules {
				lines(r, in+"  ")
			}
		}
		if d.Conditions != nil && !d.InSentence {
			lines(*d.Conditions, "  ")
		}
	}
	err := filepath.WalkDir("../../docs/use", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		recipes, _, _ := parseRecipes(t, string(b))
		for _, r := range recipes {
			if len(r.rules) == 0 {
				continue
			}
			c := r.build(t)
			for _, x := range c.ConfigRules {
				add(x.ID, snapshot.Config{Global: c.Global, ConfigRules: []snapshot.ConfigRule{x}})
			}
			for _, x := range c.RateLimitRules {
				add(x.ID, snapshot.Config{Global: c.Global, RateLimitRules: []snapshot.RateLimitRule{x}})
			}
			for _, x := range c.RequestHeaderRules {
				add(x.ID, snapshot.Config{Global: c.Global, RequestHeaderRules: []snapshot.HeaderRule{x}})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const file = "testdata/rule-sentences.txt"
	if os.Getenv("UPDATE_SENTENCES") != "" {
		if err := os.WriteFile(file, []byte(out.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != string(want) {
		t.Errorf("the sentences changed; run with UPDATE_SENTENCES=1 and review the difference in %s\n%s", file, out.String())
	}
}

// The notes beside a list's entries say how they are compared, so * and
// capital letters are never left to guess.
func TestDescribeSaysHowEntriesAreCompared(t *testing.T) {
	for name, tc := range map[string]struct {
		when   string
		values []string
		notes  []string
	}{
		"a wildcard on the decoded query": {`http.request.uri.query.decoded wildcard $l`, []string{"*union*select*"},
			[]string{"* stands for any text.", "Capital and small letters count as the same.", "Compared after decoding, so %27 counts as '."}},
		"a strict wildcard with an escaped star": {`http.request.uri.path strict wildcard $l`, []string{`/a\**`},
			[]string{`* stands for any text, and \* for the character *.`, "Capital and small letters count as different."}},
		"plain text": {`http.user_agent contains $l`, []string{"curl/"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			n := mustParse(tc.when)
			c := testConfig()
			c.Global.Lists = map[string]expr.ValueList{"l": {Field: n.Field, Values: tc.values}}
			c.RateLimitRules, c.ConfigRules = nil, []snapshot.ConfigRule{{ID: "r", Expression: n, Settings: snapshot.Settings{Block: new("block")}}}
			d := describe(c)
			if d.Conditions == nil || !slices.Equal(d.Conditions.Notes, tc.notes) {
				t.Fatalf("%+v", d.Conditions)
			}
		})
	}
}
