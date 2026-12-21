package edge

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

const (
	jsonBody = "application/json"
	formBody = "application/x-www-form-urlencoded"
	// Two networks: one the attacker rents addresses on, one the account's
	// owner signs in from.
	hostingASN = "64500"
	homeASN    = "64501"
)

// signInRule limits sign-ins by key.
func signInRule(id string, limit int64, key ...string) snapshot.RateLimitRule {
	return rlRule(uniq(id), `http.request.uri.path eq "/login"`, "sliding_window", limit, key...)
}

// signInConfig runs rules after a site-wide rule per client IP, which a key
// with neither ip nor jwt_claim needs. No test sends enough to reach it.
func signInConfig(version int64, rules ...snapshot.RateLimitRule) *snapshot.Config {
	c := testConfig(version)
	c.RateLimitRules = append([]snapshot.RateLimitRule{rlRule(uniq("per-ip"), "true", "sliding_window", 1000, "ip")}, rules...)
	return c
}

// signIn posts body to /login from ip on network asn and returns the status.
func (h *harness) signIn(ip, asn, contentType, body string) int {
	h.t.Helper()
	resp := h.do("POST", "/login", strings.NewReader(body), "CloudFront-Viewer-Address", ip+":40000", "CloudFront-Viewer-ASN", asn, "Content-Type", contentType)
	resp.Body.Close()
	return resp.StatusCode
}

// addr is the attacker's i-th address.
func addr(i int) string { return fmt.Sprintf("203.0.113.%d", i) }

// Guesses on one account are counted together however the attacker spreads
// them over client IPs and edges; other accounts keep signing in.
func TestBodyKeyLimitsOneAccountAcrossIPsAndEdges(t *testing.T) {
	a, b := valkeyHarness(t, nil), valkeyHarness(t, nil)
	for i, tc := range []struct{ name, key, contentType, victim, other string }{
		{"JSON field", "body_json:username", jsonBody, `{"username":"victim","password":"guess"}`, `{"username":"other","password":"guess"}`},
		{"nested JSON field", "body_json:user.email", jsonBody, `{"user":{"email":"victim@example.com"}}`, `{"user":{"email":"other@example.com"}}`},
		{"form field", "body_form:username", formBody, "username=victim&password=guess", "username=other&password=guess"},
		{"nested form field", "body_form:user.email", formBody, "user[email]=victim@example.com", "user[email]=other@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.t, b.t = t, t
			c := signInConfig(int64(i+1), signInRule("account", 3, tc.key))
			a.load(envelope(c))
			b.load(envelope(c))
			var got []int
			for n, h := range []*harness{a, b, a, b, a} {
				got = append(got, h.signIn(addr(n+1), hostingASN, tc.contentType, tc.victim))
			}
			if !eqInts(got, 200, 200, 200, 429, 429) {
				t.Fatalf("guesses on one account: %v", got)
			}
			got = []int{a.signIn(addr(1), hostingASN, tc.contentType, tc.other), b.signIn(addr(1), hostingASN, tc.contentType, tc.other)}
			if !eqInts(got, 200, 200) {
				t.Fatalf("another account: %v", got)
			}
		})
	}
}

// An attacker who uses up an account's count on one network leaves the
// account's owner, on another network, able to sign in.
func TestBodyKeyPerNetworkKeepsTheOwnerServed(t *testing.T) {
	h := valkeyHarness(t, nil)
	h.load(envelope(signInConfig(1, signInRule("account-network", 2, "body_json:username", "asnum"))))
	const victim = `{"username":"victim"}`
	var got []int
	for n := range 4 {
		got = append(got, h.signIn(addr(n+1), hostingASN, jsonBody, victim))
	}
	if !eqInts(got, 200, 200, 429, 429) {
		t.Fatalf("guesses from the hosting network: %v", got)
	}
	if got := h.signIn("198.51.100.7", homeASN, jsonBody, victim); got != 200 {
		t.Fatalf("the owner on another network got %d", got)
	}
	if got := h.signIn(addr(1), hostingASN, jsonBody, `{"username":"other"}`); got != 200 {
		t.Fatalf("another account on the hosting network got %d", got)
	}
}

// The count follows the value the app would read, so rewriting a body can't buy
// a fresh count. Each case sends first, then second from another client IP,
// against a limit of 1: 429 means one count, 200 two, 400 no single value.
func TestBodyKeyCountsTheValueTheAppReads(t *testing.T) {
	const shared, separate, missing = 429, 200, 400
	h := valkeyHarness(t, nil)
	for i, tc := range []struct {
		name, key, first, second string
		want                     int
	}{
		{"a repeated JSON key counts as its last value", "body_json:username", `{"username":"victim"}`, `{"username":"random","username":"victim"}`, shared},
		{"a repeated JSON key doesn't count as its first value", "body_json:username", `{"username":"victim"}`, `{"username":"victim","username":"random"}`, separate},
		{"a repeated JSON parent counts as its last value", "body_json:user.email", `{"user":{"email":"victim"}}`, `{"user":{"email":"random"},"user":{"email":"victim"}}`, shared},
		{"a repeated JSON parent without the field has no value", "body_json:user.email", `{"user":{"email":"victim"}}`, `{"user":{"email":"victim"},"user":{"name":"x"}}`, missing},
		{"a JSON escape is the character it names", "body_json:username", `{"username":"victim"}`, `{"usern\u0061me":"v\u0069ctim"}`, shared},
		{"a JSON array has no single value", "body_json:username", `{"username":"victim"}`, `{"username":["victim","random"]}`, missing},
		{"a JSON array of one has no single value", "body_json:username", `{"username":"victim"}`, `{"username":["victim"]}`, missing},
		{"different names are different accounts", "body_json:username", `{"username":"victim"}`, `{"username":"victim2"}`, separate},
		{"an empty name is a value", "body_json:username", `{"username":""}`, `{"username":"  "}`, shared},

		{"letter case is ignored", "body_json:username", `{"username":"test@example.com"}`, `{"username":"Test@Example.COM"}`, shared},
		{"spaces around the value are ignored", "body_json:username", `{"username":"test@example.com"}`, `{"username":" test@example.com\t\n"}`, shared},
		{"a no-break space around the value is ignored", "body_json:username", `{"username":"test@example.com"}`, `{"username":"\u00a0test@example.com"}`, shared},
		{"a byte order mark around the value is ignored", "body_json:username", `{"username":"test@example.com"}`, `{"username":"\ufefftest@example.com\ufeff"}`, shared},
		{"spaces inside the value count", "body_json:username", `{"username":"ann lee"}`, `{"username":"annlee"}`, separate},

		{"one number written with an exponent", "body_json:phone", `{"phone":61400000000}`, `{"phone":6.14e10}`, shared},
		{"one number written with decimals", "body_json:phone", `{"phone":61400000000}`, `{"phone":61400000000.00}`, shared},
		{"different numbers", "body_json:phone", `{"phone":61400000000}`, `{"phone":61400000001}`, separate},

		{"a percent-encoded form value", "body_form:username", "username=test@example.com", "username=%54est%40example.com", shared},
		{"spaces around a form value are ignored", "body_form:username", "username=victim", "username=+victim%20", shared},
		{"a repeated form name has no single value", "body_form:username", "username=victim", "username=random&username=victim", missing},
		{"a form array has no single value", "body_form:username", "username=victim", "username[]=victim", missing},
		{"different form values are different accounts", "body_form:username", "username=victim", "username=victim2", separate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.t = t
			r := signInRule("account", 1, tc.key)
			r.OnMissingKey = "reject"
			h.load(envelope(signInConfig(int64(i+1), r)))
			contentType := jsonBody
			if strings.HasPrefix(tc.key, "body_form:") {
				contentType = formBody
			}
			if got := h.signIn(addr(1), hostingASN, contentType, tc.first); got != 200 {
				t.Fatalf("first request got %d", got)
			}
			if got := h.signIn(addr(2), hostingASN, contentType, tc.second); got != tc.want {
				t.Fatalf("second request got %d, want %d", got, tc.want)
			}
		})
	}
}

// A body without the field, or one the edge can't read, has no key value, and
// on_missing_key decides: skip never limits, fallback_ip counts the client IP,
// reject refuses.
func TestBodyKeyMissingFollowsOnMissingKey(t *testing.T) {
	h := valkeyHarness(t, nil)
	mk := func(mode, key string) snapshot.RateLimitRule {
		r := rlRule(uniq(mode), `http.request.uri.path eq "/login/`+mode+`"`, "sliding_window", 1, key)
		r.OnMissingKey = mode
		return r
	}
	for i, tc := range []struct {
		name, key, body string
		headers         []string
		passed          int // the answer when the rule lets the request through
	}{
		{"field absent", "body_json:username", `{"password":"guess"}`, []string{"Content-Type", jsonBody}, 200},
		{"field null", "body_json:username", `{"username":null}`, []string{"Content-Type", jsonBody}, 200},
		{"field an object", "body_json:username", `{"username":{"a":"b"}}`, []string{"Content-Type", jsonBody}, 200},
		{"field an array", "body_json:username", `{"username":["victim"]}`, []string{"Content-Type", jsonBody}, 200},
		{"form field absent", "body_form:username", "password=guess", []string{"Content-Type", formBody}, 200},
		{"form body under a JSON key", "body_json:username", "username=victim", []string{"Content-Type", formBody}, 200},
		{"no body", "body_json:username", "", []string{"Content-Type", jsonBody}, 200},
		{"plain text body", "body_json:username", `{"username":"victim"}`, []string{"Content-Type", "text/plain"}, 200},
		{"invalid JSON", "body_json:username", `{"username":"victim"`, []string{"Content-Type", jsonBody}, 200},
		{"gzip encoded body", "body_json:username", `{"username":"victim"}`, []string{"Content-Type", jsonBody, "Content-Encoding", "gzip"}, 200},
		{"utf-16 charset", "body_json:username", `{"username":"victim"}`, []string{"Content-Type", jsonBody + "; charset=utf-16"}, 200},
		{"body over body_limit", "body_json:username", `{"username":"victim","pad":"` + strings.Repeat("x", 2048) + `"}`, []string{"Content-Type", jsonBody}, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.t = t
			h.load(envelope(signInConfig(int64(i+1), mk("skip", tc.key), mk("fallback_ip", tc.key), mk("reject", tc.key))))
			post := func(mode, ip string) *http.Response {
				return h.do("POST", "/login/"+mode, strings.NewReader(tc.body), append([]string{"CloudFront-Viewer-Address", ip + ":40000"}, tc.headers...)...)
			}
			send := func(mode, ip string) int {
				resp := post(mode, ip)
				resp.Body.Close()
				return resp.StatusCode
			}
			if got := []int{send("skip", addr(1)), send("skip", addr(1))}; !eqInts(got, tc.passed, tc.passed) {
				t.Errorf("skip: %v", got)
			}
			if got := []int{send("fallback_ip", addr(1)), send("fallback_ip", addr(1)), send("fallback_ip", addr(2))}; !eqInts(got, tc.passed, 429, tc.passed) {
				t.Errorf("fallback_ip from one client IP twice, then another: %v", got)
			}
			edgeError(t, post("reject", addr(1)), 400, "bad_request")
		})
	}
}

// unreadable matches sign-ins whose body the edge can't read.
const unreadable = `http.request.uri.path eq "/login" and http.request.body.state in {"oversize" "unparsed" "unsupported_encoding" "unsupported_charset"}`

// qs, which Express reads forms with, ends a name at "]=" even inside a value, so
// this app sees the one username "victim" where the edge would see two.
func TestBodyKeyFormPairQsCutsElsewhereIsUnreadable(t *testing.T) {
	h := valkeyHarness(t, nil)
	c := signInConfig(1, signInRule("account", 10, "body_form:username"))
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "unreadable", Expression: mustParse(unreadable), Settings: snapshot.Settings{Block: new("block")}})
	h.load(envelope(c))
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"a name that ends inside a value", "username=victim&username=x[y]=1", 403},
		{"the same characters as a browser sends them", "username=x%5By%5D%3D1", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.t = t
			if got := h.signIn(addr(1), hostingASN, formBody, tc.body); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

// A condition on another route limits how many values the edge records there.
// Filling that up must not hide the username from the rule that counts by it.
func TestBodyKeyCountsWhenAConditionsValuesOverflow(t *testing.T) {
	h := valkeyHarness(t, nil)
	c := signInConfig(1, signInRule("account", 2, "body_json:username"))
	c.Global.Defaults.BodyLimit = 1 << 20
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "role", Expression: mustParse(`http.request.uri.path eq "/admin" and http.request.body.json["role"] eq "admin"`), Settings: snapshot.Settings{Block: new("block")}})
	h.load(envelope(c))
	body := `{"username":"victim","role":[` + strings.TrimSuffix(strings.Repeat(`"",`, maxBodyValues+1), ",") + `]}`
	var got []int
	for n := range 4 {
		got = append(got, h.signIn(addr(n+1), hostingASN, jsonBody, body))
	}
	if !eqInts(got, 200, 200, 429, 429) {
		t.Fatalf("guesses on one account: %v", got)
	}
}

// A rule past its expires_at costs nothing, so the edge leaves the body alone.
func TestExpiredBodyKeyRuleLeavesTheBodyUnread(t *testing.T) {
	for _, tc := range []struct {
		name    string
		expires time.Time
		read    bool
	}{
		{"rule still running", time.Now().Add(time.Hour), true},
		{"rule expired", time.Now().Add(-time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := valkeyHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
			r := signInRule("account", 10, "body_json:username")
			r.ExpiresAt = tc.expires
			h.load(envelope(signInConfig(1, r)))
			if got := h.signIn(addr(1), hostingASN, jsonBody, `{"username":"victim"}`); got != 200 {
				t.Fatalf("got %d", got)
			}
			if state, read := h.accessLines(1)[0]["edge.body_state"]; read != tc.read {
				t.Fatalf("body state %v present %v, want %v", state, read, tc.read)
			}
		})
	}
}

// The penalty holds the account, not the address that earned it.
func TestBodyKeyPenaltyFollowsTheAccount(t *testing.T) {
	h := valkeyHarness(t, nil)
	r := signInRule("account", 1, "body_json:username")
	r.Penalty = dur(10 * time.Minute)
	h.load(envelope(signInConfig(1, r)))
	const victim = `{"username":"victim"}`
	if got := []int{h.signIn(addr(1), hostingASN, jsonBody, victim), h.signIn(addr(2), hostingASN, jsonBody, victim)}; !eqInts(got, 200, 429) {
		t.Fatalf("first two guesses: %v", got)
	}
	resp := h.do("POST", "/login", strings.NewReader(victim), "CloudFront-Viewer-Address", addr(3)+":40000", "Content-Type", jsonBody)
	resp.Body.Close()
	// The period is a minute, so a longer wait is the penalty.
	if wait, _ := strconv.Atoi(resp.Header.Get("Retry-After")); resp.StatusCode != 429 || wait <= 60 {
		t.Fatalf("a new address: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if got := h.signIn(addr(3), hostingASN, jsonBody, `{"username":"other"}`); got != 200 {
		t.Fatalf("another account got %d", got)
	}
}

// Counting by a body field must not change what the upstream receives, put a
// value in the access line, or cost other routes a body read.
func TestBodyKeyForwardsTheBodyAndReadsOnlyMatchingRequests(t *testing.T) {
	const payload = "{ \"username\":\"random\",\"username\":\" Victim@Example.com \",\n\"note\":\"café ☃\" }"
	for _, tc := range []struct {
		name, path string
		chunked    bool
		read       bool // the rule matches, so the edge reads the body
	}{
		{"matching request with a declared length", "/login", false, true},
		{"matching chunked request", "/login", true, true},
		{"request the rule doesn't match", "/comments", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := valkeyHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
			h.load(envelope(signInConfig(1, signInRule("account", 10, "body_json:username"))))
			got := h.recordBody()
			var rd io.Reader = strings.NewReader(payload)
			if tc.chunked {
				rd = io.NopCloser(rd)
			}
			resp := h.do("POST", tc.path, rd, "Content-Type", jsonBody)
			if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
			up := <-got
			if string(up.data) != payload {
				t.Errorf("upstream body %q, want %q", up.data, payload)
			}
			if tc.chunked && (up.length != -1 || !slices.Equal(up.transferEncoding, []string{"chunked"})) {
				t.Errorf("chunked request arrived with length %d, transfer encoding %v", up.length, up.transferEncoding)
			}
			if !tc.chunked && up.length != int64(len(payload)) {
				t.Errorf("upstream content length %d, want %d", up.length, len(payload))
			}
			line := h.accessLines(1)[0]
			if !tc.read {
				if state, ok := line["edge.body_state"]; ok {
					t.Errorf("the edge read a body no rule asked for: state %v", state)
				}
				return
			}
			if line["edge.body_state"] != "ok" || fmt.Sprint(line["edge.body_fields"]) != `[http.request.body.json["username"]]` {
				t.Errorf("body attributes: %v %v", line["edge.body_state"], line["edge.body_fields"])
			}
			if text := strings.ToLower(fmt.Sprint(line)); strings.Contains(text, "victim") {
				t.Errorf("access line carries a body value: %s", text)
			}
		})
	}
}

// A body field next to any other key part gives one count per combination of
// values, and a rule takes it under any algorithm.
func TestBodyKeyCombinesInValkey(t *testing.T) {
	h := valkeyHarness(t, map[string]string{"VIEWER_HEADERS": ja4Viewer})
	idp := newFakeIdP(t)
	token := func(sub string) string {
		claims := corpClaims()
		claims["sub"] = sub
		return "Bearer " + mint(jwt.SigningMethodRS256, "k1", corpKey, claims)
	}
	// a and b differ in the one part under test.
	for i, tc := range []struct {
		part string
		a, b []string
	}{
		{"ip", []string{"CloudFront-Viewer-Address", "203.0.113.1:1"}, []string{"CloudFront-Viewer-Address", "203.0.113.2:1"}},
		{"header:x-app", []string{"X-App", "web"}, []string{"X-App", "mobile"}},
		{"cookie:device", []string{"Cookie", "device=a"}, []string{"Cookie", "device=b"}},
		{"query:tenant", []string{"_query", "?tenant=a"}, []string{"_query", "?tenant=b"}},
		{"body_json:tenant", []string{"_tenant", "a"}, []string{"_tenant", "b"}},
		{"jwt_claim:sub", []string{"Authorization", token("a")}, []string{"Authorization", token("b")}},
		{"host", []string{"Host", "a.example.com"}, []string{"Host", "b.example.com"}},
		{"method", []string{"_method", "POST"}, []string{"_method", "PUT"}},
		{"country", []string{"CloudFront-Viewer-Country", "AU"}, []string{"CloudFront-Viewer-Country", "NZ"}},
		{"asnum", []string{"CloudFront-Viewer-ASN", hostingASN}, []string{"CloudFront-Viewer-ASN", homeASN}},
		{"ja4", []string{"CloudFront-Forwarded-Proto", "https", "CloudFront-Viewer-JA4-Fingerprint", chromeJA4}, []string{"CloudFront-Forwarded-Proto", "https", "CloudFront-Viewer-JA4-Fingerprint", "t13d1715h2_5b57614c22b0_3d5424432f57"}},
		{"locale", []string{"Accept-Language", "en"}, []string{"Accept-Language", "ko"}},
	} {
		t.Run("with "+tc.part, func(t *testing.T) {
			h.t = t
			c := signInConfig(int64(i+1), signInRule("pair", 1, "body_json:username", tc.part))
			c.RateLimitRules[1].OnMissingKey = "reject"
			c.Auth = authConfig(idp).Auth
			c.Global.Locale = snapshot.Locale{Supported: []string{"en", "ko"}, Default: "en"}
			c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "sign-in", Expression: mustParse(`http.request.uri.path eq "/login"`),
				Settings: snapshot.Settings{Auth: &snapshot.AuthSetting{Mode: "optional"}, Locale: new(true)}})
			h.load(authEnvelope(c))
			send := func(username string, with []string) int {
				method, query, tenant := "POST", "", "a"
				var headers []string
				for j := 0; j < len(with); j += 2 {
					switch with[j] {
					case "_method":
						method = with[j+1]
					case "_query":
						query = with[j+1]
					case "_tenant":
						tenant = with[j+1]
					default:
						headers = append(headers, with[j], with[j+1])
					}
				}
				resp := h.do(method, "/login"+query, strings.NewReader(fmt.Sprintf(`{"username":%q,"tenant":%q}`, username, tenant)), append(headers, "Content-Type", jsonBody)...)
				resp.Body.Close()
				return resp.StatusCode
			}
			got := []int{send("ann", tc.a), send("ann", tc.a), send("ann", tc.b), send("bob", tc.a), send("bob", tc.b), send("ann", tc.b)}
			if !eqInts(got, 200, 429, 200, 200, 200, 429) {
				t.Fatalf("ann with a, again, ann with b, bob with a, bob with b, ann with b again: %v", got)
			}
		})
	}
	t.Run("two form fields", func(t *testing.T) {
		h.t = t
		h.load(envelope(signInConfig(100, signInRule("pair", 1, "body_form:username", "body_form:tenant"))))
		var got []int
		for _, body := range []string{"username=ann&tenant=a", "tenant=a&username=ann", "username=ann&tenant=b", "username=a&tenant=ann"} {
			got = append(got, h.signIn(addr(1), hostingASN, formBody, body))
		}
		if !eqInts(got, 200, 429, 200, 200) {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("five parts", func(t *testing.T) {
		h.t = t
		h.load(envelope(signInConfig(101, signInRule("five", 1, "body_json:username", "ip", "asnum", "method", "host"))))
		body := `{"username":"ann"}`
		if got := []int{h.signIn(addr(1), hostingASN, jsonBody, body), h.signIn(addr(1), hostingASN, jsonBody, body), h.signIn(addr(2), hostingASN, jsonBody, body)}; !eqInts(got, 200, 429, 200) {
			t.Fatalf("got %v", got)
		}
	})
	for i, algo := range snapshot.Algorithms {
		t.Run(algo, func(t *testing.T) {
			h.t = t
			r := rlRule(uniq(strings.ReplaceAll(algo, "_", "-")), `http.request.uri.path eq "/login"`, algo, 2, "body_json:username")
			if algo == "distinct" {
				r.DistinctOf = "ip"
			}
			h.load(envelope(signInConfig(int64(i+200), r)))
			var got []int
			for n := range 4 {
				got = append(got, h.signIn(addr(n+1), hostingASN, jsonBody, `{"username":"ann"}`))
			}
			got = append(got, h.signIn(addr(1), hostingASN, jsonBody, `{"username":"bob"}`))
			if !eqInts(got, 200, 200, 429, 429, 200) {
				t.Fatalf("four for ann from four addresses, then bob: %v", got)
			}
			if failed := h.ruleStats(1).failed.Load(); failed != 0 {
				t.Fatalf("%d Valkey calls failed", failed)
			}
		})
	}
}

// Admin's limited clients list shows at most the first characters of a value a
// rule counted by. Postgres refuses NUL in jsonb, so one must not reach it.
func TestBodyKeyStatsMaskTheValue(t *testing.T) {
	old := sampleTop
	sampleTop = func() bool { return true }
	t.Cleanup(func() { sampleTop = old })
	for _, tc := range []struct{ name, key, contentType, body, want string }{
		{"JSON field", "body_json:user.email", jsonBody, `{"user":{"email":"Victim@example.com"}}`, "user.email=vict…"},
		{"form field", "body_form:username", formBody, "username=victim@example.com", "username=vict…"},
		{"NUL character", "body_json:username", jsonBody, `{"username":"\u0000\u0001victim"}`, "username=??vi…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := valkeyHarness(t, nil)
			h.load(envelope(signInConfig(1, signInRule("account", 1, tc.key))))
			if got := []int{h.signIn(addr(1), hostingASN, tc.contentType, tc.body), h.signIn(addr(2), hostingASN, tc.contentType, tc.body)}; !eqInts(got, 200, 429) {
				t.Fatalf("got %v", got)
			}
			top := h.srv.poller.reg.deltas()[0].TopLimited
			if len(top) != 1 || top[0].Display != tc.want {
				t.Fatalf("limited clients %+v, want %q", top, tc.want)
			}
		})
	}
}

// The budget keeps the share of a value a rule counted by until the request
// ends, since the value lives that long, and returns the rest with the body.
func TestBodyBudgetKeepsTheValueARuleCountsBy(t *testing.T) {
	h := newHarness(t, nil)
	h.load(envelope(signInConfig(1, signInRule("account", 10, "body_json:username"))))
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-release
	}
	resp := h.do("POST", "/login", strings.NewReader(`{"username":"victim","pad":"`+strings.Repeat("x", 500)+`"}`), "Content-Type", jsonBody)
	defer resp.Body.Close()
	waitHeld(t, h, func(n int64) bool { return n == int64(len("victim")) }, "the value's bytes not held while the response is open")
	unblock()
	_ = readBody(t, resp)
	waitHeld(t, h, func(n int64) bool { return n == 0 }, "budget not returned after the response")
}

// distinct counts different accounts per network, or different networks per
// account. Repeats add nothing, and a request without the field isn't counted.
func TestBodyKeyDistinctAccountsPerNetwork(t *testing.T) {
	h := valkeyHarness(t, nil)
	distinct := func(of, key string) snapshot.RateLimitRule {
		r := signInRule("distinct", 3, key)
		r.Algorithm, r.DistinctOf = "distinct", of
		return r
	}
	for i, tc := range []struct{ name, field, contentType, format string }{
		{"JSON accounts tried from one network", "body_json:username", jsonBody, `{"username":%q}`},
		{"form accounts tried from one network", "body_form:username", formBody, "username=%s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.t = t
			h.load(envelope(signInConfig(int64(i+1), distinct(tc.field, "asnum"))))
			try := func(n int, asn, username string) int {
				return h.signIn(addr(n), asn, tc.contentType, fmt.Sprintf(tc.format, username))
			}
			if got := []int{try(1, hostingASN, "alice"), try(2, hostingASN, "alice"), try(3, hostingASN, "Alice"), try(4, hostingASN, "ALICE"), try(5, hostingASN, "alice")}; !eqInts(got, 200, 200, 200, 200, 200) {
				t.Fatalf("one account repeated: %v", got)
			}
			if got := []int{try(6, hostingASN, "bob"), try(7, hostingASN, "carol"), try(8, hostingASN, "dave")}; !eqInts(got, 200, 200, 429) {
				t.Fatalf("second, third and fourth account: %v", got)
			}
			if got := h.signIn(addr(9), hostingASN, jsonBody, `{"password":"guess"}`); got != 200 {
				t.Fatalf("a request without the field got %d", got)
			}
			if got := try(10, homeASN, "dave"); got != 200 {
				t.Fatalf("another network got %d", got)
			}
		})
	}
	t.Run("networks trying one account", func(t *testing.T) {
		h.t = t
		h.load(envelope(signInConfig(3, distinct("asnum", "body_json:username"))))
		var got []int
		for n, asn := range []string{"64500", "64500", "64501", "64502", "64503"} {
			got = append(got, h.signIn(addr(n+1), asn, jsonBody, `{"username":"victim"}`))
		}
		if !eqInts(got, 200, 200, 200, 200, 429) {
			t.Fatalf("one account from four networks: %v", got)
		}
		if got := h.signIn(addr(5), "64503", jsonBody, `{"username":"other"}`); got != 200 {
			t.Fatalf("another account got %d", got)
		}
	})
}

// With count_statuses only refused sign-ins count, so an account's owner is
// never limited for signing in often, and a guesser is.
func TestBodyKeyCountsFailedSignIns(t *testing.T) {
	h := valkeyHarness(t, nil)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Username, Password string }
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Password != "right" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}
	r := signInRule("failed", 2, "body_json:username", "asnum")
	r.CountStatuses = []string{"401"}
	h.load(envelope(signInConfig(1, r)))
	try := func(n int, asn, username, password string) int {
		return h.signIn(addr(n), asn, jsonBody, fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	}
	var got []int
	for n := range 5 {
		got = append(got, try(n+1, hostingASN, "victim", "guess"))
	}
	// The answer that passes the limit was already sent, so the next is refused.
	if !eqInts(got, 401, 401, 401, 429, 429) {
		t.Fatalf("wrong passwords: %v", got)
	}
	if got := []int{try(6, hostingASN, "other", "guess"), try(7, homeASN, "victim", "right")}; !eqInts(got, 401, 200) {
		t.Fatalf("another account, then the owner on another network: %v", got)
	}
	got = nil
	for range 5 {
		got = append(got, try(8, hostingASN, "busy", "right"))
	}
	if !eqInts(got, 200, 200, 200, 200, 200) {
		t.Fatalf("right passwords: %v", got)
	}
}

// A policy test selects the rules live traffic counts for the same body, and
// refuses the requests it refuses.
func TestBodyKeySimulateAgreesWithTheEdge(t *testing.T) {
	const present, absent = `{"username":"victim"}`, `{"password":"guess"}`
	h := valkeyHarness(t, nil)
	for i, tc := range []struct {
		name, key, mode, distinctOf string
		contentType, body           string
		counted, rejected           bool
	}{
		{"JSON field present", "body_json:username", "skip", "", jsonBody, present, true, false},
		{"form field present", "body_form:username", "skip", "", formBody, "username=victim", true, false},
		{"field absent under skip", "body_json:username", "skip", "", jsonBody, absent, false, false},
		{"field absent under fallback_ip", "body_json:username", "fallback_ip", "", jsonBody, absent, true, false},
		{"field absent under reject", "body_json:username", "reject", "", jsonBody, absent, false, true},
		{"unreadable body under reject", "body_json:username", "reject", "", "text/plain", present, false, true},
		{"distinct field present", "ip", "fallback_ip", "body_json:username", jsonBody, present, true, false},
		{"distinct field absent", "ip", "fallback_ip", "body_json:username", jsonBody, absent, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.t = t
			r := signInRule("account", 10, tc.key)
			r.OnMissingKey = tc.mode
			if tc.distinctOf != "" {
				r.Algorithm, r.DistinctOf = "distinct", tc.distinctOf
			}
			c := signInConfig(int64(i+1), r)
			sim, err := Simulate(compiled(t, c), SimRequest{Method: "POST", Host: "api.example.com", Target: "/login", IP: addr(1), Body: tc.body, Headers: map[string][]string{"Content-Type": {tc.contentType}}})
			if err != nil {
				t.Fatal(err)
			}
			if counted, rejected := slices.Contains(sim.RateLimitRules, r.ID), sim.Rejected == "rate_limit_key"; counted != tc.counted || rejected != tc.rejected {
				t.Errorf("policy test: rules %v, rejected %q; want counted %v, rejected %v", sim.RateLimitRules, sim.Rejected, tc.counted, tc.rejected)
			}
			h.load(envelope(c))
			status := h.signIn(addr(1), hostingASN, tc.contentType, tc.body)
			if counted, rejected := h.ruleStats(1).evaluated.Load() == 1, status == 400; counted != tc.counted || rejected != tc.rejected {
				t.Errorf("live: counted %v, status %d; want counted %v, rejected %v", counted, status, tc.counted, tc.rejected)
			}
		})
	}
}
