package edge

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

const (
	// loginBodyRule blocks a login whose body names a protected role, or whose body
	// the edge cannot read as the upstream would.
	loginBodyRule = `http.request.uri.path eq "/login" and (http.request.body.json["role"] in {"admin"} or http.request.body.form["role"] in {"admin"} or http.request.body.state in {"oversize" "unparsed" "unsupported_encoding" "unsupported_charset"})`
	// jsonOnlyRule has no state guard, so an unreadable body falls through to the proxy.
	jsonOnlyRule = `http.request.uri.path eq "/login" and http.request.body.json["role"] in {"admin"}`
)

func bodyConfig(rule string) *snapshot.Config {
	c := testConfig(1)
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "login-role", Expression: mustParse(rule), Settings: snapshot.Settings{Block: new("block")}})
	return c
}

// upstreamBody records what the upstream received for one request.
type upstreamBody struct {
	data             []byte
	length           int64
	transferEncoding []string
}

func (h *harness) recordBody() chan upstreamBody {
	got := make(chan upstreamBody, 4)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- upstreamBody{b, r.ContentLength, r.TransferEncoding}
		_, _ = io.WriteString(w, "upstream ok")
	}
	return got
}

// A login body is judged the way the upstream's parser reads it, so an encoding
// trick or an unreadable body cannot hide the role.
func TestBodyRuleBlocksWhatTheUpstreamWouldRead(t *testing.T) {
	over := strings.Repeat("x", 2048)
	cases := []struct {
		name, method, body string
		headers            []string
		chunked            bool
		status             int
	}{
		{"JSON role", "POST", `{"role":"admin"}`, []string{"Content-Type", "application/json"}, false, 403},
		{"JSON escape in the value", "POST", `{"role":"adm\u0069n"}`, []string{"Content-Type", "application/json"}, false, 403},
		{"JSON escape in the key", "POST", `{"r\u006fle":"admin"}`, []string{"Content-Type", "application/json"}, false, 403},
		{"duplicate JSON keys with the role last", "POST", `{"role":"x","role":"admin"}`, []string{"Content-Type", "application/json"}, false, 403},
		{"gzip encoded body", "POST", `{"role":"x"}`, []string{"Content-Type", "application/json", "Content-Encoding", "gzip"}, false, 403},
		{"utf-16 charset", "POST", `{"role":"x"}`, []string{"Content-Type", "application/json; charset=utf-16"}, false, 403},
		{"escaped utf-16 charset", "POST", `{"role":"x"}`, []string{"Content-Type", `application/json; charset="utf\-16"`}, false, 403},
		{"form role array", "POST", `role[]=admin`, []string{"Content-Type", "application/x-www-form-urlencoded"}, false, 403},
		{"declared length over body_limit", "POST", `{"role":"` + over + `"}`, []string{"Content-Type", "application/json"}, false, 403},
		{"chunked body over body_limit", "POST", `{"role":"` + over + `"}`, []string{"Content-Type", "application/json"}, true, 403},
		{"plain text body", "POST", `role=admin`, []string{"Content-Type", "text/plain"}, false, 403},
		{"another role", "POST", `{"role":"other"}`, []string{"Content-Type", "application/json"}, false, 200},
		{"GET without a body", "GET", "", nil, false, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.load(envelope(bodyConfig(loginBodyRule)))
			var rd io.Reader
			if tc.body != "" {
				rd = strings.NewReader(tc.body)
				if tc.chunked {
					rd = io.NopCloser(rd)
				}
			}
			resp := h.do(tc.method, "/login", rd, tc.headers...)
			if tc.status == 403 {
				edgeError(t, resp, 403, "forbidden")
				if h.lastApp != nil {
					t.Fatal("a blocked login reached the upstream")
				}
				return
			}
			if got := readBody(t, resp); resp.StatusCode != tc.status || got != "upstream ok" {
				t.Fatalf("status %d body %q, want %d from the upstream", resp.StatusCode, got, tc.status)
			}
		})
	}
}

// The upstream gets the bytes the rules read, with the framing the client chose.
func TestBodyRuleForwardsTheBodyUnchanged(t *testing.T) {
	const payload = `{"role":"other","note":"` + "café ☃" + `"}`
	cases := []struct {
		name    string
		chunked bool
	}{
		{"declared length", false},
		{"chunked", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.load(envelope(bodyConfig(loginBodyRule)))
			got := h.recordBody()
			var rd io.Reader = strings.NewReader(payload)
			if tc.chunked {
				rd = io.NopCloser(rd)
			}
			resp := h.do("POST", "/login", rd, "Content-Type", "application/json")
			if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
			up := <-got
			if string(up.data) != payload {
				t.Fatalf("upstream body %q, want %q", up.data, payload)
			}
			if tc.chunked && (up.length != -1 || len(up.transferEncoding) != 1 || up.transferEncoding[0] != "chunked") {
				t.Errorf("chunked request arrived with length %d, transfer encoding %v", up.length, up.transferEncoding)
			}
			if !tc.chunked && up.length != int64(len(payload)) {
				t.Errorf("upstream content length %d, want %d", up.length, len(payload))
			}
		})
	}
}

// Without a rule on the body state, a body that can't be read in full is refused
// by the proxy: part of it is consumed, so forwarding it would truncate it.
func TestBodyReadFailureIsRefusedNotForwarded(t *testing.T) {
	t.Run("chunked body over body_limit", func(t *testing.T) {
		h := newHarness(t, nil)
		h.load(envelope(bodyConfig(jsonOnlyRule)))
		body := io.NopCloser(strings.NewReader(`{"role":"` + strings.Repeat("x", 2048) + `"}`))
		edgeError(t, h.do("POST", "/login", body, "Content-Type", "application/json"), 413, "payload_too_large")
		if h.lastApp != nil {
			t.Fatal("an oversize body reached the upstream")
		}
	})
	t.Run("rate-limit rule reads a chunked body over body_limit", func(t *testing.T) {
		h := newHarness(t, nil)
		c := testConfig(1)
		watch := rlRule("role-watch", `http.request.body.json["role"] in {"admin"}`, "sliding_window", 1000, "ip")
		watch.Action, watch.FailMode = "log", "local"
		c.RateLimitRules = []snapshot.RateLimitRule{watch}
		h.load(envelope(c))
		body := io.NopCloser(strings.NewReader(`{"role":"` + strings.Repeat("x", 2048) + `"}`))
		edgeError(t, h.do("POST", "/anything", body, "Content-Type", "application/json"), 413, "payload_too_large")
		if h.lastApp != nil {
			t.Fatal("an oversize body reached the upstream")
		}
	})
	t.Run("body slower than body_read_timeout", func(t *testing.T) {
		h := newHarness(t, nil)
		h.load(envelope(bodyConfig(jsonOnlyRule)))
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte(`{"role":`))
			time.Sleep(1500 * time.Millisecond)
			pw.Close()
		}()
		resp := h.do("POST", "/login", pr, "Content-Type", "application/json")
		resp.Body.Close()
		if resp.StatusCode != 400 || h.srv.m.rejected[reasonBodyTimeout].Load() != 1 || h.lastApp != nil {
			t.Fatalf("status %d, body_timeout %d, reached upstream %v", resp.StatusCode, h.srv.m.rejected[reasonBodyTimeout].Load(), h.lastApp != nil)
		}
	})
	t.Run("broken chunk framing", func(t *testing.T) {
		h := newHarness(t, nil)
		h.load(envelope(bodyConfig(jsonOnlyRule)))
		resp, _, _ := raw(t, h.front.Listener.Addr().String(), "POST /login HTTP/1.1\r\n"+viewer+"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n")
		edgeError(t, resp, 400, "bad_request")
		if h.lastApp != nil {
			t.Fatal("a broken body reached the upstream")
		}
	})
}

// The read deadline guards a client's slow upload, not the edge's own wait on a
// slow upstream: once the edge holds the whole body, the upstream may take longer
// than body_read_timeout to start reading it.
func TestBufferedBodyOutlivesTheReadDeadlineWhileTheUpstreamIsSlow(t *testing.T) {
	h := newHarness(t, nil)
	h.load(envelope(bodyConfig(jsonOnlyRule))) // body_read_timeout is 1s, the minimum
	const payload = `{"role":"other"}`
	got := make(chan string, 1)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		_, _ = io.WriteString(w, "upstream ok")
	}
	resp := h.do("POST", "/login", strings.NewReader(payload), "Content-Type", "application/json", "Expect", "100-continue")
	if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
		t.Fatalf("status %d body %q, want the upstream's answer", resp.StatusCode, body)
	}
	if b := <-got; b != payload {
		t.Fatalf("upstream body %q, want %q", b, payload)
	}
}

// A body read whole whose values the budget can't hold beside it reports oversize,
// yet the edge still holds all of it, so a slow upstream gets it all too.
func TestBodyReadWholeButOverTheBudgetOutlivesTheReadDeadlineWhileTheUpstreamIsSlow(t *testing.T) {
	h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
	const payload = `{"role":"other"}`
	// Exactly the buffer: the body and the byte that lets the read see EOF, so
	// the recorded value does not fit.
	h.srv.edge.bodies.max = int64(len(payload)) + 1
	h.load(envelope(bodyConfig(jsonOnlyRule))) // body_read_timeout is 1s, the minimum
	got := make(chan string, 1)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		_, _ = io.WriteString(w, "upstream ok")
	}
	resp := h.do("POST", "/login", strings.NewReader(payload), "Content-Type", "application/json", "Expect", "100-continue")
	if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
		t.Fatalf("status %d body %q, want the upstream's answer", resp.StatusCode, body)
	}
	if b := <-got; b != payload {
		t.Fatalf("upstream body %q, want %q", b, payload)
	}
	if state := h.accessLines(1)[0]["edge.body_state"]; state != "oversize" {
		t.Fatalf("body state %v, want oversize", state)
	}
}

// The edge holds only so many bytes of buffered bodies at once. A body that finds
// the budget full is not read: rules see it as oversize, and without a rule that
// refuses it, it is streamed to the upstream as before.
func TestBodyBudgetBoundsBufferedBodies(t *testing.T) {
	pad := strings.Repeat("x", 700)
	payload := `{"role":"other","pad":"` + pad + `"}`
	newBudgetHarness := func(rule string, budget int64) *harness {
		h := newHarness(t, nil)
		h.srv.edge.bodies.max = budget
		h.load(envelope(bodyConfig(rule)))
		return h
	}
	t.Run("a guarded body larger than the free budget is blocked", func(t *testing.T) {
		for _, chunked := range []bool{false, true} {
			h := newBudgetHarness(loginBodyRule, 600)
			var rd io.Reader = strings.NewReader(payload)
			if chunked {
				// An unknown length reserves the whole body_limit, 1024 bytes.
				rd = io.NopCloser(rd)
			}
			edgeError(t, h.do("POST", "/login", rd, "Content-Type", "application/json"), 403, "forbidden")
			if h.lastApp != nil {
				t.Fatalf("chunked %v: a blocked login reached the upstream", chunked)
			}
		}
	})
	t.Run("a body no rule refuses is forwarded unread", func(t *testing.T) {
		h := newBudgetHarness(jsonOnlyRule, 600)
		got := h.recordBody()
		resp := h.do("POST", "/login", strings.NewReader(payload), "Content-Type", "application/json")
		if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
			t.Fatalf("status %d body %q", resp.StatusCode, body)
		}
		if up := <-got; string(up.data) != payload {
			t.Fatalf("upstream body %q, want %q", up.data, payload)
		}
	})
	t.Run("a route no body rule reads is unaffected", func(t *testing.T) {
		h := newBudgetHarness(loginBodyRule, 600)
		resp := h.do("POST", "/other", strings.NewReader(payload), "Content-Type", "application/json")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
	t.Run("a finished request frees its share", func(t *testing.T) {
		h := newBudgetHarness(loginBodyRule, 800)
		for i := range 2 {
			resp := h.do("POST", "/login", strings.NewReader(payload), "Content-Type", "application/json")
			if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
				t.Fatalf("request %d: status %d body %q", i, resp.StatusCode, body)
			}
		}
		if held := h.srv.edge.bodies.held.Load(); held != 0 {
			t.Fatalf("%d bytes still held", held)
		}
	})
}

// A request no rule reads a body field for is streamed as before: its body is not
// read, and its access line says nothing about one.
func TestBodyIsNotReadWhenNoRuleReachesABodyCondition(t *testing.T) {
	h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
	h.load(envelope(bodyConfig(loginBodyRule)))
	got := h.recordBody()
	resp := h.do("POST", "/other", io.NopCloser(strings.NewReader("role=admin")), "Content-Type", "text/plain")
	if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if up := <-got; string(up.data) != "role=admin" {
		t.Fatalf("upstream body %q", up.data)
	}
	line := h.accessLines(1)[0]
	if _, ok := line["edge.body_state"]; ok {
		t.Fatalf("access line names a body state: %v", line)
	}
	if _, ok := line["edge.body_fields"]; ok {
		t.Fatalf("access line names body fields: %v", line)
	}
}

// A rate-limit rule can read the body too, and the access line names what the
// rules read and what the body was, but never a body value.
func TestBodyFieldsInTheAccessLine(t *testing.T) {
	t.Run("a rate-limit rule matches on a body value", func(t *testing.T) {
		h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
		c := testConfig(1)
		watch := rlRule("role-watch", `http.request.body.json["role"] in {"admin"}`, "sliding_window", 1000, "ip")
		watch.Action, watch.FailMode = "log", "local"
		c.RateLimitRules = []snapshot.RateLimitRule{watch}
		h.load(envelope(c))
		resp := h.do("POST", "/anything", strings.NewReader(`{"role":"admin"}`), "Content-Type", "application/json")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if got := ruleResults(h.accessLines(1)[0]); !strings.HasPrefix(got, "role-watch=") {
			t.Fatalf("matched rules %q, want role-watch", got)
		}
	})
	t.Run("a blocked login", func(t *testing.T) {
		h := newHarness(t, nil)
		h.load(envelope(bodyConfig(loginBodyRule)))
		edgeError(t, h.do("POST", "/login", strings.NewReader(`{"role":"admin"}`), "Content-Type", "application/json"), 403, "forbidden")
		line := h.accessLines(1)[0]
		if line["edge.body_state"] != "ok" || line["edge.body_fields"].([]any)[0] != `http.request.body.json["role"]` {
			t.Fatalf("body attributes: %v %v", line["edge.body_state"], line["edge.body_fields"])
		}
		if text := fmt.Sprint(line); strings.Contains(text, "admin") {
			t.Fatalf("access line carries a body value: %s", text)
		}
	})
	t.Run("an allowed login lists every field the rule read", func(t *testing.T) {
		h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
		h.load(envelope(bodyConfig(loginBodyRule)))
		resp := h.do("POST", "/login", strings.NewReader(`{"role":"other"}`), "Content-Type", "application/json")
		resp.Body.Close()
		line := h.accessLines(1)[0]
		want := `[http.request.body.json["role"] http.request.body.form["role"] http.request.body.state]`
		if line["edge.body_state"] != "ok" || fmt.Sprint(line["edge.body_fields"]) != want {
			t.Fatalf("body attributes: %v %v, want ok %s", line["edge.body_state"], line["edge.body_fields"], want)
		}
	})
}

// The limit a body rule reads against is the one the config phase settles on.
func TestBodyLimitAtReadTimeEqualsTheResolvedLimit(t *testing.T) {
	c := bodyConfig(loginBodyRule)
	c.ConfigRules = append(c.ConfigRules,
		snapshot.ConfigRule{ID: "area", Expression: mustParse(`starts_with(http.request.uri.path, "/area")`), Settings: snapshot.Settings{BodyLimit: new(int64(100))}},
		snapshot.ConfigRule{ID: "area-small", Expression: mustParse(`starts_with(http.request.uri.path, "/area/small")`), Settings: snapshot.Settings{BodyLimit: new(int64(50))}},
	)
	cc := compiled(t, c)
	v := &version{c: cc, defaults: defaults(cc)}
	for _, tc := range []struct {
		path string
		want int64
	}{{"/", 1024}, {"/upload", 1 << 20}, {"/area/x", 100}, {"/area/small/x", 50}} {
		r := httptest.NewRequest("POST", "http://api.example.com"+tc.path, nil)
		f := newFields(r, &client{}, tc.path)
		if got := bodyLimitFor(cc, &f); got != tc.want {
			t.Errorf("%s: limit at read time %d, want %d", tc.path, got, tc.want)
		}
		if set, _ := resolve(cc, v.defaults, &f, netip.Addr{}, nil); set.bodyLimit != bodyLimitFor(cc, &f) {
			t.Errorf("%s: resolved limit %d differs from the read-time limit %d", tc.path, set.bodyLimit, bodyLimitFor(cc, &f))
		}
	}
}

// Past maxBodyReads distinct fields the extra ones are not listed in the access
// line; the rule still reads them, so a match on the ninth field still blocks.
func TestBodyReadsAreBounded(t *testing.T) {
	var terms []string
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		terms = append(terms, fmt.Sprintf(`http.request.body.json[%q] eq "x"`, k))
	}
	terms = append(terms, `http.request.body.json["i"] eq "9"`)
	h := newHarness(t, nil)
	h.load(envelope(bodyConfig(`http.request.uri.path eq "/login" and (` + strings.Join(terms, " or ") + `)`)))
	edgeError(t, h.do("POST", "/login", strings.NewReader(`{"a":"1","i":"9"}`), "Content-Type", "application/json"), 403, "forbidden")
	got, _ := h.accessLines(1)[0]["edge.body_fields"].([]any)
	if len(got) != maxBodyReads || got[len(got)-1] != `http.request.body.json["h"]` {
		t.Fatalf("listed fields %v, want the first %d", got, maxBodyReads)
	}
}

// A config test can give a request body, read as live traffic is.
func TestSimulateBodyField(t *testing.T) {
	const absentRule = `http.request.uri.path eq "/login" and http.request.body.state eq "absent"`
	for _, tc := range []struct{ name, rule, body, rejected string }{
		{"a body naming the role is blocked", loginBodyRule, `{"role":"admin"}`, "blocked"},
		{"a body naming another role passes", loginBodyRule, `{"role":"other"}`, ""},
		{"no body reads as absent", absentRule, "", "blocked"},
		{"a body reads as not absent", absentRule, `{"role":"other"}`, ""},
		{"a body over body_limit is refused", jsonOnlyRule, `{"role":"` + strings.Repeat("x", 2048) + `"}`, "payload_too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc := compiled(t, bodyConfig(tc.rule))
			res, err := Simulate(cc, SimRequest{Method: "POST", Host: "api.example.com", Target: "/login", IP: "198.51.100.7", Body: tc.body, Headers: map[string][]string{"Content-Type": {"application/json"}}})
			if err != nil {
				t.Fatal(err)
			}
			if res.Rejected != tc.rejected {
				t.Fatalf("rejected %q, want %q", res.Rejected, tc.rejected)
			}
		})
	}
}

// BenchmarkServeBodyRule is a login POST whose ~200 byte JSON body a rule reads:
// the cost over BenchmarkAllowPath is the buffered read and the parse.
func BenchmarkServeBodyRule(b *testing.B) {
	c := bodyConfig(loginBodyRule)
	c.Global.Backstop.Limit, c.Global.Backstop.Burst = 1_000_000_000, 1_000_000_000
	s, req := inMemoryEdge(b, c, "/login")
	payload := []byte(`{"role":"other","email":"someone@example.com","password":"correct horse battery staple","remember":true,"device":{"id":"3f2c9a1e-77b0-4d8a-9a0e-5c1d1f0a2b44","platform":"ios","version":"17.4"},"locale":"en-AU"}`)
	req.Method = "POST"
	req.Header.Set("Content-Type", "application/json")
	b.ReportAllocs()
	for b.Loop() {
		req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(payload)), int64(len(payload))
		w := httptest.NewRecorder()
		s.edge.ServeHTTP(w, req)
		if w.Code != 200 {
			b.Fatalf("status %d", w.Code)
		}
	}
}

// The budget is counted as bytes arrive: a sender that promised a large body and
// then sent nothing holds one step, so it cannot make other reads oversize.
func TestIdleBodySenderHoldsOnlyOneStepOfBudget(t *testing.T) {
	const rule = `http.request.uri.path eq "/upload" and http.request.body.json["role"] in {"admin"}`
	h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
	h.srv.edge.bodies.max = 1 << 20
	h.load(envelope(bodyConfig(rule)))
	conn, err := net.Dial("tcp", h.front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, "POST /upload HTTP/1.1\r\n"+viewer+"Content-Type: application/json\r\nContent-Length: 1048576\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); h.srv.edge.bodies.held.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the idle request never reached its body read")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if held := h.srv.edge.bodies.held.Load(); held > bodyReserveStep {
		t.Fatalf("an idle sender holds %d bytes, want at most %d", held, bodyReserveStep)
	}
	resp := h.do("POST", "/upload", strings.NewReader(`{"role":"other"}`), "Content-Type", "application/json")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if state := h.accessLines(1)[0]["edge.body_state"]; state != "ok" {
		t.Fatalf("second request body state %v, want ok", state)
	}
}

// When the budget fills mid-read the rules see oversize and the upstream still
// gets every byte, as sent.
func TestBodyBudgetFillingMidReadForwardsTheWholeBody(t *testing.T) {
	const rule = `http.request.uri.path eq "/upload" and http.request.body.json["role"] in {"admin"}`
	newH := func() *harness {
		h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
		h.srv.edge.bodies.max = 100 << 10
		h.load(envelope(bodyConfig(rule)))
		return h
	}
	t.Run("the upstream receives the exact body and rules see oversize", func(t *testing.T) {
		h := newH()
		got := h.recordBody()
		payload := `{"role":"admin","pad":"` + strings.Repeat("x", 200<<10) + `"}`
		resp := h.do("POST", "/upload", strings.NewReader(payload), "Content-Type", "application/json")
		if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
			t.Fatalf("status %d body %q", resp.StatusCode, body)
		}
		if up := <-got; string(up.data) != payload {
			t.Fatalf("upstream got %d bytes, want the %d sent", len(up.data), len(payload))
		}
		if state := h.accessLines(1)[0]["edge.body_state"]; state != "oversize" {
			t.Fatalf("body state %v, want oversize", state)
		}
		if held := h.srv.edge.bodies.held.Load(); held != 0 {
			t.Fatalf("%d bytes still held", held)
		}
	})
	t.Run("a chunked body over body_limit is still refused with 413", func(t *testing.T) {
		h := newH()
		h.recordBody()
		body := io.NopCloser(strings.NewReader(`{"role":"x","pad":"` + strings.Repeat("x", 2<<20) + `"}`))
		edgeError(t, h.do("POST", "/upload", body, "Content-Type", "application/json"), 413, "payload_too_large")
	})
}

// body_limit only has to be at least 1, so the largest value must not overflow the
// read's growth arithmetic or leave the shared budget negative.
func TestChunkedBodyUnderTheLargestBodyLimitIsReadAndReleased(t *testing.T) {
	c := bodyConfig(jsonOnlyRule)
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "no-limit", Expression: mustParse(`http.request.uri.path eq "/login"`), Settings: snapshot.Settings{BodyLimit: new(int64(math.MaxInt64))}})
	h := newHarness(t, nil)
	h.load(envelope(c))
	got := h.recordBody()
	payload := `{"role":"admin"}`
	edgeError(t, h.do("POST", "/login", io.NopCloser(strings.NewReader(payload)), "Content-Type", "application/json"), 403, "forbidden")
	resp := h.do("POST", "/login", io.NopCloser(strings.NewReader(`{"role":"other"}`)), "Content-Type", "application/json")
	if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if up := <-got; string(up.data) != `{"role":"other"}` {
		t.Fatalf("upstream body %q", up.data)
	}
	if held := h.srv.edge.bodies.held.Load(); held != 0 {
		t.Fatalf("%d bytes still held", held)
	}
}

// Under a body_limit of MaxInt64 a client may declare the largest Content-Length
// Go accepts; the read must still reserve a positive step and release it.
func TestLargestDeclaredLengthUnderTheLargestBodyLimitReservesOneStep(t *testing.T) {
	c := bodyConfig(jsonOnlyRule)
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "no-limit", Expression: mustParse(`http.request.uri.path eq "/login"`), Settings: snapshot.Settings{BodyLimit: new(int64(math.MaxInt64))}})
	h := newHarness(t, nil)
	h.load(envelope(c))
	conn, err := net.Dial("tcp", h.front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST /login HTTP/1.1\r\n"+viewer+"Content-Type: application/json\r\nContent-Length: 9223372036854775807\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); h.srv.edge.bodies.held.Load() <= 0; {
		if time.Now().After(deadline) {
			t.Fatalf("held %d, want one positive step", h.srv.edge.bodies.held.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if held := h.srv.edge.bodies.held.Load(); held > bodyReserveStep {
		t.Fatalf("held %d, want at most %d", held, bodyReserveStep)
	}
	conn.Close()
	for deadline := time.Now().Add(3 * time.Second); h.srv.edge.bodies.held.Load() != 0; {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes still held after the client left", h.srv.edge.bodies.held.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A chunked body that finds the budget full under a body_limit of MaxInt64 reports
// a size past any limit, not a wrapped negative one, so a size rule still matches.
func TestChunkedBodyAtTheLargestBodyLimitWithAFullBudgetReportsALargeSize(t *testing.T) {
	c := bodyConfig(`http.request.uri.path eq "/login" and http.request.body.size gt 1000`)
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "no-limit", Expression: mustParse(`http.request.uri.path eq "/login"`), Settings: snapshot.Settings{BodyLimit: new(int64(math.MaxInt64))}})
	h := newHarness(t, nil)
	h.srv.edge.bodies.max = 1
	h.load(envelope(c))
	edgeError(t, h.do("POST", "/login", io.NopCloser(strings.NewReader(`{"role":"admin"}`)), "Content-Type", "application/json"), 403, "forbidden")
}

// A long response must not keep the request body's budget: the share is returned
// once the upstream has read the body, not when the response ends.
func TestBodyBudgetIsReturnedWhileTheResponseStaysOpen(t *testing.T) {
	const rule = `http.request.uri.path eq "/upload" and http.request.body.json["role"] in {"admin"}`
	cases := []struct {
		name   string
		budget int64
		pad    int
		kept   int64 // bytes of the value the rule read, held until the request ends
	}{
		{"body fully buffered", 1 << 20, 1 << 10, int64(len("other"))},
		{"budget filled mid-read", 100 << 10, 200 << 10, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.srv.edge.bodies.max = tc.budget
			h.load(envelope(bodyConfig(rule)))
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			// A failed assertion must not leave the upstream blocked.
			t.Cleanup(unblock)
			h.appHandler = func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, "chunk")
				w.(http.Flusher).Flush()
				<-release
			}
			payload := `{"role":"other","pad":"` + strings.Repeat("x", tc.pad) + `"}`
			resp := h.do("POST", "/upload", strings.NewReader(payload), "Content-Type", "application/json")
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			for deadline := time.Now().Add(3 * time.Second); h.srv.edge.bodies.held.Load() != tc.kept; {
				if time.Now().After(deadline) {
					t.Fatalf("%d bytes held while the response is open, want %d", h.srv.edge.bodies.held.Load(), tc.kept)
				}
				time.Sleep(5 * time.Millisecond)
			}
			unblock()
			if got := readBody(t, resp); got != "chunk" {
				t.Fatalf("body %q", got)
			}
		})
	}
}

// waitHeld polls until the budget holds what ok accepts, so a transport that
// releases from its own goroutine is given time.
func waitHeld(t *testing.T, h *harness, ok func(int64) bool, what string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !ok(h.srv.edge.bodies.held.Load()); {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d bytes held", what, h.srv.edge.bodies.held.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// bodyLimitConfig is bodyConfig with a body_limit large enough for the bodies
// these tests send.
func bodyLimitConfig(rule string) *snapshot.Config {
	c := bodyConfig(rule)
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "big", Expression: mustParse(`http.request.uri.path eq "/upload"`), Settings: snapshot.Settings{BodyLimit: new(int64(16 << 20))}})
	return c
}

func TestBodyBudgetKeepsTheValuesRulesReadWhileTheResponseStaysOpen(t *testing.T) {
	const big = 100 << 10
	h := newHarness(t, nil)
	h.load(envelope(bodyLimitConfig(`http.request.uri.path eq "/upload" and http.request.body.json["note"] in {"x"}`)))
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "chunk")
		w.(http.Flusher).Flush()
		<-release
	}
	payload := `{"note":"` + strings.Repeat("y", big) + `"}`
	resp := h.do("POST", "/upload", strings.NewReader(payload), "Content-Type", "application/json")
	defer resp.Body.Close()
	// The reservation is at least the body (rounded up by doubling), so a whole
	// release would leave 0 and no release would leave more than twice the value.
	waitHeld(t, h, func(n int64) bool { return n == big }, "value bytes not held after the upstream read the body")
	unblock()
	if got := readBody(t, resp); got != "chunk" {
		t.Fatalf("body %q", got)
	}
	waitHeld(t, h, func(n int64) bool { return n == 0 }, "budget not returned after the response")
}

// With Expect: 100-continue the transport waits for the upstream, and an upstream
// that answers at once makes it close the body unread. r.Body still holds the
// buffer then, so the budget stays charged until the request ends.
func TestBodyBudgetStaysChargedWhenTheUpstreamAnswersBeforeReadingTheBody(t *testing.T) {
	h := newHarness(t, nil)
	h.load(envelope(bodyLimitConfig(`http.request.uri.path eq "/upload" and http.request.body.json["role"] in {"admin"}`)))
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "chunk")
		w.(http.Flusher).Flush()
		<-release
	}
	payload := `{"role":"other","pad":"` + strings.Repeat("y", 100<<10) + `"}`
	resp := h.do("POST", "/upload", strings.NewReader(payload), "Content-Type", "application/json", "Expect", "100-continue")
	defer resp.Body.Close()
	// The transport closes the unread body once the response arrives; give it time to.
	time.Sleep(200 * time.Millisecond)
	if held := h.srv.edge.bodies.held.Load(); held < int64(len(payload)) {
		t.Fatalf("%d bytes held while the unread body is still referenced, want at least %d", held, len(payload))
	}
	unblock()
	if got := readBody(t, resp); got != "chunk" {
		t.Fatalf("body %q", got)
	}
	waitHeld(t, h, func(n int64) bool { return n == 0 }, "budget not returned after the response")
}

const (
	// decodedQueryRule blocks a SQL injection token anywhere in the query, in any
	// argument name or value, however the client percent-encoded or cased it once.
	decodedQueryRule = `http.request.uri.query.decoded wildcard "*pg_sleep*"`
	// decodedBodyRule blocks the same token anywhere in a login body, or a body the
	// edge cannot read as the upstream would.
	decodedBodyRule = `http.request.uri.path eq "/login" and (http.request.body.decoded wildcard "*pg_sleep*" or http.request.body.state in {"oversize" "unparsed"})`
)

// The decoded query is judged as the upstream's parser reads it: an encoded or
// upper-case token in an argument no rule names is seen, and a pair the upstream
// never reads, or a token it never decodes, is not.
func TestDecodedQueryRuleBlocksWhatTheUpstreamWouldRead(t *testing.T) {
	cases := []struct {
		name, target string
		status       int
		upstream     string // the query the upstream receives
	}{
		{"encoded upper-case token in an argument no rule names", "/search?sort=1%20AND%20PG%5FSLEEP%285%29", 403, ""},
		{"token in an argument name", "/search?q=1&pg%5Fsleep%285%29=1", 403, ""},
		{"token after a plus-encoded space", "/search?q=1+or+pg_sleep(5)", 403, ""},
		{"double-encoded token the upstream decodes once", "/search?q=%2570g_sleep%285%29", 200, "q=%2570g_sleep%285%29"},
		{"token in a pair with a semicolon", "/search?q=pg_sleep(5);x=1", 200, ""},
		{"token in a pair with a malformed escape", "/search?q=pg_sleep(5)%zz", 200, ""},
		{"token in a query over the pair limit", "/search?q=pg_sleep(5)" + strings.Repeat("&a=1", 10000), 200, ""},
		{"query without the token", "/search?q=shoes&page=2", 200, "q=shoes&page=2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.load(envelope(bodyConfig(decodedQueryRule)))
			resp := h.do("GET", tc.target, nil)
			if tc.status == 403 {
				edgeError(t, resp, 403, "forbidden")
				if h.lastApp != nil {
					t.Fatal("a blocked query reached the upstream")
				}
				return
			}
			if got := readBody(t, resp); resp.StatusCode != tc.status || got != "upstream ok" {
				t.Fatalf("status %d body %q, want %d from the upstream", resp.StatusCode, got, tc.status)
			}
			h.mu.Lock()
			got := h.lastApp.URL.RawQuery
			h.mu.Unlock()
			if got != tc.upstream {
				t.Fatalf("upstream query %q, want %q", got, tc.upstream)
			}
		})
	}
}

// GODEBUG changes how many pairs the proxy forwards. A rule sees a token exactly
// when the upstream would get it.
func TestDecodedQueryFollowsGosPairLimit(t *testing.T) {
	for _, tc := range []struct {
		name, limit string
		extra       int // pairs after the token
		status      int
	}{
		{"no limit forwards every pair, so the token is blocked", "0", 10000, 403},
		{"raised limit forwards every pair, so the token is blocked", "20000", 10000, 403},
		{"lowered limit forwards no pair, so nothing is blocked", "3", 2, 200},
		{"query within a lowered limit is blocked", "3", 1, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GODEBUG", "urlmaxqueryparams="+tc.limit)
			h := newHarness(t, nil)
			h.load(envelope(bodyConfig(decodedQueryRule)))
			resp := h.do("GET", "/search?q=pg%5Fsleep(5)"+strings.Repeat("&a=1", tc.extra), nil)
			if tc.status == 403 {
				edgeError(t, resp, 403, "forbidden")
				return
			}
			if got := readBody(t, resp); resp.StatusCode != tc.status || got != "upstream ok" {
				t.Fatalf("status %d body %q, want %d from the upstream", resp.StatusCode, got, tc.status)
			}
			if got := h.lastApp.URL.RawQuery; got != "" {
				t.Fatalf("upstream query %q, want none", got)
			}
		})
	}
}

// The decoded body holds every JSON key and value, unescaped, and every form
// pair, decoded, so a token anywhere in either is seen. A body the edge does not
// parse has no decoded text, so only the state term decides it.
func TestDecodedBodyRuleBlocksWhatTheUpstreamWouldRead(t *testing.T) {
	const jsonType, formType = "application/json", "application/x-www-form-urlencoded"
	cases := []struct {
		name, body, contentType string
		status                  int
		state                   string // so a token case can't pass on the state term
	}{
		{"JSON escape in a value", `{"q":"\u0070g_sleep(5)"}`, jsonType, 403, "ok"},
		{"JSON escape in a nested key", `{"a":{"\u0070g_sleep":true}}`, jsonType, 403, "ok"},
		{"token in an array value", `{"ids":[1,"PG_SLEEP(5)"]}`, jsonType, 403, "ok"},
		{"encoded form value", `q=1+AND+pg%5Fsleep%285%29`, formType, 403, "ok"},
		{"form name", `pg_sleep=1`, formType, 403, "ok"},
		{"JSON without the token", `{"q":"shoes"}`, jsonType, 200, "ok"},
		{"form without the token", `q=shoes`, formType, 200, "ok"},
		{"multipart body is unparsed and refused", "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\npg_sleep(5)\r\n--b--\r\n", "multipart/form-data; boundary=b", 403, "unparsed"},
		{"utf-16 form is not a state the rule refuses", `q=pg_sleep(5)`, formType + "; charset=utf-16", 200, "unsupported_charset"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
			h.load(envelope(bodyConfig(decodedBodyRule)))
			resp := h.do("POST", "/login", strings.NewReader(tc.body), "Content-Type", tc.contentType)
			if tc.status == 403 {
				edgeError(t, resp, 403, "forbidden")
				if h.lastApp != nil {
					t.Fatal("a blocked body reached the upstream")
				}
			} else if got := readBody(t, resp); resp.StatusCode != tc.status || got != "upstream ok" {
				t.Fatalf("status %d body %q, want %d from the upstream", resp.StatusCode, got, tc.status)
			}
			line := h.accessLines(1)[0]
			if line["edge.body_state"] != tc.state {
				t.Fatalf("body state %v, want %s", line["edge.body_state"], tc.state)
			}
			if fields := fmt.Sprint(line["edge.body_fields"]); !strings.Contains(fields, "http.request.body.decoded") {
				t.Fatalf("body fields %s, want the decoded body", fields)
			}
		})
	}
}

// A request header rule on the decoded query sees a token the client encoded, and
// the upstream gets the header it sets.
func TestDecodedQueryHeaderRuleSetsTheForwardedHeader(t *testing.T) {
	h := newHarness(t, nil)
	c := testConfig(1)
	c.RequestHeaderRules = []snapshot.HeaderRule{marker("sqli", decodedQueryRule, "X-Sqli-Suspect", "1")}
	h.load(envelope(c))
	for target, want := range map[string]string{"/search?q=pg%5Fsleep": "1", "/search?q=shoes": ""} {
		h.do("GET", target, nil).Body.Close()
		h.mu.Lock()
		got := h.lastApp.Header.Get("X-Sqli-Suspect")
		h.mu.Unlock()
		if got != want {
			t.Errorf("X-Sqli-Suspect for %s = %q, want %q", target, got, want)
		}
	}
}

// A request no decoded body condition is reached for is streamed as before: its
// body is not read, and its access line says nothing about one.
func TestBodyIsNotReadWhenNoRuleReachesADecodedBodyCondition(t *testing.T) {
	h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
	h.load(envelope(bodyConfig(decodedBodyRule)))
	got := h.recordBody()
	resp := h.do("POST", "/other", io.NopCloser(strings.NewReader("q=pg_sleep(5)")), "Content-Type", "application/x-www-form-urlencoded")
	if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if up := <-got; string(up.data) != "q=pg_sleep(5)" {
		t.Fatalf("upstream body %q", up.data)
	}
	if _, ok := h.accessLines(1)[0]["edge.body_state"]; ok {
		t.Fatal("access line names a body state for a body no rule read")
	}
}

// A config test of either decoded field gives the result live traffic gets.
func TestSimulateDecodedFieldsAgreeWithTheEdge(t *testing.T) {
	for _, tc := range []struct {
		name, rule, method, target, body, contentType string
		blocked                                       bool
	}{
		{"encoded token in the query", decodedQueryRule, "GET", "/search?sort=1%20AND%20PG%5FSLEEP%285%29", "", "", true},
		{"double-encoded token in the query", decodedQueryRule, "GET", "/search?q=%2570g_sleep%285%29", "", "", false},
		{"token in a query pair with a semicolon", decodedQueryRule, "GET", "/search?q=pg_sleep(5);x=1", "", "", false},
		{"JSON escape in the body", decodedBodyRule, "POST", "/login", `{"q":"\u0070g_sleep(5)"}`, "application/json", true},
		{"encoded form body token", decodedBodyRule, "POST", "/login", `q=pg%5Fsleep(5)`, "application/x-www-form-urlencoded", true},
		{"body without the token", decodedBodyRule, "POST", "/login", `{"q":"shoes"}`, "application/json", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var headers map[string][]string
			var hdr []string
			var rd io.Reader
			if tc.body != "" {
				headers = map[string][]string{"Content-Type": {tc.contentType}}
				hdr = []string{"Content-Type", tc.contentType}
				rd = strings.NewReader(tc.body)
			}
			res, err := Simulate(compiled(t, bodyConfig(tc.rule)), SimRequest{Method: tc.method, Host: "api.example.com", Target: tc.target, IP: "198.51.100.7", Body: tc.body, Headers: headers})
			if err != nil {
				t.Fatal(err)
			}
			h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
			h.load(envelope(bodyConfig(tc.rule)))
			resp := h.do(tc.method, tc.target, rd, hdr...)
			resp.Body.Close()
			if simBlocked, edgeBlocked := res.Rejected == "blocked", resp.StatusCode == 403; simBlocked != tc.blocked || edgeBlocked != tc.blocked {
				t.Fatalf("simulation rejected %q, edge status %d, want blocked = %v in both", res.Rejected, resp.StatusCode, tc.blocked)
			}
			// The body rule's state term must not be what decided it.
			if state := h.accessLines(1)[0]["edge.body_state"]; tc.body != "" && state != "ok" {
				t.Fatalf("edge body state %v, want ok", state)
			}
		})
	}
}

// Nothing reads the decoded body text once the request is forwarded, so its room
// is returned before then: while the response streams only the value a rule
// recorded stays counted. Invalid UTF-8 decodes to 3-byte U+FFFD, so that value
// is 3 times its bytes.
func TestBodyBudgetReturnsTheDecodedTextRoomBeforeForwarding(t *testing.T) {
	const big = 100 << 10
	for _, tc := range []struct {
		name, fill string
		times      int64
	}{
		{"ASCII value", "y", 1},
		{"invalid UTF-8 value", "\xff", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.load(envelope(bodyLimitConfig(`http.request.uri.path eq "/upload" and (http.request.body.decoded wildcard "*pg_sleep*" or http.request.body.json["note"] in {"x"} or http.request.body.state ne "ok")`)))
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			h.appHandler = func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, "chunk")
				w.(http.Flusher).Flush()
				<-release
			}
			payload := `{"note":"` + strings.Repeat(tc.fill, big) + `"}`
			resp := h.do("POST", "/upload", strings.NewReader(payload), "Content-Type", "application/json")
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			kept := tc.times * big
			waitHeld(t, h, func(n int64) bool { return n == kept }, "held other than the note value after the upstream read the body")
			unblock()
			if got := readBody(t, resp); got != "chunk" {
				t.Fatalf("body %q", got)
			}
			waitHeld(t, h, func(n int64) bool { return n == 0 }, "budget not returned after the response")
		})
	}
}

// A budget that holds the buffered body but not the room its decoded text and a
// wildcard's copy of it can need reports oversize with no values, as when it fills mid-read, so a state
// guard can refuse the body and a rule on the text alone lets it through whole.
func TestBodyBudgetTooSmallForTheDecodedTextReportsOversize(t *testing.T) {
	payload := `{"q":"pg_sleep(5)"}`
	size := int64(len(payload))
	for _, tc := range []struct {
		name, rule string
		room       int64 // budget left once the body is read
		status     int
	}{
		{"a state guard refuses it", decodedBodyRule, 0, 403},
		{"a rule on the decoded text alone sees no text", `http.request.uri.path eq "/login" and http.request.body.decoded wildcard "*pg_sleep*"`, 0, 200},
		{"room for the text but not for a copy of it is too small", decodedBodyRule, size, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, map[string]string{"LOG_SAMPLE_RATE": "1"})
			// The buffer is the body and the byte that lets the read see EOF.
			h.srv.edge.bodies.max = size + 1 + tc.room
			h.load(envelope(bodyConfig(tc.rule)))
			got := h.recordBody()
			resp := h.do("POST", "/login", strings.NewReader(payload), "Content-Type", "application/json")
			if tc.status == 403 {
				edgeError(t, resp, 403, "forbidden")
				if h.lastApp != nil {
					t.Fatal("a refused body reached the upstream")
				}
			} else {
				if body := readBody(t, resp); resp.StatusCode != 200 || body != "upstream ok" {
					t.Fatalf("status %d body %q, want the upstream's answer", resp.StatusCode, body)
				}
				if up := <-got; string(up.data) != payload {
					t.Fatalf("upstream got %d bytes, want the %d sent", len(up.data), len(payload))
				}
			}
			if state := h.accessLines(1)[0]["edge.body_state"]; state != "oversize" {
				t.Fatalf("body state %v, want oversize", state)
			}
			waitHeld(t, h, func(n int64) bool { return n == 0 }, "budget not returned after the response")
		})
	}
}

// The room for the decoded text is returned before forwarding when no rule built
// the text either: a policy whose decoded body rule is on another route holds only the
// values the request's own body rule reads while the response streams.
func TestBodyBudgetHoldsNoDecodedTextForARequestNoDecodedRuleReads(t *testing.T) {
	const big = 100 << 10
	h := newHarness(t, nil)
	c := bodyLimitConfig(`http.request.uri.path eq "/upload" and http.request.body.json["note"] in {"x"}`)
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "sqli", Expression: mustParse(`http.request.uri.path eq "/search" and (http.request.body.decoded wildcard "*pg_sleep*" or http.request.body.state ne "ok")`), Settings: snapshot.Settings{Block: new("block")}})
	h.load(envelope(c))
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "chunk")
		w.(http.Flusher).Flush()
		<-release
	}
	resp := h.do("POST", "/upload", strings.NewReader(`{"note":"`+strings.Repeat("y", big)+`"}`), "Content-Type", "application/json")
	defer resp.Body.Close()
	waitHeld(t, h, func(n int64) bool { return n == big }, "more than the note value held after the upstream read the body")
	unblock()
	if got := readBody(t, resp); got != "chunk" {
		t.Fatalf("body %q", got)
	}
	waitHeld(t, h, func(n int64) bool { return n == 0 }, "budget not returned after the response")
}
