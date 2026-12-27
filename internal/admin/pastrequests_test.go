package admin

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// pastes checks the attack rule of attackDraft on lines of the access log.
func pastes(t *testing.T, c *client, lines string) pastAnswer {
	t.Helper()
	resp := c.do("POST", "/api/past-requests", map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack", "lines": lines})
	if resp.StatusCode != 200 {
		t.Fatalf("check: %d %s", resp.StatusCode, body(resp))
	}
	return decode[pastAnswer](t, resp)
}

// logBuffer is what an edge wrote to its log.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) access() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.DeleteFunc(strings.Split(l.b.String(), "\n"), func(s string) bool { return !strings.Contains(s, `"msg":"access"`) })
}

// A person pastes what a real edge logged, and sees what a rule nobody has
// published would have done with it. Nothing is stored, so nothing is audited.
func TestPastRequestsOfLinesARealEdgeWrote(t *testing.T) {
	h, pub, _ := banHarness(t)
	h.user("root2", "admin")
	var log logBuffer
	start, get := realEdgesLogging(t, h, h.signedIn("root2"), slog.New(slog.NewJSONHandler(&log, nil)))
	e := start("edge-a")
	for _, path := range []string{"/search?q=1%3B%20WAITFOR%20DELAY%201", "/search?q=shoes", "/search?q=" + strings.Repeat("a", 3000), "/a%00b"} {
		get(e, path)
	}
	waitFor(t, func() bool { return len(log.access()) == 4 })
	before := len(h.actions())
	a := pastes(t, pub, "\n"+strings.Join(log.access(), "\r\n")+"\nnot a line\n")
	if a.Checked != 3 || a.Early != 1 || a.Unusable != 1 || a.Counts["would_block"] != 1 || a.Counts["matched"] != 1 || a.Counts["unmatched"] != 1 || a.Counts["unknown"] != 1 {
		t.Fatalf("answer %+v", a)
	}
	if len(a.Conditions) != 2 || len(a.Examples) != 3 {
		t.Fatalf("answer %+v", a)
	}
	i := slices.IndexFunc(a.Examples, func(x edge.CaptureExample) bool { return x.Class == "change" })
	if x := a.Examples[i]; x.Change != "block" || x.By != "attack" || x.Why[0].Text.Match != "WAITFOR DELAY" || !strings.Contains(string(x.Line), `"url.query":"q=1%3B%20WAITFOR%20DELAY%201"`) {
		t.Fatalf("example %+v", x)
	}
	if after := len(h.actions()); after != before {
		t.Fatalf("%d audit rows more", after-before)
	}
}

// The policy version on a line tells what the rule did then, also for what no
// line holds. A version this deployment has not is no reason to fail.
func TestPastRequestsReadTheVersionOfTheLine(t *testing.T) {
	h, pub, _ := banHarness(t)
	publishes(t, pub, false, func(c *snapshot.Config) {
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "body", Expression: mustParse(`http.request.body.decoded contains "x"`), Settings: snapshot.Settings{Block: new("block")}})
	})
	active, err := h.s.loadVersion(t.Context(), h.db, 2)
	if err != nil {
		t.Fatal(err)
	}
	line := func(version int64) string {
		b, _ := json.Marshal(map[string]any{"time": "2026-12-27T01:02:03Z", "http.request.method": "POST", "server.address": "api.example.com", "url.path": "/a", "http.response.status_code": 403, "edge.action": "blocked", "client.address": "198.51.100.7", "edge.config_version": version, "edge.matched_rules": []any{map[string]any{"rule": "body", "type": "access", "result": "blocked"}}})
		return string(b)
	}
	a := decode[pastAnswer](t, pub.do("POST", "/api/past-requests", map[string]any{"config": &active.Config, "phase": "config", "rule": "body", "lines": line(active.Version) + "\n" + line(active.Version+50)}))
	if a.Counts["matched"] != 1 || a.Counts["unknown"] != 1 || a.Counts["refused"] != 1 {
		t.Fatalf("answer %+v", a)
	}
}

func TestPastRequestsAreRefused(t *testing.T) {
	h, pub, e := banHarness(t)
	h.user("eve", "editor")
	bot := h.client() // a token that may publish, but not read traffic
	bot.token = decode[map[string]string](t, h.signedIn("root").do("POST", "/api/tokens", map[string]any{"name": "ci", "kind": "user", "scopes": []string{"config.read", "config.publish"}, "expires_in": "1h"}))["token"]
	bad := attackDraft()
	bad.ConfigRules[2].Expression = mustParse(`http.request.uri.path eq "no slash"`)
	with := func(k string, v any) map[string]any {
		m := map[string]any{"config": attackDraft(), "phase": "config", "rule": "attack", "lines": "{}"}
		m[k] = v
		return m
	}
	for _, tc := range []struct {
		name string
		c    *client
		in   map[string]any
		want int
	}{
		{"no permission to publish", h.signedIn("eve"), with("lines", "{}"), 403},
		{"a token that can't read traffic", bot, with("lines", "{}"), 403},
		{"an edge's token", e, with("lines", "{}"), 403},
		{"no lines", pub, with("lines", " \n\n"), 422},
		{"more than 100 lines", pub, with("lines", strings.Repeat("{}\n", 101)), 422},
		{"no config", pub, with("config", nil), 422},
		{"a draft that doesn't compile", pub, with("config", bad), 422},
		{"a rule the draft doesn't have", pub, with("rule", "nope"), 422},
		{"a field nobody knows", pub, with("x", 1), 400},
	} {
		t.Run(tc.name, func(t *testing.T) { status(t, tc.c.do("POST", "/api/past-requests", tc.in), tc.want) })
	}
	if a := pastes(t, pub, strings.Repeat("{}\n", 100)); a.Unusable != 100 || a.Checked != 0 || a.Examples == nil {
		t.Fatalf("answer %+v", a)
	}
}
