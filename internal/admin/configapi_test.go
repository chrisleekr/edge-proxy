package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

func TestDraftLifecycle(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	h.user("vera", "viewer")
	ed := h.signedIn("ed")
	// Before anything is saved or published, the draft is the starter.
	first := decode[struct {
		Config   snapshot.Config
		Revision int64
	}](t, ed.do("GET", "/api/draft", nil))
	if first.Revision != 0 || len(first.Config.Global.Responses) != 9 || first.Config.RateLimitRules != nil {
		t.Fatalf("first draft %+v", first)
	}
	t.Run("the draft lists no autopilot rules before any are published", func(t *testing.T) {
		raw := decode[map[string]json.RawMessage](t, ed.do("GET", "/api/draft", nil))
		if string(raw["overlay"]) != "[]" || string(raw["adopted"]) != "[]" {
			t.Fatalf("overlay %s, adopted %s", raw["overlay"], raw["adopted"])
		}
	})
	status(t, ed.save("", testConfig()), 428)
	resp := ed.save(`"0"`, testConfig(), adminTest)
	if resp.Header.Get("ETag") != `"1"` {
		t.Fatalf("etag %q", resp.Header.Get("ETag"))
	}
	saved := decode[struct {
		Revision    int64
		TestResults []TestResult `json:"test_results"`
	}](t, resp)
	if saved.Revision != 1 || len(saved.TestResults) != 1 || !saved.TestResults[0].Pass {
		t.Fatalf("saved %+v", saved)
	}

	t.Run("a stale revision is refused", func(t *testing.T) {
		status(t, ed.save(`"0"`, testConfig()), 412)
	})
	t.Run("an invalid config is never saved", func(t *testing.T) {
		bad := testConfig()
		bad.RateLimitRules[0].Limit = 0
		bad.ConfigRules[0].Settings.CORSPolicy = new("billing")
		resp := ed.save(`"1"`, bad)
		p := decode[problem](t, resp)
		paths := []string{}
		for _, e := range p.Errors {
			paths = append(paths, e.Path)
		}
		if resp.StatusCode != 422 || !slices.Contains(paths, "config.rate_limit_rules[0].limit") || !slices.Contains(paths, "config.config_rules[0].settings.cors_policy") {
			t.Fatalf("%d %+v", resp.StatusCode, p)
		}
		if ed.revision() != `"1"` {
			t.Fatal("invalid config changed the draft")
		}
	})
	t.Run("a rule that does not decode is named with its path", func(t *testing.T) {
		for name, edit := range map[string]func(r map[string]any){
			"a duration in words": func(r map[string]any) { r["period"] = "1 minute" },
			"a misspelled field":  func(r map[string]any) { r["limt"] = 10 },
		} {
			t.Run(name, func(t *testing.T) {
				var cfg map[string]any
				raw, _ := json.Marshal(testConfig())
				if err := json.Unmarshal(raw, &cfg); err != nil {
					t.Fatal(err)
				}
				edit(cfg["rate_limit_rules"].([]any)[0].(map[string]any))
				resp := ed.do("PUT", "/api/draft", map[string]any{"config": cfg, "tests": []any{}}, "If-Match", `"1"`)
				p := decode[problem](t, resp)
				if resp.StatusCode != 400 || len(p.Errors) != 1 || p.Errors[0].Path != "config.rate_limit_rules[0]" {
					t.Fatalf("%d %+v", resp.StatusCode, p)
				}
			})
		}
	})
	t.Run("a failing test is saved but reported", func(t *testing.T) {
		wrong := adminTest
		wrong.Expect.Settings = map[string]any{"upstream_timeout": "5s"}
		res := decode[struct {
			TestResults []TestResult `json:"test_results"`
		}](t, ed.save(`"1"`, testConfig(), wrong))
		if res.TestResults[0].Pass || !strings.Contains(res.TestResults[0].Failures[0], `settings.upstream_timeout: want 5s, got 1s`) {
			t.Fatalf("results %+v", res.TestResults)
		}
	})
	t.Run("viewers can't edit", func(t *testing.T) {
		status(t, h.signedIn("vera").save(`"2"`, testConfig()), 403)
	})
	t.Run("saves are audited with field changes", func(t *testing.T) {
		c := testConfig()
		c.RateLimitRules[0].Limit = 5
		status(t, ed.save(`"2"`, c, adminTest), 200)
		var details string
		if err := h.db.QueryRow(t.Context(), "SELECT details::text FROM audit_events WHERE action = 'config.save' ORDER BY seq DESC LIMIT 1").Scan(&details); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(details, `"path":"limit","before":10,"after":5`) {
			t.Fatalf("details %s", details)
		}
	})
}

func TestPublish(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	h.user("ed", "editor")
	pub := h.signedIn("pub")
	status(t, pub.save(`"0"`, testConfig(), adminTest), 200)

	status(t, h.signedIn("ed").publishDraft("not allowed"), 403)
	status(t, pub.publishDraft(""), 422)
	status(t, pub.do("POST", "/api/publish", map[string]string{"message": "stale"}, "If-Match", `"0"`), 412)
	resp := pub.publishDraft("Initial policy")
	if v := decode[map[string]int64](t, resp)["version"]; v != 1 {
		t.Fatalf("version %d", v)
	}

	t.Run("failing tests block publish", func(t *testing.T) {
		wrong := adminTest
		wrong.Expect.ConfigRules = &[]string{}
		status(t, pub.save(pub.revision(), testConfig(), wrong), 200)
		resp := pub.publishDraft("broken")
		if p := decode[problem](t, resp); resp.StatusCode != 422 || len(p.Tests) != 1 || p.Tests[0].Pass {
			t.Fatalf("%d %+v", resp.StatusCode, p)
		}
	})
	t.Run("a second publish supersedes the first", func(t *testing.T) {
		c := testConfig()
		c.RateLimitRules[0].Limit = 5
		status(t, pub.save(pub.revision(), c, adminTest), 200)
		status(t, pub.publishDraft("Tighten login"), 201)
		list := decode[[]versionRow](t, pub.do("GET", "/api/versions", nil))
		if len(list) != 2 || list[0].Status != "active" || list[1].Status != "superseded" || list[0].ChangeSummary != "1 rule changed" || list[0].Author != "user:pub" {
			t.Fatalf("versions %+v", list)
		}
		v2 := decode[versionRow](t, pub.do("GET", "/api/versions/2", nil))
		if v2.Config.Version != 2 || v2.Config.RateLimitRules[0].Limit != 5 || len(v2.TestResults) != 1 {
			t.Fatalf("version 2 %+v", v2)
		}
	})
	if got := h.actions(); !slices.Contains(got, "config.publish version 1") || !slices.Contains(got, "config.publish version 2") {
		t.Fatalf("audit %v", got)
	}
}

// A publish that turns a kill switch on or off says so in its audit row,
// so the activity page and the traffic chart can mark it; one that leaves
// it alone does not.
func TestPublishAuditsKillSwitchChange(t *testing.T) {
	_, pub := published(t) // version 1, kill switch off
	c := testConfig()
	c.KillSwitch.RateLimit = true
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("turn rate limiting off"), 201)
	c.RateLimitRules[0].Limit = 5
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("tighten login"), 201)
	status(t, pub.do("POST", "/api/versions/1/revert", map[string]string{"reason": "rate limiting back on"}), 201)
	events := decode[[]struct {
		Action, Target string
		Details        map[string]any
	}](t, pub.do("GET", "/api/audit", nil))
	got := map[string]any{}
	for _, e := range events {
		if e.Action == "config.publish" || e.Action == "config.revert" {
			got[e.Target] = e.Details["kill_switch"]
		}
	}
	for _, tc := range []struct {
		name, target string
		want         any
	}{
		{"the first version with the switch off says nothing", "version 1", nil},
		{"turning rate limiting off records the new switch", "version 2", map[string]any{"rate_limit": true, "auth": false}},
		{"a publish that leaves the switch alone says nothing", "version 3", nil},
		{"a revert that turns it back records the new switch", "version 4", map[string]any{"rate_limit": false, "auth": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if fmt.Sprint(got[tc.target]) != fmt.Sprint(tc.want) {
				t.Fatalf("%s kill_switch = %v, want %v", tc.target, got[tc.target], tc.want)
			}
		})
	}
}

// A fresh install publishes the starter draft as served, with no edit
// first, so edges get a policy and become ready.
func TestPublishStarterDraft(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	starter := decode[struct {
		Config snapshot.Config
		Tests  []ConfigTest
	}](t, pub.do("GET", "/api/draft", nil))
	status(t, pub.save(`"0"`, &starter.Config, starter.Tests...), 200)
	if v := decode[map[string]int64](t, pub.publishDraft("Starter policy"))["version"]; v != 1 {
		t.Fatalf("version %d", v)
	}
}

// A keys URL on a private address is refused by the SSRF guard, and the save
// says why in words, naming the setting that would allow it.
func TestSaveExplainsAPrivateKeysURL(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	c := testConfig()
	c.Auth = snapshot.Auth{Issuers: []snapshot.Issuer{{ID: "corp", Issuer: "https://auth.example.com/", Audiences: []string{"api"}, JWKSURL: "https://10.255.255.1/jwks", Algorithm: "RS256"}}, DefaultAccepted: []string{"corp"}}
	resp := pub.save(`"0"`, c)
	if b := body(resp); resp.StatusCode != 200 || !strings.Contains(b, "the keys URL is a private address") || !strings.Contains(b, "JWKS_ALLOWED_HOSTS") || strings.Contains(b, "dial tcp") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}

// An issuer whose keys were never fetched blocks publish, unless a reason
// is given. Usually it's a mistyped JWKS URL.
func TestPublishWithoutIssuerKeys(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	c := testConfig()
	c.Auth = snapshot.Auth{Issuers: []snapshot.Issuer{{ID: "corp", Issuer: "https://auth.example.com/", Audiences: []string{"api"}, JWKSURL: "https://auth.example.com/jwks", Algorithm: "RS256"}}, DefaultAccepted: []string{"corp"}}
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "orders", Expression: mustParse(`starts_with(http.request.uri.path, "/orders")`), Settings: snapshot.Settings{Auth: &snapshot.AuthSetting{Mode: "required"}}})
	status(t, pub.save(`"0"`, c), 200)
	resp := pub.publishDraft("Protect orders")
	if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, "corp, whose JWKS has never been fetched") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	status(t, pub.publishDraft("Protect orders", "override_reason", "IdP is down, publishing anyway"), 201)
	if v := decode[versionRow](t, pub.do("GET", "/api/versions/1", nil)); v.OverrideReason == nil || *v.OverrideReason != "IdP is down, publishing anyway" {
		t.Fatalf("override %v", v.OverrideReason)
	}
	// Every draft save tries to fetch missing keys, a copy of an old version
	// as much as an edit.
	if b := body(pub.do("POST", "/api/versions/1/copy-to-draft", nil, "If-Match", pub.revision())); !strings.Contains(b, "keys could not be fetched") {
		t.Fatalf("copy to draft: %s", b)
	}
	// Once keys exist, no override is needed.
	if _, err := h.db.Exec(t.Context(), "INSERT INTO jwks_keys VALUES ('corp', 'https://auth.example.com/jwks', now(), '{}')"); err != nil {
		t.Fatal(err)
	}
	status(t, pub.publishDraft("Again"), 201)
}

func TestRevert(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	h.user("ed", "editor")
	pub := h.signedIn("pub")
	v1 := testConfig()
	v1.ConfigRules[0].Expression = mustParse(`starts_with(http.request.uri.path, "/admin/") and ip.src.country ne "XX"`)
	status(t, pub.save(`"0"`, v1, adminTest), 200)
	status(t, pub.publishDraft("v1"), 201)
	c := clone(v1)
	c.RateLimitRules[0].Limit = 1
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("v2 too tight"), 201)

	status(t, h.signedIn("ed").do("POST", "/api/versions/1/revert", map[string]string{"reason": "x"}), 403)
	status(t, pub.do("POST", "/api/versions/1/revert", map[string]string{}), 422)
	resp := pub.do("POST", "/api/versions/1/revert", map[string]string{"reason": "Login limit locked users out"})
	if v := decode[map[string]int64](t, resp)["version"]; v != 3 {
		t.Fatalf("version %d", v)
	}
	v3 := decode[versionRow](t, pub.do("GET", "/api/versions/3", nil))
	if v3.Source != "revert" || *v3.BasedOn != 1 || v3.Config.RateLimitRules[0].Limit != 10 || v3.Status != "active" || v3.Message != "Login limit locked users out" {
		t.Fatalf("v3 %+v", v3)
	}

	t.Run("the draft can't silently undo the revert", func(t *testing.T) {
		resp := pub.publishDraft("publish the old draft")
		if b := body(resp); resp.StatusCode != 409 || !strings.Contains(b, "rebase") {
			t.Fatalf("%d %s", resp.StatusCode, b)
		}
	})
	t.Run("rebase applies the draft on top of the revert", func(t *testing.T) {
		view := decode[struct {
			Conflicts []string
			Result    snapshot.Config
		}](t, pub.do("GET", "/api/draft/rebase", nil))
		// The draft didn't change the login rule since v2, so the revert's
		// version is kept.
		if len(view.Conflicts) != 0 || view.Result.RateLimitRules[0].Limit != 10 {
			t.Fatalf("view %+v", view)
		}
		status(t, pub.do("POST", "/api/draft/rebase", nil, "If-Match", pub.revision()), 200)
		status(t, pub.do("GET", "/api/draft/rebase", nil), 409)
		status(t, pub.publishDraft("after the revert"), 201)
	})
	t.Run("a version that no longer fits the deployment can't be restored", func(t *testing.T) {
		// The CDN in front no longer sends a viewer country, which v1 uses.
		e := baseEnv("unused")
		e["CLIENT_IP_SOURCE"] = "remote_addr"
		cfg, err := LoadConfig(env(e))
		if err != nil {
			t.Fatal(err)
		}
		h.s.cfg.Deployment = cfg.Deployment
		resp := pub.do("POST", "/api/versions/1/revert", map[string]string{"reason": "go back"})
		if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, "config.config_rules[0].expression") {
			t.Fatalf("%d %s", resp.StatusCode, b)
		}
	})
}

// A revert started after publish checked the draft's base must wait for
// that publish, and then land on top of it. Were the revert to commit in
// between, publishing the draft would silently undo it.
func TestPublishRechecksBaseUnderLock(t *testing.T) {
	h, pub := published(t) // version 1
	c := testConfig()
	c.RateLimitRules[0].Limit = 5
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("v2 too tight"), 201)
	c.RateLimitRules[0].Limit = 3
	status(t, pub.save(pub.revision(), c, adminTest), 200) // a draft based on version 2

	reverted := make(chan reply, 1)
	// The hook runs on the server's goroutine, where t.Fatal may not; the
	// test reads hookErr once publishDraft returns.
	var hookErr error
	h.s.afterBaseCheck = func() {
		go func() {
			reverted <- pub.send("POST", "/api/versions/1/revert", map[string]string{"reason": "Login limit locked users out"})
		}()
		// Wait until the revert either finished, which the publish lock
		// should prevent, or is waiting on that lock.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if len(reverted) > 0 {
				return
			}
			var waiting bool
			if err := h.db.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&waiting); err != nil {
				hookErr = err
				return
			} else if waiting {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		hookErr = errors.New("the revert never waited on the publish lock")
	}
	resp := pub.publishDraft("tighter still")
	if hookErr != nil {
		t.Fatal(hookErr)
	}
	if b := body(resp); resp.StatusCode != 201 {
		t.Fatalf("the draft's publish got %d %s", resp.StatusCode, b)
	}
	if got := <-reverted; got.err != nil || got.code != 201 {
		t.Fatalf("the revert got %d %v", got.code, got.err)
	}
	list := decode[[]versionRow](t, pub.do("GET", "/api/versions", nil))
	if len(list) != 4 || list[0].Source != "revert" || list[0].Status != "active" || list[1].Source != "manual" || list[1].Message != "tighter still" {
		t.Fatalf("versions %+v", list)
	}
}

// reply is a request's status, or the error that stopped it.
type reply struct {
	code int
	err  error
}

// send is do for a goroutine other than the test's: it reports a failed
// request instead of calling t.Fatal, which only the test goroutine may.
func (c *client) send(method, path string, in any, headers ...string) reply {
	b, err := json.Marshal(in)
	if err != nil {
		return reply{err: err}
	}
	req, err := http.NewRequest(method, c.h.srv.URL+path, bytes.NewReader(b))
	if err != nil {
		return reply{err: err}
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.c.Do(req)
	if err != nil {
		return reply{err: err}
	}
	_ = resp.Body.Close()
	return reply{code: resp.StatusCode}
}

// advisoryWaiters is how many transactions wait on an advisory lock.
func advisoryWaiters(t *testing.T, h *harness) int {
	t.Helper()
	var n int
	if err := h.db.QueryRow(t.Context(), `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A first save, with no draft row to lock, waits for a publish in
// progress, so the active version it records as its base can't be
// superseded before it commits. The publish here is refused and rolls
// back: one that commits creates the draft, and the save is then stale.
func TestFirstSaveWaitsForPublish(t *testing.T) {
	h := newHarness(t) // nothing published, so no draft row
	h.user("pub", "admin")
	pub := h.signedIn("pub")
	ctx := t.Context()
	publishing, err := h.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = publishing.Rollback(ctx) }()
	if _, err := publishing.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", publishLock); err != nil {
		t.Fatal(err)
	}
	saved := make(chan reply, 1)
	go func() {
		saved <- pub.send("PUT", "/api/draft", map[string]any{"config": testConfig(), "tests": []ConfigTest{}}, "If-Match", `"0"`)
	}()
	waitFor(t, func() bool { return len(saved) > 0 || advisoryWaiters(t, h) == 1 })
	if len(saved) > 0 {
		t.Fatalf("the save finished during the publish: %+v", <-saved)
	}
	if err := publishing.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-saved; got.err != nil || got.code != 200 {
		t.Fatalf("the save got %d %v", got.code, got.err)
	}
}

// A first save that waited for the publish lock while an import or revert
// created the draft is stale. It must not then wait for the draft row:
// autopilot's publish locks that row once it is committed, then waits for
// the publish lock this save holds.
func TestFirstSaveRefusesDraftCreatedWhileWaiting(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "admin")
	pub := h.signedIn("pub")
	ctx := t.Context()
	// The import holds the publish lock at session level, so it outlasts the
	// commit that makes the draft visible. That splits the commit, letting
	// autopilot lock the new row before the save, queued first, takes the
	// publish lock: an order a real commit allows, made deterministic.
	conn, err := h.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	defer func() { _, _ = conn.Exec(ctx, "SELECT pg_advisory_unlock_all()") }()
	importing, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = importing.Rollback(ctx) }()
	if _, err := importing.Exec(ctx, "SELECT pg_advisory_lock($1)", publishLock); err != nil {
		t.Fatal(err)
	}
	saved := make(chan reply, 1)
	go func() {
		saved <- pub.send("PUT", "/api/draft", map[string]any{"config": testConfig(), "tests": []ConfigTest{}}, "If-Match", `"0"`)
	}()
	waitFor(t, func() bool { return len(saved) > 0 || advisoryWaiters(t, h) == 1 })
	// The import starts the draft, as publishTx does, and commits.
	if _, err := importing.Exec(ctx, "INSERT INTO config_draft (config, updated_by) VALUES ($1, 'user:importer')", testConfig()); err != nil {
		t.Fatal(err)
	}
	if err := importing.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	other, err := h.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(ctx) }()
	if _, err := other.Exec(ctx, "SELECT 1 FROM config_draft FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	locked := make(chan error, 1)
	go func() {
		_, err := other.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", publishLock)
		locked <- err
	}()
	waitFor(t, func() bool { return advisoryWaiters(t, h) == 2 })
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", publishLock); err != nil {
		t.Fatal(err)
	}
	if got := <-saved; got.err != nil || got.code != 412 {
		t.Fatalf("the save got %d %v", got.code, got.err)
	}
	if err := <-locked; err != nil {
		t.Fatalf("the other publish failed: %v", err)
	}
}

// A file with no tests is a config with no tests.
func TestImportWithoutTests(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	status(t, pub.do("POST", "/api/import", map[string]any{"config": testConfig(), "message": "Promote from staging"}), 201)
}

// A first save is stale once an import or revert has published since the
// draft was read. Taken as current, it would record the new version as its
// base, and the next publish would quietly put back the rules read before.
func TestFirstSaveAfterImportIsStale(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	if got := pub.revision(); got != `"0"` {
		t.Fatalf("revision %s, want no draft yet", got)
	}
	status(t, pub.do("POST", "/api/import", map[string]any{"config": testConfig(), "tests": []ConfigTest{adminTest}, "message": "Promote from staging"}), 201)
	status(t, pub.save(`"0"`, snapshot.Starter()), 412)
	if d := pub.draft(); d.Revision != 1 || d.BaseVersion == nil || *d.BaseVersion != 1 || !slices.Equal(rateLimitIDs(d.Config), []string{"login"}) {
		t.Fatalf("draft revision %d based on %v, rules %v", d.Revision, d.BaseVersion, rateLimitIDs(d.Config))
	}
}

func TestCopyToDraftAndHistory(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	status(t, pub.save(`"0"`, testConfig()), 200)
	status(t, pub.publishDraft("v1"), 201)
	c := testConfig()
	c.RateLimitRules[0].Limit = 3
	status(t, pub.save(pub.revision(), c), 200)
	status(t, pub.publishDraft("v2"), 201)
	c.RateLimitRules = nil
	status(t, pub.save(pub.revision(), c), 200)
	status(t, pub.publishDraft("v3 drop login limit"), 201)

	hist := decode[[]struct {
		Version int64
		Rule    map[string]any
	}](t, pub.do("GET", "/api/rules/login/history", nil))
	if len(hist) != 3 || hist[0].Rule["limit"] != 10.0 || hist[1].Rule["limit"] != 3.0 || hist[2].Rule != nil || hist[0].Rule["expression"] != `http.request.uri.path eq "/login"` {
		t.Fatalf("history %+v", hist)
	}
	status(t, pub.do("POST", "/api/versions/1/copy-to-draft", nil, "If-Match", `"9"`), 412)
	status(t, pub.do("POST", "/api/versions/1/copy-to-draft", nil, "If-Match", pub.revision()), 200)
	d := decode[struct {
		Config      snapshot.Config
		BaseVersion int64 `json:"base_version"`
	}](t, pub.do("GET", "/api/draft", nil))
	if len(d.Config.RateLimitRules) != 1 || d.BaseVersion != 3 {
		t.Fatalf("draft %+v", d)
	}
	diff := decode[struct {
		Diff    Diff
		Summary string
	}](t, pub.do("GET", "/api/diff/3/draft", nil))
	if diff.Summary != "1 rule added" || !slices.Equal(diff.Diff.Phases["rate_limit_rules"].Added, []string{"login"}) {
		t.Fatalf("diff %+v", diff)
	}
	raw := decode[map[string]string](t, pub.do("GET", "/api/diff/1/2?view=raw", nil))
	if !strings.Contains(raw["a"], `"limit": 10`) || !strings.Contains(raw["b"], `"limit": 3`) {
		t.Fatalf("raw %v", raw)
	}
	for _, path := range []string{"/api/diff/1/9", "/api/diff/x/1", "/api/diff/1/2?view=yaml", "/api/versions/x"} {
		if resp := pub.do("GET", path, nil); resp.StatusCode < 400 {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
}

func TestSimulateAndExpressionHelpers(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	status(t, ed.do("POST", "/api/tests/run", nil), 404)
	status(t, ed.save(`"0"`, testConfig(), adminTest), 200)

	sim := decode[SimView](t, ed.do("POST", "/api/simulate", map[string]any{"request": TestRequest{Method: "POST", Host: "api.example.com", Path: "/login"}}))
	if !slices.Equal(sim.RateLimitRules, []string{"login"}) {
		t.Fatalf("simulate %+v", sim)
	}
	if res := decode[[]TestResult](t, ed.do("POST", "/api/tests/run", nil)); len(res) != 1 || !res[0].Pass {
		t.Fatalf("tests %+v", res)
	}
	// A mistyped IP is reported against its field, so the form shows it there.
	if bad := decode[problem](t, ed.do("POST", "/api/simulate", map[string]any{"request": TestRequest{Host: "api.example.com", Path: "/", IP: "not-an-ip"}})); bad.Status != 422 ||
		len(bad.Errors) != 1 || bad.Errors[0].Path != "request.ip" {
		t.Fatalf("bad ip %+v", bad)
	}

	type op struct {
		Name  string
		Types []string
	}
	schema := decode[struct {
		Fields []struct {
			Name       string
			Available  bool
			Exact      bool
			Phases     []string
			Deprecated bool
			ListKind   string   `json:"list_kind"`
			ListOps    []string `json:"list_ops"`
			ListExact  bool     `json:"list_exact"`
		}
		Operators []op
	}](t, ed.do("GET", "/api/expr/schema", nil))
	avail, exact, deprecated := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, f := range schema.Fields {
		avail[f.Name], exact[f.Name], deprecated[f.Name] = f.Available, f.Exact, f.Deprecated
	}
	// The rule editor offers a value list only for a field that holds one, with the
	// operators that take it.
	for _, tc := range []struct {
		field, kind string
		exact       bool
		ops         int
	}{{"http.user_agent", "User agents", false, 11}, {"ip.src.country", "Countries", true, 2}, {"ip.src", "", false, 0}, {"client.ip_lists", "", false, 0}, {expr.QueryDecodedField, "Decoded query", false, 11}, {expr.BodyDecodedField, "Decoded body", false, 11}} {
		i := slices.IndexFunc(schema.Fields, func(f struct {
			Name       string
			Available  bool
			Exact      bool
			Phases     []string
			Deprecated bool
			ListKind   string   `json:"list_kind"`
			ListOps    []string `json:"list_ops"`
			ListExact  bool     `json:"list_exact"`
		}) bool {
			return f.Name == tc.field
		})
		if f := schema.Fields[i]; f.ListKind != tc.kind || f.ListExact != tc.exact || len(f.ListOps) != tc.ops {
			t.Fatalf("schema value list for %s = %q exact %v ops %v", tc.field, f.ListKind, f.ListExact, f.ListOps)
		}
	}
	// The builder hides client.denylisted in favour of client.ip_lists; rules
	// that already use it still run.
	if !deprecated["client.denylisted"] || deprecated["client.ip_lists"] || deprecated["http.host"] {
		t.Fatalf("schema deprecated flags %v", deprecated)
	}
	// The cloudfront preset has country but not continent, and without
	// VERIFIED_BOT_SOURCES the verified crawler flag is unavailable.
	if !avail["ip.src.country"] || avail["ip.src.continent"] || avail["client.verified_bot"] || slices.ContainsFunc(schema.Operators, func(o op) bool { return o.Name == "matches" }) {
		t.Fatalf("schema availability %v", avail)
	}
	// Signal names are matched whole, so the UI offers only exact operators.
	if !exact["client.signals"] {
		t.Fatalf("client.signals is not exact: %v", exact)
	}
	// The UI picks operators by these type names.
	if gt := schema.Operators[slices.IndexFunc(schema.Operators, func(o op) bool { return o.Name == "gt" })]; !slices.Equal(gt.Types, []string{"int"}) {
		t.Fatalf("gt types %v", gt.Types)
	}

	// The rule editor offers only these, so a choice can't be misspelled.
	choices := decode[struct {
		Rules struct {
			Algorithms []string
			KeyKinds   []struct {
				Name  string
				Named bool
			} `json:"key_kinds"`
			MaxKeyParts   int `json:"max_key_parts"`
			ResponseKinds []struct {
				Name   string
				Status int
			} `json:"response_kinds"`
			HeaderOps      []string `json:"header_ops"`
			ContentTypes   []string `json:"content_types"`
			ResponseBodies map[string][]struct {
				ContentType string `json:"content_type"`
				Body        string
			} `json:"response_bodies"`
			JWTAlgorithms   []string         `json:"jwt_algorithms"`
			BlockModes      []string         `json:"block_modes"`
			DistinctOfKinds []string         `json:"distinct_of_kinds"`
			Signals         []expr.SignalDef `json:"signals"`
			Methods         []string
		}
	}](t, ed.do("GET", "/api/expr/schema", nil)).Rules
	header := choices.KeyKinds[slices.IndexFunc(choices.KeyKinds, func(k struct {
		Name  string
		Named bool
	}) bool {
		return k.Name == "header"
	})]
	bodyNamed := true
	for _, name := range []string{"body_json", "body_form"} {
		bodyNamed = bodyNamed && slices.Contains(choices.KeyKinds, struct {
			Name  string
			Named bool
		}{name, true})
	}
	if !slices.Equal(choices.Algorithms, snapshot.Algorithms) || !header.Named || !bodyNamed || choices.MaxKeyParts != snapshot.MaxKeyParts ||
		!slices.Contains(choices.ResponseKinds, struct {
			Name   string
			Status int
		}{"rate_limited", 429}) || !slices.Equal(choices.HeaderOps, snapshot.HeaderOps) ||
		!slices.Equal(choices.ContentTypes, snapshot.ContentTypes) || !slices.Equal(choices.JWTAlgorithms, snapshot.JWTAlgorithms) || !slices.Contains(choices.Methods, "POST") ||
		!slices.Equal(choices.BlockModes, snapshot.BlockModes) || !slices.Equal(choices.DistinctOfKinds, snapshot.DistinctOfKinds) ||
		!slices.EqualFunc(choices.Signals, expr.Signals, func(a, b expr.SignalDef) bool { return a.Name == b.Name && slices.Equal(a.Needs, b.Needs) }) {
		t.Fatalf("rule choices %+v", choices)
	}
	// The editor starts new bodies from these, so every kind has the defaults.
	for _, k := range choices.ResponseKinds {
		got := choices.ResponseBodies[k.Name]
		want := snapshot.DefaultBodies(k.Name)
		if len(got) != len(want) || len(got) != 3 {
			t.Fatalf("%s has %d default bodies, want %d", k.Name, len(got), len(want))
		}
		for i := range want {
			if got[i].ContentType != want[i].ContentType || got[i].Body != want[i].Body {
				t.Fatalf("%s body %d is %+v, want %+v", k.Name, i, got[i], want[i])
			}
		}
	}

	parsed := decode[struct{ AST expr.Node }](t, ed.do("POST", "/api/expr/parse", map[string]string{"text": `http.host eq "api.example.com"`}))
	// A syntax error is an RFC 9457 problem like every other API error.
	resp := ed.do("POST", "/api/expr/parse", map[string]string{"text": `http.host eq`})
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content type %q", ct)
	}
	if syntax := decode[problem](t, resp); syntax.Status != 422 || syntax.Title == "" || !strings.HasPrefix(syntax.Detail, "position 12:") {
		t.Fatalf("syntax error %+v", syntax)
	}
	rendered := decode[struct {
		Text   string
		Length int
		Errors []expr.Issue
	}](t, ed.do("POST", "/api/expr/render", map[string]any{"ast": parsed.AST, "phase": "config"}))
	if rendered.Text != `http.host eq "api.example.com"` || rendered.Length != len(rendered.Text) || len(rendered.Errors) != 0 {
		t.Fatalf("render %+v", rendered)
	}
	claim := mustParse(`http.request.jwt.claims["sub"] eq "x"`)
	v := decode[struct{ Errors []expr.Issue }](t, ed.do("POST", "/api/expr/validate", map[string]any{"ast": claim, "phase": "config"}))
	if len(v.Errors) == 0 {
		t.Fatal("claims accepted in the config phase")
	}
	status(t, ed.do("POST", "/api/expr/validate", map[string]any{"ast": claim, "phase": "edge"}), 400)
}

// The export is the bootstrap file: an edge decodes and compiles it.
func TestExportLoadsOnAnEdgeAndImports(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	status(t, pub.do("GET", "/api/export", nil), 404)
	status(t, pub.save(`"0"`, testConfig(), adminTest), 200)
	status(t, pub.publishDraft("v1"), 201)
	out := decode[struct {
		Envelope json.RawMessage
		Tests    []ConfigTest
	}](t, pub.do("GET", "/api/export", nil))
	exported, err := snapshot.Decode(bytes.NewReader(out.Envelope))
	if err != nil {
		t.Fatal(err)
	}
	dep, _ := edge.LoadDeployment(env(baseEnv("")))
	if _, errs := snapshot.CompileEnvelope(exported, dep); errs != nil {
		t.Fatalf("edge rejects the export: %v", errs)
	}

	// Staging promotion: import into another admin, through every check.
	prod := newHarness(t)
	prod.user("pub", "publisher")
	p := prod.signedIn("pub")
	status(t, p.do("POST", "/api/import", map[string]any{"config": exported.Active, "tests": out.Tests}), 422) // no message
	resp := p.do("POST", "/api/import", map[string]any{"config": exported.Active, "tests": out.Tests, "message": "Promote from staging"})
	if v := decode[map[string]int64](t, resp)["version"]; v != 1 {
		t.Fatalf("import version %d", v)
	}
	if v := decode[versionRow](t, p.do("GET", "/api/versions/1", nil)); v.Source != "import" {
		t.Fatalf("source %s", v.Source)
	}
	// The import starts the draft from what it published.
	d := decode[struct {
		Config      snapshot.Config
		Tests       []ConfigTest
		Revision    int64
		BaseVersion int64 `json:"base_version"`
	}](t, p.do("GET", "/api/draft", nil))
	if d.Revision != 1 || d.BaseVersion != 1 || len(d.Config.RateLimitRules) != 1 || len(d.Tests) != 1 {
		t.Fatalf("draft %+v", d)
	}
	if !slices.Contains(h.actions(), "config.export version 1") {
		t.Fatal("export not audited")
	}
}

func TestRebaseMerge(t *testing.T) {
	base := testConfig()
	base.RateLimitRules = append(base.RateLimitRules,
		snapshot.RateLimitRule{ID: "search", Expression: mustParse(`http.request.uri.path eq "/search"`), Algorithm: "sliding_window", Limit: 50, Period: snapshot.Duration(time.Minute), Key: []string{"ip"}, OnMissingKey: "fallback_ip", Action: "block", FailMode: "open"})
	draft, active := clone(base), clone(base)
	// The draft adds a rule and edits search; active edits login, adds a
	// config rule and changes the kill switch.
	draft.RateLimitRules = append(draft.RateLimitRules, snapshot.RateLimitRule{ID: "signup", Expression: mustParse(`http.request.uri.path eq "/signup"`), Algorithm: "sliding_window", Limit: 5, Period: snapshot.Duration(time.Minute), Key: []string{"ip"}, OnMissingKey: "fallback_ip", Action: "block", FailMode: "open"})
	draft.RateLimitRules[1].Limit = 40
	active.RateLimitRules[0].Limit = 2
	active.ConfigRules = append([]snapshot.ConfigRule{{ID: "maintenance", Expression: mustParse(`true`), Settings: snapshot.Settings{Locale: new(false)}}}, active.ConfigRules...)
	active.KillSwitch.RateLimit = true
	got, conflicts := rebase(base, draft, active)
	ids := func(rs []snapshot.RateLimitRule) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.ID)
		}
		return out
	}
	if len(conflicts) != 0 || !slices.Equal(ids(got.RateLimitRules), []string{"login", "search", "signup"}) || got.RateLimitRules[0].Limit != 2 ||
		got.RateLimitRules[1].Limit != 40 || got.ConfigRules[0].ID != "maintenance" || !got.KillSwitch.RateLimit {
		t.Fatalf("rebase = %+v, conflicts %v", got, conflicts)
	}
	// Active removed search, which the draft left alone: it stays removed.
	active2 := clone(base)
	active2.RateLimitRules = active2.RateLimitRules[:1]
	got, _ = rebase(base, clone(base), active2)
	if !slices.Equal(ids(got.RateLimitRules), []string{"login"}) {
		t.Fatalf("removed rule came back: %v", ids(got.RateLimitRules))
	}
	// The draft removed login, which active edited: a conflict, the draft wins.
	draft3 := clone(base)
	draft3.RateLimitRules = draft3.RateLimitRules[1:]
	got, conflicts = rebase(base, draft3, active)
	if !slices.Equal(conflicts, []string{"rate_limit_rules.login"}) || !slices.Equal(ids(got.RateLimitRules), []string{"search"}) {
		t.Fatalf("got %v, conflicts %v", ids(got.RateLimitRules), conflicts)
	}
	// Both changed global: conflict, the draft wins.
	d4, a4 := clone(base), clone(base)
	d4.Global.Defaults.BodyLimit, a4.Global.Defaults.BodyLimit = 2048, 4096
	got, conflicts = rebase(base, d4, a4)
	if !slices.Equal(conflicts, []string{"global"}) || got.Global.Defaults.BodyLimit != 2048 {
		t.Fatalf("global conflict %v", conflicts)
	}
}

// The rule editor checks a config before applying a rule: every problem
// comes back with its path, and nothing is saved.
func TestDraftCheck(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	status(t, ed.save(`"0"`, testConfig(), adminTest), 200)
	type checked struct{ Errors, Warnings []expr.Issue }
	check := func(cfg any) checked {
		t.Helper()
		return decode[checked](t, ed.do("POST", "/api/draft/check", map[string]any{"config": cfg}))
	}

	if c := check(testConfig()); len(c.Errors) != 0 {
		t.Fatalf("valid config: %v", c.Errors)
	}
	zero := testConfig()
	zero.RateLimitRules[0].Limit = 0
	if c := check(zero); len(c.Errors) != 1 || c.Errors[0].Path != "config.rate_limit_rules[0].limit" {
		t.Fatalf("limit 0: %v", c.Errors)
	}
	// A value the decoder refuses names its rule like a validation error.
	raw := testConfig()
	raw.RateLimitRules = nil
	body, _ := json.Marshal(raw)
	var words map[string]any
	_ = json.Unmarshal(body, &words)
	words["rate_limit_rules"] = []any{map[string]any{"id": "x", "expression": map[string]any{"combinator": "and", "rules": []any{}},
		"algorithm": "fixed_window", "limit": 1, "period": "1 minute", "key": []string{"ip"}, "on_missing_key": "skip", "action": "block", "fail_mode": "open"}}
	if c := check(words); len(c.Errors) != 1 || c.Errors[0].Path != "config.rate_limit_rules[0]" || !strings.Contains(c.Errors[0].Msg, "1 minute") {
		t.Fatalf("period in words: %v", c.Errors)
	}
	if d := decode[struct{ Revision int64 }](t, ed.do("GET", "/api/draft", nil)); d.Revision != 1 {
		t.Fatalf("checking saved the draft: revision %d", d.Revision)
	}
}

// Each new version counts under how it was made, so a dashboard shows
// publish activity by source. A publish refused for a stale draft makes no
// version and counts nothing.
func TestPublishesAreCounted(t *testing.T) {
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	status(t, pub.save(`"0"`, testConfig(), adminTest), 200)
	counts := func(manual, revert, imported int) []string {
		return []string{
			fmt.Sprintf(`admin_publishes_total{source="manual"} %d`, manual),
			fmt.Sprintf(`admin_publishes_total{source="revert"} %d`, revert),
			`admin_publishes_total{source="guard_rollback"} 0`,
			fmt.Sprintf(`admin_publishes_total{source="import"} %d`, imported),
		}
	}
	want := func(when string, lines []string) {
		t.Helper()
		m := h.metrics()
		for _, l := range lines {
			if !strings.Contains(m, l+"\n") {
				t.Errorf("%s: metrics missing %q", when, l)
			}
		}
	}

	status(t, pub.do("POST", "/api/publish", map[string]string{"message": "stale"}, "If-Match", `"0"`), 412)
	want("after a stale publish", counts(0, 0, 0))
	status(t, pub.publishDraft("v1"), 201)
	c := clone(testConfig())
	c.RateLimitRules[0].Limit = 5
	status(t, pub.save(pub.revision(), c, adminTest), 200)
	status(t, pub.publishDraft("v2 tighter login limit"), 201)
	want("after two publishes", counts(2, 0, 0))
	status(t, pub.do("POST", "/api/versions/1/revert", map[string]string{"reason": "Login limit locked users out"}), 201)
	want("after a revert", counts(2, 1, 0))
	imported := clone(testConfig())
	imported.RateLimitRules[0].Limit = 20
	status(t, pub.do("POST", "/api/import", map[string]any{"config": imported, "tests": []ConfigTest{adminTest}, "message": "Promote from staging"}), 201)
	want("after an import", counts(2, 1, 1))
}

// A trusted client allowlist is an ordinary part of the policy: it is saved
// only when valid, changes nothing live until published, and survives
// publish, revert, export and import. A policy without one carries no
// client_allowlist key, which older edges would refuse.
func TestClientAllowlistLifecycle(t *testing.T) {
	h, pub := published(t)
	list := []string{"203.0.113.64/27", "2001:db8:f00::/48"}
	e := h.client()
	e.token = h.edgeToken(pub)
	snapshotOf := func() (snapshot.Envelope, string) {
		raw := body(e.do("GET", "/v1/snapshot", nil))
		var env snapshot.Envelope
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			t.Fatal(err)
		}
		return env, raw
	}

	t.Run("each invalid entry is refused at its own path", func(t *testing.T) {
		bad := testConfig()
		bad.Global.ClientAllowlist = []string{"203.0.113.7", "not-an-ip", "10.0.0.0/8", "198.51.100.7/24"}
		before := pub.revision()
		resp := pub.save(before, bad)
		p := decode[problem](t, resp)
		paths := []string{}
		for _, issue := range p.Errors {
			paths = append(paths, issue.Path)
		}
		slices.Sort(paths)
		want := []string{"config.global.client_allowlist[1]", "config.global.client_allowlist[2]", "config.global.client_allowlist[3]"}
		if resp.StatusCode != 422 || !slices.Equal(paths, want) {
			t.Fatalf("%d, error paths %v", resp.StatusCode, paths)
		}
		if pub.revision() != before {
			t.Fatal("an invalid allowlist changed the draft")
		}
	})
	t.Run("saving does not change what edges are served", func(t *testing.T) {
		c := testConfig()
		c.Global.ClientAllowlist = list
		status(t, pub.save(pub.revision(), c, adminTest), 200)
		if got := pub.draft().Config.Global.ClientAllowlist; !slices.Equal(got, list) {
			t.Fatalf("draft allowlist %v", got)
		}
		if env, raw := snapshotOf(); env.Active.Version != 1 || strings.Contains(raw, "client_allowlist") {
			t.Fatalf("a draft reached edges: version %d", env.Active.Version)
		}
	})
	t.Run("publishing serves the list and edges accept it", func(t *testing.T) {
		status(t, pub.publishDraft("trust the office"), 201)
		env, _ := snapshotOf()
		if !slices.Equal(env.Active.Global.ClientAllowlist, list) {
			t.Fatalf("served allowlist %v", env.Active.Global.ClientAllowlist)
		}
		if _, errs := snapshot.CompileEnvelope(&env, h.s.cfg.Deployment); errs != nil {
			t.Fatal(expr.Issues(errs))
		}
	})
	t.Run("a policy without the list carries no key", func(t *testing.T) {
		status(t, pub.save(pub.revision(), testConfig(), adminTest), 200)
		status(t, pub.publishDraft("stop trusting the office"), 201)
		if env, raw := snapshotOf(); env.Active.Version != 3 || strings.Contains(raw, "client_allowlist") {
			t.Fatalf("version %d, key in the snapshot: %v", env.Active.Version, strings.Contains(raw, "client_allowlist"))
		}
	})
	t.Run("reverting brings the list back", func(t *testing.T) {
		status(t, pub.do("POST", "/api/versions/2/revert", map[string]string{"reason": "the office is trusted again"}), 201)
		if got := pub.version(4).Config.Global.ClientAllowlist; !slices.Equal(got, list) {
			t.Fatalf("version 4 allowlist %v", got)
		}
	})
	t.Run("export and import keep the list", func(t *testing.T) {
		out := decode[struct {
			Envelope json.RawMessage
			Tests    []ConfigTest
		}](t, pub.do("GET", "/api/export", nil))
		exported, err := snapshot.Decode(bytes.NewReader(out.Envelope))
		if err != nil {
			t.Fatal(err)
		}
		prod := newHarness(t)
		prod.user("pub", "publisher")
		p := prod.signedIn("pub")
		status(t, p.do("POST", "/api/import", map[string]any{"config": exported.Active, "tests": out.Tests, "message": "Promote from staging"}), 201)
		if got := p.version(1).Config.Global.ClientAllowlist; !slices.Equal(got, list) {
			t.Fatalf("imported allowlist %v", got)
		}
		if got := p.draft().Config.Global.ClientAllowlist; !slices.Equal(got, list) {
			t.Fatalf("draft after import %v", got)
		}
	})
}

// A simulation of a request from a trusted client names the matched entry
// and skips blocking, as the edge does; anyone else is judged as before.
func TestSimulateShowsATrustedClient(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	c := testConfig()
	c.Global.ClientAllowlist = []string{"203.0.113.64/27"}
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "tools", Expression: mustParse(`http.user_agent contains "curl"`), Settings: snapshot.Settings{Block: new("block")}})
	status(t, ed.save(`"0"`, c, adminTest), 200)

	for _, tc := range []struct {
		name, ip, rejected, allowlist string
	}{
		{"trusted client", "203.0.113.70", "", "203.0.113.64/27"},
		{"client next to the range", "203.0.113.96", "blocked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := body(ed.do("POST", "/api/simulate", map[string]any{"request": TestRequest{Host: "api.example.com", Path: "/", IP: tc.ip, Headers: map[string]string{"User-Agent": "curl/8.5.0"}}}))
			var sim SimView
			if err := json.Unmarshal([]byte(raw), &sim); err != nil {
				t.Fatal(err)
			}
			if sim.Allowlist != tc.allowlist || sim.Rejected != tc.rejected {
				t.Fatalf("allowlist %q rejected %q", sim.Allowlist, sim.Rejected)
			}
			if has := strings.Contains(raw, `"allowlist"`); has != (tc.allowlist != "") {
				t.Fatalf("allowlist key present %v in %s", has, raw)
			}
		})
	}
}

// A simulation of a request an always-allow rule matches names that rule
// and is not blocked by a later blocking rule; another client is blocked.
func TestSimulateShowsAnAlwaysAllowRule(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	c := testConfig()
	c.ConfigRules = append(c.ConfigRules,
		snapshot.ConfigRule{ID: "office", Expression: mustParse(`ip.src in {"203.0.113.64/27"}`), Settings: snapshot.Settings{Allow: true}},
		snapshot.ConfigRule{ID: "tools", Expression: mustParse(`http.user_agent contains "curl"`), Settings: snapshot.Settings{Block: new("block")}})
	status(t, ed.save(`"0"`, c, adminTest), 200)

	for _, tc := range []struct {
		name, ip, rejected, allowRule string
	}{
		{"office client", "203.0.113.70", "", "office"},
		{"other client", "203.0.113.96", "blocked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := decode[SimView](t, ed.do("POST", "/api/simulate", map[string]any{"request": TestRequest{Host: "api.example.com", Path: "/", IP: tc.ip, Headers: map[string]string{"User-Agent": "curl/8.5.0"}}}))
			if sim.AllowRule != tc.allowRule || sim.Rejected != tc.rejected {
				t.Fatalf("allow rule %q rejected %q", sim.AllowRule, sim.Rejected)
			}
		})
	}
}

// Config tests state what a trusted client meets: no block, and no token
// needed on a route that requires one. Another client meets both.
func TestConfigTestsRunForATrustedClient(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	c := authConfig("https://idp.example.com/jwks")
	c.Global.ClientAllowlist = []string{"203.0.113.64/27"}
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "tools", Expression: mustParse(`http.user_agent contains "curl"`), Settings: snapshot.Settings{Block: new("block")}})
	test := func(name, ip, path, ua string, rejected string, settings map[string]any) ConfigTest {
		return ConfigTest{Name: name, Request: TestRequest{Host: "api.example.com", Path: path, IP: ip, Headers: map[string]string{"User-Agent": ua}},
			Expect: TestExpect{Rejected: &rejected, Settings: settings}}
	}
	res := decode[struct {
		TestResults []TestResult `json:"test_results"`
	}](t, ed.save(`"0"`, c,
		test("trusted client needs no token", "203.0.113.70", "/orders/1", "firefox", "", map[string]any{"auth_mode": "optional"}),
		test("trusted client is not blocked", "203.0.113.70", "/", "curl/8.5.0", "", map[string]any{"block": ""}),
		test("other client needs a token", "203.0.113.96", "/orders/1", "firefox", "auth", map[string]any{"auth_mode": "required"}),
		test("other client is blocked", "203.0.113.96", "/", "curl/8.5.0", "blocked", map[string]any{"block": "block"}),
	))
	if len(res.TestResults) != 4 {
		t.Fatalf("results %+v", res.TestResults)
	}
	for _, r := range res.TestResults {
		if !r.Pass {
			t.Errorf("%s failed: %v", r.Name, r.Failures)
		}
	}
}

// A config test can assert how long a trap rule bans the client.
func TestConfigTestsAssertTheBan(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	c := authConfig("https://idp.example.com/jwks")
	c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "trap", Expression: mustParse(`starts_with(http.request.uri.path, "/wp-")`), Settings: snapshot.Settings{Block: new("block"), Ban: new(snapshot.Duration(time.Hour))}})
	rejected := "blocked"
	res := decode[struct {
		TestResults []TestResult `json:"test_results"`
	}](t, ed.save(`"0"`, c, ConfigTest{Name: "trap bans for an hour", Request: TestRequest{Host: "api.example.com", Path: "/wp-login.php", IP: "203.0.113.96"},
		Expect: TestExpect{Rejected: &rejected, Settings: map[string]any{"ban": "1h0m0s"}}}))
	if len(res.TestResults) != 1 || !res.TestResults[0].Pass {
		t.Fatalf("results %+v", res.TestResults)
	}
}

// A config test checks only the response templates it lists, so an editor
// can assert one template without restating every kind.
func TestConfigTestsAssertOneResponseTemplate(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	test := func(responses any) ConfigTest {
		return ConfigTest{Name: "login answers 429 with its template", Request: TestRequest{Host: "api.example.com", Path: "/login", IP: "203.0.113.96"},
			Expect: TestExpect{Settings: map[string]any{"responses": responses}}}
	}
	saves := 0
	run := func(t *testing.T, responses map[string]any) TestResult {
		t.Helper()
		res := decode[struct {
			TestResults []TestResult `json:"test_results"`
		}](t, ed.save(fmt.Sprintf(`"%d"`, saves), testConfig(), test(responses)))
		saves++
		if len(res.TestResults) != 1 {
			t.Fatalf("results %+v", res.TestResults)
		}
		return res.TestResults[0]
	}
	t.Run("the listed template matches", func(t *testing.T) {
		if r := run(t, map[string]any{"rate_limited": "rate_limited"}); !r.Pass {
			t.Fatalf("failures %v", r.Failures)
		}
	})
	t.Run("a different template is reported by kind", func(t *testing.T) {
		r := run(t, map[string]any{"rate_limited": "forbidden"})
		if r.Pass || len(r.Failures) != 1 || r.Failures[0] != "settings.responses.rate_limited: want forbidden, got rate_limited" {
			t.Fatalf("result %+v", r)
		}
	})
	refused := func(t *testing.T, responses any, path string) {
		t.Helper()
		resp := ed.do("PUT", "/api/draft", map[string]any{"config": testConfig(), "tests": []ConfigTest{test(responses)}}, "If-Match", fmt.Sprintf(`"%d"`, saves))
		p := decode[problem](t, resp)
		if resp.StatusCode != 422 || len(p.Errors) != 1 || p.Errors[0].Path != path {
			t.Fatalf("%d %+v", resp.StatusCode, p)
		}
	}
	t.Run("an empty list is refused", func(t *testing.T) {
		refused(t, map[string]any{}, "tests[0].expect.settings.responses")
	})
	t.Run("a misspelled kind is refused at save", func(t *testing.T) {
		refused(t, map[string]any{"rate_limted": "rate_limited"}, "tests[0].expect.settings.responses.rate_limted")
	})
	t.Run("a null template is refused at save", func(t *testing.T) {
		refused(t, map[string]any{"rate_limited": nil}, "tests[0].expect.settings.responses.rate_limited")
	})
	t.Run("a template name without its kind is refused at save", func(t *testing.T) {
		refused(t, "rate_limited", "tests[0].expect.settings.responses")
	})
}

func TestSchemaCDNHeaders(t *testing.T) {
	headers := func(t *testing.T, set map[string]string) []string {
		t.Helper()
		h := newHarnessWith(t, set)
		h.user("ed", "editor")
		return decode[struct {
			CDNHeaders []string `json:"cdn_headers"`
		}](t, h.signedIn("ed").do("GET", "/api/expr/schema", nil)).CDNHeaders
	}
	t.Run("cloudflare offers its headers in lower case, minus the ones mapped to a field", func(t *testing.T) {
		got := headers(t, map[string]string{"CLIENT_IP_SOURCE": "cloudflare"})
		if !slices.Contains(got, "cf-ipcity") || slices.Contains(got, "cf-ipcountry") {
			t.Fatalf("cdn_headers %v", got)
		}
	})
	t.Run("CDN_HEADERS replaces the preset", func(t *testing.T) {
		if got := headers(t, map[string]string{"CDN_HEADERS": "X-Geo-City"}); !slices.Equal(got, []string{"x-geo-city"}) {
			t.Fatalf("cdn_headers %v", got)
		}
	})
	t.Run("a name the edge manages is listed apart, since rules can't read it", func(t *testing.T) {
		h := newHarnessWith(t, map[string]string{"CDN_HEADERS": "X-Edge-Colo,X-Geo-City"})
		h.user("ed", "editor")
		got := decode[struct {
			CDN     []string `json:"cdn_headers"`
			Sources []string `json:"cdn_source_headers"`
		}](t, h.signedIn("ed").do("GET", "/api/expr/schema", nil))
		if !slices.Equal(got.CDN, []string{"x-geo-city"}) || !slices.Equal(got.Sources, []string{"x-edge-colo"}) {
			t.Fatalf("cdn_headers %v, cdn_source_headers %v", got.CDN, got.Sources)
		}
	})
	t.Run("none offers empty lists, not null", func(t *testing.T) {
		h := newHarnessWith(t, map[string]string{"CDN_HEADERS": "none"})
		h.user("ed", "editor")
		if b := body(h.signedIn("ed").do("GET", "/api/expr/schema", nil)); !strings.Contains(b, `"cdn_headers":[]`) || !strings.Contains(b, `"cdn_source_headers":[]`) || !strings.Contains(b, `"cdn_trusted_default":[]`) {
			t.Fatalf("schema %s", b)
		}
	})
	t.Run("source headers are listed apart, so Fleet shows everything logged", func(t *testing.T) {
		h := newHarnessWith(t, map[string]string{"CLIENT_IP_SOURCE": "cloudflare"})
		h.user("ed", "editor")
		got := decode[struct {
			CDN     []string `json:"cdn_headers"`
			Sources []string `json:"cdn_source_headers"`
		}](t, h.signedIn("ed").do("GET", "/api/expr/schema", nil))
		if !slices.Contains(got.Sources, "cf-ipcountry") || slices.Contains(got.CDN, "cf-ipcountry") {
			t.Fatalf("cdn_headers %v, cdn_source_headers %v", got.CDN, got.Sources)
		}
	})
	t.Run("describe_fields gives the autopilot the same list and the live policy's trust", func(t *testing.T) {
		h := newHarnessWith(t, map[string]string{"CLIENT_IP_SOURCE": "cloudflare"})
		h.user("ed", "admin")
		ed := h.signedIn("ed")
		cs := h.mcpSession(ed.userToken("config.read"), 0)
		out := mustCall(t, cs, "describe_fields", nil)
		schema, _ := out["schema"].(map[string]any)
		if list, _ := schema["cdn_headers"].([]any); !slices.Contains(list, any("cf-ipcity")) {
			t.Fatalf("cdn_headers %v", schema["cdn_headers"])
		}
		if got := fmt.Sprint(out["cdn_trusted"]); got != "[cf-ipcountry cf-ray cf-visitor]" {
			t.Fatalf("with no live version, cdn_trusted %s, want the default", got)
		}
		c := testConfig()
		c.Global.CDNTrustedHeaders = &[]string{"Cf-Bot-Score", "Cf-Verified-Bot"}
		status(t, ed.save(`"0"`, c, adminTest), 200)
		// A draft is not live, so it changes nothing yet.
		if got := fmt.Sprint(mustCall(t, cs, "describe_fields", nil)["cdn_trusted"]); got != "[cf-ipcountry cf-ray cf-visitor]" {
			t.Fatalf("with an unpublished draft, cdn_trusted %s", got)
		}
		status(t, ed.publishDraft("trust the bot headers"), 201)
		if got := fmt.Sprint(mustCall(t, cs, "describe_fields", nil)["cdn_trusted"]); got != "[cf-bot-score cf-ipcountry cf-verified-bot]" {
			t.Fatalf("after publishing, cdn_trusted %s", got)
		}
	})
	t.Run("the default trust is what the CDN adds to every request", func(t *testing.T) {
		for set, want := range map[string][]string{"cloudflare": {"cf-ray", "cf-visitor"}, "cloudfront": {}} {
			h := newHarnessWith(t, map[string]string{"CLIENT_IP_SOURCE": set})
			h.user("ed", "editor")
			b := body(h.signedIn("ed").do("GET", "/api/expr/schema", nil))
			// Raw JSON, since decoding reads null and [] alike.
			if raw, _ := json.Marshal(want); !strings.Contains(b, `"cdn_trusted_default":`+string(raw)) {
				t.Fatalf("%s schema %s, want cdn_trusted_default %s", set, b, raw)
			}
		}
	})
}

// A CDN signal reads headers that must be trusted: on Cloudflare the bot
// headers need an optional feature, so the policy has to say they are on.
func TestSavingACDNSignalNeedsTrustedHeaders(t *testing.T) {
	h := newHarnessWith(t, map[string]string{"CLIENT_IP_SOURCE": "cloudflare"})
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	cfg := func(trusted *[]string) *snapshot.Config {
		c := testConfig()
		c.Global.CDNTrustedHeaders = trusted
		c.ConfigRules = append(c.ConfigRules, snapshot.ConfigRule{ID: "bots", Expression: mustParse(`client.signals eq "cdn_likely_automated"`), Settings: snapshot.Settings{CORSPolicy: new("")}})
		return c
	}
	resp := ed.save(`"0"`, cfg(nil))
	if b := body(resp); resp.StatusCode != 422 || !strings.Contains(b, "listed in CDN_HEADERS and trusted in global.cdn_trusted_headers") {
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	status(t, ed.save(`"0"`, cfg(&[]string{"Cf-Bot-Score", "Cf-Verified-Bot"})), 200)
}

// A map expectation lists entries of a map setting. Against a setting that
// is not a map, such as the body limit, it must fail rather than pass on
// entries read from nothing.
func TestConfigTestMapExpectationOnAScalarSettingFails(t *testing.T) {
	h := newHarness(t)
	h.user("ed", "editor")
	ed := h.signedIn("ed")
	test := ConfigTest{Name: "body limit as a map", Request: TestRequest{Host: "api.example.com", Path: "/login", IP: "203.0.113.96"},
		Expect: TestExpect{Settings: map[string]any{"body_limit": map[string]any{"unexpected": nil}}}}
	res := decode[struct {
		TestResults []TestResult `json:"test_results"`
	}](t, ed.save(`"0"`, testConfig(), test))
	if len(res.TestResults) != 1 {
		t.Fatalf("results %+v", res.TestResults)
	}
	r := res.TestResults[0]
	if r.Pass || len(r.Failures) != 1 || !strings.HasPrefix(r.Failures[0], "settings.body_limit: want a map") {
		t.Fatalf("result %+v", r)
	}
}

// The preview shows a body as the edge would render it, from the same code
// that validates a save.
func TestTemplatePreview(t *testing.T) {
	h := newHarness(t)
	h.user("vera", "viewer")
	vera := h.signedIn("vera")
	cases := []struct {
		name string
		in   map[string]any
		code int
		want string
	}{
		{"a JSON body shows the template's status", map[string]any{"status": 429, "content_type": "application/problem+json", "body": `{"status":{{status}},"retry":{{retry_after}}}`}, 200, `{"status":429,"retry":1}`},
		{"an HTML body shows the request ID sample", map[string]any{"status": 403, "content_type": "text/html; charset=utf-8", "body": "<h1>{{status}}</h1><p>{{request_id}}"}, 200, "<h1>403</h1><p>r1"},
		{"an unknown placeholder is refused", map[string]any{"status": 403, "content_type": "text/plain; charset=utf-8", "body": "{{nope}}"}, 422, "unknown placeholder {{nope}}"},
		{"a content type a template can't have is refused", map[string]any{"status": 403, "content_type": "image/png", "body": "x"}, 422, "content_type must be one of"},
		{"a JSON body that is not JSON is refused", map[string]any{"status": 403, "content_type": "application/json", "body": "oops"}, 422, "not valid JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := vera.do("POST", "/api/templates/preview", tc.in)
			if resp.StatusCode != tc.code {
				t.Fatalf("status %d, want %d", resp.StatusCode, tc.code)
			}
			if tc.code == 200 {
				if got := decode[map[string]string](t, resp)["body"]; got != tc.want {
					t.Fatalf("body %q, want %q", got, tc.want)
				}
				return
			}
			if p := decode[problem](t, resp); !strings.Contains(p.Detail, tc.want) {
				t.Fatalf("detail %q, want %q", p.Detail, tc.want)
			}
		})
	}
}
