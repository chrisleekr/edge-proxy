package admin

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

type noteIn struct {
	Rule string `json:"rule"`
	Text string `json:"text"`
}

// saveNotes saves cfg with reasons.
func (c *client) saveNotes(rev string, limit int64, notes ...noteIn) *http.Response {
	c.h.t.Helper()
	cfg := testConfig()
	cfg.RateLimitRules[0].Limit = limit
	return c.do("PUT", "/api/draft", map[string]any{"config": cfg, "tests": []any{}, "notes": notes}, "If-Match", rev)
}

type noteOut struct {
	Rule, Text, By string
}

func draftNotes(t *testing.T, c *client) []noteOut {
	t.Helper()
	return decode[struct{ Notes []noteOut }](t, c.do("GET", "/api/draft", nil)).Notes
}

func notesHarness(t *testing.T) (*harness, *client) {
	t.Helper()
	h := newHarness(t)
	h.user("pub", "publisher")
	pub := h.signedIn("pub")
	status(t, pub.save(`"0"`, testConfig()), 200)
	status(t, pub.publishDraft("v1"), 201)
	return h, pub
}

func TestSaveRecordsTheReasonInTheDraftAndTheAuditRow(t *testing.T) {
	h, pub := notesHarness(t)
	status(t, pub.saveNotes(pub.revision(), 3, noteIn{"login", "  too many guesses  "}), 200)
	if n := draftNotes(t, pub); len(n) != 1 || n[0].Rule != "login" || n[0].Text != "too many guesses" || n[0].By != "user:pub" {
		t.Fatalf("notes %+v", n)
	}
	if d := auditDetails(t, h, "config.save"); !strings.Contains(fmt.Sprint(d["notes"]), "too many guesses") {
		t.Fatalf("audit %v", d)
	}
}

func TestReasonsAreRefusedWhenInvalid(t *testing.T) {
	_, pub := notesHarness(t)
	rev := pub.revision()
	for name, tc := range map[string]struct {
		limit int64
		note  noteIn
	}{
		"empty reason":   {3, noteIn{"login", "   "}},
		"501 characters": {3, noteIn{"login", strings.Repeat("x", 501)}},
	} {
		t.Run(name, func(t *testing.T) {
			status(t, pub.saveNotes(rev, tc.limit, tc.note), 422)
			if pub.revision() != rev || len(draftNotes(t, pub)) != 0 {
				t.Fatal("a refused save changed the draft")
			}
		})
	}
	t.Run("500 characters", func(t *testing.T) {
		status(t, pub.saveNotes(rev, 3, noteIn{"login", strings.Repeat("x", 500)}), 200)
	})
}

func TestAReasonForARuleTheSaveLeavesAloneIsDroppedAndTheSaveGoesThrough(t *testing.T) {
	for name, note := range map[string]noteIn{
		"rule as saved": {"login", "why"},
		"no such rule":  {"nope", "why"},
	} {
		t.Run(name, func(t *testing.T) {
			_, pub := notesHarness(t)
			status(t, pub.saveNotes(pub.revision(), 10, note), 200)
			if n := draftNotes(t, pub); len(n) != 0 {
				t.Fatalf("notes %+v", n)
			}
		})
	}
}

func TestTheDraftHoldsAtMost100Reasons(t *testing.T) {
	_, pub := notesHarness(t)
	many := make([]noteIn, 100)
	for i := range many {
		many[i] = noteIn{"login", "again"}
	}
	status(t, pub.saveNotes(pub.revision(), 3, many...), 200)
	status(t, pub.saveNotes(pub.revision(), 4, noteIn{"login", "one more"}), 422)
	if n := draftNotes(t, pub); len(n) != 100 {
		t.Fatalf("%d notes", len(n))
	}
}

func TestPublishKeepsReasonsOnTheVersionOnly(t *testing.T) {
	_, pub := notesHarness(t)
	status(t, pub.saveNotes(pub.revision(), 3, noteIn{"login", "too many guesses"}), 200)
	status(t, pub.publishDraft("Tighten login"), 201)
	if n := draftNotes(t, pub); len(n) != 0 {
		t.Fatalf("draft still holds %+v", n)
	}
	hist := decode[[]struct {
		Version int64
		Message string
		Source  string
		Notes   []noteOut
	}](t, pub.do("GET", "/api/rules/login/history", nil))
	if len(hist) != 2 || len(hist[0].Notes) != 0 || hist[1].Message != "Tighten login" || hist[1].Source != "manual" || len(hist[1].Notes) != 1 || hist[1].Notes[0].Text != "too many guesses" {
		t.Fatalf("history %+v", hist)
	}

	t.Run("a reason for a rule that ended up as it was live is not copied", func(t *testing.T) {
		status(t, pub.saveNotes(pub.revision(), 5, noteIn{"login", "try 5"}), 200)
		status(t, pub.saveNotes(pub.revision(), 3, noteIn{"login", "back again"}), 200)
		status(t, pub.publishDraft("No real change"), 201)
		var n int
		for _, e := range decode[[]struct{ Notes []noteOut }](t, pub.do("GET", "/api/rules/login/history", nil)) {
			n += len(e.Notes)
		}
		if n != 1 {
			t.Fatalf("%d reasons on versions", n)
		}
	})

	t.Run("a revert carries no reasons", func(t *testing.T) {
		status(t, pub.do("POST", "/api/versions/1/revert", map[string]string{"reason": "undo"}), 201)
		hist := decode[[]struct {
			Source string
			Notes  []noteOut
		}](t, pub.do("GET", "/api/rules/login/history", nil))
		if last := hist[len(hist)-1]; last.Source != "revert" || len(last.Notes) != 0 {
			t.Fatalf("history %+v", hist)
		}
	})
}

func TestCopyToDraftDropsPendingReasons(t *testing.T) {
	_, pub := notesHarness(t)
	status(t, pub.saveNotes(pub.revision(), 3, noteIn{"login", "too many guesses"}), 200)
	status(t, pub.do("POST", "/api/versions/1/copy-to-draft", nil, "If-Match", pub.revision()), 200)
	if n := draftNotes(t, pub); len(n) != 0 {
		t.Fatalf("notes %+v", n)
	}
}

func TestASavedReasonGoesWhenItsChangeIsUndone(t *testing.T) {
	for name, undo := range map[string][]noteIn{
		"without a reason": nil,
		"with a reason":    {{"login", "back again"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, pub := notesHarness(t)
			status(t, pub.saveNotes(pub.revision(), 5, noteIn{"login", "try 5"}), 200)
			status(t, pub.saveNotes(pub.revision(), 10, undo...), 200)
			if n := draftNotes(t, pub); len(n) != 0 {
				t.Fatalf("draft still holds %+v", n)
			}
			// The next change is about something else.
			status(t, pub.saveNotes(pub.revision(), 7), 200)
			status(t, pub.publishDraft("Unrelated"), 201)
			if n := lastReasons(t, pub); len(n) != 0 {
				t.Fatalf("version carries %+v", n)
			}
		})
	}
}

func TestDeletingARuleDropsTheReasonForItsEdit(t *testing.T) {
	_, pub := notesHarness(t)
	status(t, pub.saveNotes(pub.revision(), 5, noteIn{"login", "try 5"}), 200)
	gone := testConfig()
	gone.RateLimitRules = nil
	status(t, pub.save(pub.revision(), gone), 200)
	if n := draftNotes(t, pub); len(n) != 0 {
		t.Fatalf("draft still holds %+v", n)
	}
}

func TestReasonsOutliveSavesThatLeaveTheirChangeInPlace(t *testing.T) {
	gone := testConfig()
	gone.RateLimitRules = nil
	edited := testConfig()
	edited.RateLimitRules[0].Limit = 5
	for name, cfg := range map[string]*snapshot.Config{"edited rule": edited, "deleted rule": gone} {
		t.Run(name, func(t *testing.T) {
			_, pub := notesHarness(t)
			body := map[string]any{"config": cfg, "tests": []any{}, "notes": []noteIn{{"login", "the reason"}}}
			status(t, pub.do("PUT", "/api/draft", body, "If-Match", pub.revision()), 200)
			later := clone(cfg)
			later.Global.Defaults.BodyLimit = 2048
			status(t, pub.save(pub.revision(), later), 200)
			status(t, pub.publishDraft("Both"), 201)
			if n := lastReasons(t, pub); len(n) != 1 || n[0].Text != "the reason" {
				t.Fatalf("version carries %+v", n)
			}
		})
	}
}

// canaryLogin publishes a login limit of 5 to 5% of clients, over a live 10.
func canaryLogin(t *testing.T, pub *client, notes ...noteIn) {
	t.Helper()
	status(t, pub.saveNotes(pub.revision(), 5, notes...), 200)
	status(t, pub.do("POST", "/api/publish", map[string]any{"message": "Try 5", "canary_percent": 5}, "If-Match", pub.revision()), 201)
}

func TestAReasonForUndoingACanarysChangeIsPublishedOnceItIsPromoted(t *testing.T) {
	h, pub := notesHarness(t)
	canaryLogin(t, pub)
	// Back to the active version's 10, but the draft starts from the canary's 5.
	status(t, pub.saveNotes(pub.revision(), 10, noteIn{"login", "5 was too strict"}), 200)
	if n := draftNotes(t, pub); len(n) != 1 {
		t.Fatalf("draft holds %+v", n)
	}
	h.advance(5 * time.Minute)
	h.putStats(2, 3, 400, 0, 0, []int64{400}, "[]", "[]")
	status(t, pub.do("POST", "/api/canary/promote", nil), 204)
	status(t, pub.publishDraft("Back to 10"), 201)
	if n := lastReasons(t, pub); len(n) != 1 || n[0].Text != "5 was too strict" {
		t.Fatalf("version carries %+v", n)
	}
}

func TestHistoryShowsAChangePublishedAgainAfterItsCanaryWasAborted(t *testing.T) {
	_, pub := notesHarness(t)
	canaryLogin(t, pub, noteIn{"login", "first try"})
	status(t, pub.do("POST", "/api/canary/abort", map[string]string{"reason": "wrong day"}), 204)
	status(t, pub.do("POST", "/api/draft/rebase", nil, "If-Match", pub.revision()), 200)
	status(t, pub.saveNotes(pub.revision(), 5, noteIn{"login", "second try"}), 200)
	status(t, pub.publishDraft("Try 5 again"), 201)
	hist := decode[[]struct {
		Version int64
		Status  string
		Message string
		Notes   []noteOut
	}](t, pub.do("GET", "/api/rules/login/history", nil))
	if len(hist) != 3 || hist[1].Status != "rolled_back" || hist[2].Status != "active" || hist[2].Message != "Try 5 again" || len(hist[2].Notes) != 1 || hist[2].Notes[0].Text != "second try" {
		t.Fatalf("history %+v", hist)
	}
}

func TestHistoryComparesWithTheVersionThatWasLiveNotAnAbortedCanary(t *testing.T) {
	_, pub := notesHarness(t)
	canaryLogin(t, pub, noteIn{"login", "first try"})
	status(t, pub.do("POST", "/api/canary/abort", map[string]string{"reason": "wrong day"}), 204)
	status(t, pub.do("POST", "/api/draft/rebase", nil, "If-Match", pub.revision()), 200)
	versions := func() (out []int64) {
		for _, e := range decode[[]struct{ Version int64 }](t, pub.do("GET", "/api/rules/login/history", nil)) {
			out = append(out, e.Version)
		}
		return out
	}
	// Login is still the live 10 here, so this version did not change it.
	status(t, pub.saveNotes(pub.revision(), 10), 200)
	status(t, pub.publishDraft("Nothing about login"), 201)
	if v := versions(); !slices.Equal(v, []int64{1, 2}) {
		t.Fatalf("after a version that left login alone: %v", v)
	}
	// The canary's 5 goes live without a reason.
	status(t, pub.saveNotes(pub.revision(), 5), 200)
	status(t, pub.publishDraft("Try 5 again"), 201)
	if v := versions(); !slices.Equal(v, []int64{1, 2, 4}) {
		t.Fatalf("after the canary's change went live: %v", v)
	}
}

// lastReasons are the reasons on the latest version that changed login.
func lastReasons(t *testing.T, c *client) []noteOut {
	t.Helper()
	hist := decode[[]struct{ Notes []noteOut }](t, c.do("GET", "/api/rules/login/history", nil))
	return hist[len(hist)-1].Notes
}
