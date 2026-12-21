package admin

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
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
