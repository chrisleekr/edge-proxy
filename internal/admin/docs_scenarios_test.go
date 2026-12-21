package admin

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
	"github.com/chrisleekr/edge-proxy/internal/testenv"
)

var (
	columnRule = regexp.MustCompile("`([a-z0-9-]+)`")
	sentBody   = regexp.MustCompile("^`([^`]+)`(?:, (sent as|compressed with|padded with spaces to|posted to) `([^`]+)`(?: bytes)?)?$")
	answerRun  = regexp.MustCompile(`^(\d+) × (\d{3})$`)
	resultMark = regexp.MustCompile(`(?m)^\*\*Result\*\*`)
)

// tableAfter is the table after the line of a recipe that starts with marker:
// its header cells and its rows.
func tableAfter(t *testing.T, r *recipe, marker string) (head []string, rows [][]string) {
	t.Helper()
	_, after, _ := strings.Cut(r.text, "\n"+marker)
	for line := range strings.SplitSeq(after, "\n") {
		if !strings.HasPrefix(line, "|") {
			if head != nil {
				break
			}
			continue
		}
		var cells []string
		for c := range strings.SplitSeq(strings.Trim(line, "|"), "|") {
			cells = append(cells, strings.TrimSpace(c))
		}
		switch {
		case head == nil:
			head = cells
		case strings.HasPrefix(cells[0], "---"):
		case len(cells) != len(head):
			t.Fatalf("%s: a row has %d cells, the header %d: %s", r.heading, len(cells), len(head), line)
		default:
			rows = append(rows, cells)
		}
	}
	return head, rows
}

// resultTable is a recipe's Result table. A wide one keeps what is sent in a
// Requests table, whose rows are joined to the results by Who.
func resultTable(t *testing.T, r *recipe) (head []string, rows [][]string) {
	t.Helper()
	head, rows = tableAfter(t, r, "**Result**")
	if len(rows) == 0 || slices.Contains(head, "Send") {
		return head, rows
	}
	sendHead, sends := tableAfter(t, r, "**Requests**")
	if len(sends) != len(rows) {
		t.Fatalf("%s: %d request rows, %d result rows", r.heading, len(sends), len(rows))
	}
	for i := range rows {
		if rows[i][0] != sends[i][0] {
			t.Fatalf("%s: result row %q is for request row %q", r.heading, rows[i][0], sends[i][0])
		}
		rows[i] = slices.Concat(sends[i], rows[i][1:])
	}
	return slices.Concat(sendHead, head[1:]), rows
}

// The result tables on the Accounts page are what a reader picks a rule by, so
// each row is sent, in order, through a real edge and Valkey holding the
// recipe's policy, behind headers set up as the Cloudflare instructions say.
func TestDocsAccountResults(t *testing.T) {
	b, err := os.ReadFile("../../docs/use/cases/accounts.md")
	if err != nil {
		t.Fatal(err)
	}
	valkey := testenv.Valkey(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); strings.Contains(string(body), "guess") {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(app.Close)

	parse := func() []*recipe { recipes, _, _ := parseRecipes(t, string(b)); return recipes }
	tables := 0
	for i, r := range parse() {
		head, rows := resultTable(t, r)
		if len(r.rules) > 0 && len(rows) == 0 {
			t.Errorf("%s: has a rule and no result table", r.heading)
		}
		if len(rows) == 0 {
			continue
		}
		tables++
		answers := 0
		for col, name := range head {
			if slices.Contains([]string{"Who", "Send", "From", "Network", "Body"}, name) {
				continue
			}
			answers++
			// "Answer" is the section's own policy. A rule ID is the policy of
			// the section that shows that rule. build changes a recipe, so each
			// column starts from a fresh parse.
			fresh := parse()
			policy := fresh[i]
			if name != "Answer" {
				m := columnRule.FindStringSubmatch(name)
				if m == nil {
					t.Fatalf("%s: column %q is neither Answer nor a rule ID", r.heading, name)
				}
				at := slices.IndexFunc(fresh, func(r *recipe) bool {
					return slices.ContainsFunc(r.rules, func(rule map[string]any) bool { return rule["id"] == m[1] })
				})
				if at < 0 {
					t.Fatalf("%s: no section shows rule %s", r.heading, m[1])
				}
				policy = fresh[at]
			}
			t.Run(r.heading+"/"+name, func(t *testing.T) {
				var tests []ConfigTest
				if err := strictDecode(policy.tests[0], &tests); err != nil {
					t.Fatal(err)
				}
				front := docsEdge(t, policy.build(t), valkey, app.URL)
				replay(t, front, tests[0].Request, head, rows, col)
			})
		}
		if answers == 0 {
			t.Errorf("%s: the result table has no answer column", r.heading)
		}
	}
	if marks := len(resultMark.FindAll(b, -1)); tables != marks || tables == 0 {
		t.Errorf("ran %d result tables, the page has %d Result markers", tables, marks)
	}
}

// docsEdge runs an edge holding c and returns its address. Rule IDs get a
// unique suffix, since their counts outlive a run in the shared Valkey.
func docsEdge(t *testing.T, c snapshot.Config, valkey, upstream string) string {
	t.Helper()
	c.Version = 1
	for i := range c.RateLimitRules {
		c.RateLimitRules[i].ID += "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	boot := t.TempDir() + "/bootstrap.json"
	raw, err := json.Marshal(snapshot.Envelope{ExportedAt: time.Now(), Active: &c})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boot, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := edge.LoadConfig(env(map[string]string{
		"BOOTSTRAP_PATH": boot, "UPSTREAM_URL": upstream, "TRUSTED_PROXIES": "127.0.0.1/32", "DRAIN_DELAY": "1ms",
		"CLIENT_IP_SOURCE": "cloudflare", "VIEWER_HEADERS": "ip.src.asnum=X-Viewer-Asn",
		"VALKEY_URL": "redis://" + valkey, "VALKEY_TIMEOUT": "5s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := net.Listen("tcp", "127.0.0.1:0")
	in, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- edge.New(cfg, slog.New(slog.DiscardHandler), nil).Run(ctx, pub, in) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, func() bool {
		resp, err := http.Get("http://" + in.Addr().String() + "/readyz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == 200
	})
	return "http://" + pub.Addr().String()
}

// replay sends each row's requests and compares the answers with column col,
// written "10 × 401, then 5 × 429", or "429" for one request. The method, host
// and path are those of to, the section's first policy test, unless a row says
// where its body is posted.
func replay(t *testing.T, front string, to TestRequest, head []string, rows [][]string, col int) {
	t.Helper()
	cell := func(row []string, name string) string {
		i := slices.Index(head, name)
		if i < 0 {
			t.Fatalf("the result table has no %s column", name)
		}
		return row[i]
	}
	sent := 0
	for i, row := range rows {
		n, err := strconv.Atoi(cell(row, "Send"))
		if err != nil {
			t.Fatal(err)
		}
		body := sentBody.FindStringSubmatch(cell(row, "Body"))
		if body == nil {
			t.Fatalf("row %d: Body is not one code span, or one with how it is sent", i+1)
		}
		var runs []string
		last, count := 0, 0
		flush := func() {
			if count > 0 {
				runs = append(runs, fmt.Sprintf("%d × %d", count, last))
			}
		}
		for range n {
			sent++
			ip, network := cell(row, "From"), cell(row, "Network")
			if ip == "new each time" {
				ip = fmt.Sprintf("198.18.%d.%d", sent/250, sent%250+1)
			}
			if network == "new each time" {
				network = fmt.Sprintf("AS%d", 65000+sent)
			}
			contentType := "application/x-www-form-urlencoded"
			if strings.HasPrefix(body[1], "{") {
				contentType = "application/json"
			}
			data, encoding, path := []byte(strings.ReplaceAll(body[1], "#", strconv.Itoa(sent))), "", to.Path
			switch body[2] {
			case "sent as":
				contentType = body[3]
			case "posted to":
				path = body[3]
			case "compressed with":
				var b bytes.Buffer
				zw := gzip.NewWriter(&b)
				_, _ = zw.Write(data)
				_ = zw.Close()
				data, encoding = b.Bytes(), body[3]
			case "padded with spaces to":
				size, err := strconv.Atoi(body[3])
				if err != nil {
					t.Fatal(err)
				}
				data = append(data, bytes.Repeat([]byte(" "), size-len(data))...)
			}
			req, err := http.NewRequestWithContext(t.Context(), to.Method, front+path, bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = to.Host
			req.Header.Set("CF-Connecting-IP", ip)
			req.Header.Set("Content-Type", contentType)
			if encoding != "" {
				req.Header.Set("Content-Encoding", encoding)
			}
			if asn, ok := strings.CutPrefix(network, "AS"); ok {
				req.Header.Set("X-Viewer-Asn", asn)
			} else if network != "none" {
				t.Fatalf("row %d: network %q", i+1, network)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != last {
				flush()
				last, count = resp.StatusCode, 0
			}
			count++
		}
		flush()
		want := strings.Split(row[col], ", then ")
		for j, w := range want {
			if !answerRun.MatchString(w) {
				want[j] = "1 × " + w
			}
		}
		if !slices.Equal(runs, want) {
			t.Errorf("row %d, %s\nanswers %s\nthe page says %s", i+1, strings.Join(row, " | "), strings.Join(runs, ", then "), row[col])
		}
	}
}
