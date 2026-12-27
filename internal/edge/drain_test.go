package edge

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A draining edge answers and then closes the connection, so the load balancer
// stops reusing it while requests are still served. Otherwise shutdown closes
// it as a request arrives, and a POST lost that way is not retried.
func TestDrainingEdgeClosesConnectionsAfterAnswering(t *testing.T) {
	h := newHarness(t, nil)
	h.load(envelope(testConfig(1)))
	addr := h.front.Listener.Addr().String()
	const post = " HTTP/1.1\r\n" + viewer + "Content-Length: 2\r\n\r\nhi"

	for _, tc := range []struct {
		name, path string
		status     int
	}{
		{"upstream answer", "/", 200},
		{"edge answer", "/a%5Cb", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.srv.edge.draining.Store(false)
			resp, conn, br := raw(t, addr, "POST "+tc.path+post)
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != tc.status || resp.Close {
				t.Fatalf("before the drain: %d, close %v", resp.StatusCode, resp.Close)
			}
			h.srv.edge.draining.Store(true)
			_, _ = io.WriteString(conn, "POST "+tc.path+post)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("request on a kept connection not answered: %v", err)
			}
			if resp.StatusCode != tc.status || !resp.Close {
				t.Fatalf("during the drain: %d, close %v", resp.StatusCode, resp.Close)
			}
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatalf("answer cut: %v", err)
			}
			if _, err := br.ReadByte(); err != io.EOF {
				t.Fatalf("connection still open after the answer: %v", err)
			}
		})
	}
}

// Draining doesn't touch what holds its own connection: a WebSocket opened
// during the drain gets a clean 101 and works, and a stream runs to its end.
func TestDrainingEdgeKeepsStreamsAndWebSockets(t *testing.T) {
	h := newHarness(t, nil)
	h.load(envelope(testConfig(1)))
	h.appHandler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chat" {
			wsUpstream(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for range 3 {
			_, _ = io.WriteString(w, "data: x\n\n")
			_ = http.NewResponseController(w).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}
	h.srv.edge.draining.Store(true)
	addr := h.front.Listener.Addr().String()

	resp, conn, br := raw(t, addr, wsHandshake)
	if got := resp.Header.Values("Connection"); resp.StatusCode != 101 || len(got) != 1 || got[0] != "Upgrade" {
		t.Fatalf("handshake %d, Connection %q", resp.StatusCode, got)
	}
	echo(t, conn, br, "ping")

	if got := readBody(t, h.do("GET", "/events", nil, "Accept", "text/event-stream")); strings.Count(got, "data: x") != 3 {
		t.Fatalf("stream cut: %q", got)
	}
}
