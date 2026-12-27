package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/ratelimit"
)

const (
	// banSyncEvery is how long a ban set on one edge can take to reach the
	// others, on top of one request to admin.
	banSyncEvery = time.Second
	// banSyncGap spaces syncs while many bans arrive, so each carries a batch.
	banSyncGap = 100 * time.Millisecond
	// banSyncMaxWait caps the backoff while admin fails.
	banSyncMaxWait = 10 * time.Second
	// banSyncTimeout bounds one sync, so a hung admin can't hold the loop.
	banSyncTimeout = 5 * time.Second
	// maxBanSyncBytes bounds the body read. A full page of the longest text,
	// every character escaped, fits.
	maxBanSyncBytes = 8 << 20
)

// BanSync is what an edge posts to admin's /v1/bans: the bans admin has not
// accepted yet, and how far it has read the fleet's.
type BanSync struct {
	Instance string      `json:"instance"`
	Cursor   int64       `json:"cursor"`
	Bans     []BanReport `json:"bans,omitempty"`
}

// BanSyncAnswer carries the bans changed since the cursor, oldest first.
type BanSyncAnswer struct {
	Cursor int64       `json:"cursor"`
	More   bool        `json:"more"` // the page was full: ask again now
	Bans   []SharedBan `json:"bans"`
}

// SharedBan is one ban any edge reported. Lifted is when a person last lifted
// the address (Unix ms), 0 for never: the ban runs unless it started before.
type SharedBan struct {
	BanReport
	Lifted int64 `json:"lifted,omitempty"`
}

// banSyncer reports this edge's bans to admin and copies the other edges'
// into the local table. Requests read only that table, so admin down means
// bans stay on the edge that set them until it is back.
type banSyncer struct {
	p      *poller
	edge   *Edge
	every  time.Duration
	cursor int64
	live   map[string]bool // the rules cursor was read with
}

func (d *banSyncer) run(ctx context.Context) {
	failures := 0
	for {
		var more bool
		err := errors.New("panic")
		guard(d.p.m, d.p.log, "ban sync", func() { more, err = d.sync(ctx, d.p.store.load().active.banRules) })
		wait, wake := jitter(d.every), d.edge.banWake
		switch {
		case err != nil:
			failures++
			// A nil channel: a new ban must not cut the backoff short.
			wait, wake = jitter(min(d.every<<min(failures, 4), banSyncMaxWait)), nil
			d.p.m.banSyncFailures.Add(1)
			d.p.log.Warn("ban sync failed; keeping current bans", "error", err.Error())
		case more:
			failures, wait = 0, 0
		default:
			failures = 0
			if !pause(ctx, banSyncGap, nil) {
				return
			}
		}
		if !pause(ctx, wait, wake) {
			return
		}
	}
}

// pause waits for d or a wake. It is false once ctx ends.
func pause(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-wake:
	}
	return true
}

// sync makes one round trip. live is the rules that set bans. more asks for
// another at once.
func (d *banSyncer) sync(ctx context.Context, live map[string]bool) (more bool, err error) {
	// The table keeps one ban per address and passes over one whose rule is not
	// live, so a rule that comes back needs every ban read again.
	if !maps.Equal(d.live, live) {
		d.live, d.cursor = live, 0
	}
	pending := d.edge.bans.Pending(d.edge.now().UnixMilli(), MaxBanReports)
	in := BanSync{Instance: d.p.cfg.Instance, Cursor: d.cursor}
	for ip, b := range pending {
		in.Bans = append(in.Bans, BanReport{IP: ip.String(), Rule: b.Rule, Host: b.Host, Path: b.Path, Start: b.Start, End: b.End})
	}
	body, _ := json.Marshal(in) // only marshalable fields
	ctx, cancel := context.WithTimeout(ctx, banSyncTimeout)
	defer cancel()
	// AdminURL was validated at startup, so the request can't fail to build.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.p.cfg.AdminURL.JoinPath("v1", "bans").String(), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+d.p.cfg.ServiceToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.p.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	// Accepted, or refused for good, as an older admin does when this edge's
	// clock is far off: the same batch again would only block every later one.
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnprocessableEntity {
		for ip, b := range pending {
			d.edge.bans.MarkReported(ip, b)
		}
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("admin answered %d with %d bans sent", resp.StatusCode, len(pending))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBanSyncBytes))
	if err != nil {
		return false, err
	}
	if more, err = d.apply(b, live); err != nil {
		return false, err
	}
	return more || len(pending) == MaxBanReports, nil
}

// apply copies one answer into the table, or changes nothing when it can't
// read all of it. Unknown fields are ignored so a newer admin can add some.
func (d *banSyncer) apply(body []byte, live map[string]bool) (more bool, err error) {
	var a BanSyncAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		return false, err
	}
	ips := make([]netip.Addr, len(a.Bans))
	for i, b := range a.Bans {
		ip, err := netip.ParseAddr(b.IP)
		if err != nil {
			return false, fmt.Errorf("ban %d: %w", i, err)
		}
		ips[i] = ip
	}
	now := d.edge.now().UnixMilli()
	for i, b := range a.Bans {
		// The lift first: this edge may still hold the ban it ended.
		if b.Lifted > 0 {
			d.edge.bans.Lift(ips[i], b.Lifted)
		}
		if b.Start >= b.Lifted && b.End > now && !d.edge.bans.Import(ips[i], ratelimit.Ban{Rule: b.Rule, Start: b.Start, End: b.End, Host: b.Host, Path: b.Path}, now, live) {
			d.edge.m.banDropped.Add(1)
		}
	}
	d.cursor = a.Cursor
	return a.More, nil
}
