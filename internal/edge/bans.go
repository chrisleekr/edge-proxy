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
	Instance string `json:"instance"`
	Cursor   int64  `json:"cursor"`
	// ManualTag is the tag of the manual bans this edge holds.
	ManualTag string      `json:"manual_tag,omitempty"`
	Bans      []BanReport `json:"bans,omitempty"`
}

// BanSyncAnswer carries the bans changed since the cursor, oldest first, and
// the bans people set when they differ from the ones the edge holds.
type BanSyncAnswer struct {
	Cursor int64       `json:"cursor"`
	More   bool        `json:"more"` // the page was full: ask again now
	Bans   []SharedBan `json:"bans"`
	// Manual is absent when nothing changed, and from an older admin.
	Manual *ManualBans `json:"manual,omitempty"`
	// Capture is set while a live capture is on. It travels here because this
	// is the request every edge makes each second.
	Capture *CaptureOffer `json:"capture,omitempty"`
}

// ManualBans are all the bans people set that have not ended. Tag names the
// content, so an edge gets the set again only when it differs.
type ManualBans struct {
	Tag  string      `json:"tag"`
	Bans []ManualBan `json:"bans"`
}

// ManualBan is one of them. The reason stays in admin.
type ManualBan struct {
	IP    string `json:"ip"`    // the ban key, as in BanReport
	Start int64  `json:"start"` // Unix ms
	End   int64  `json:"end"`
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
	// manualTag is the tag of the manual bans in service.
	manualTag string
	// manualErr is why the last manual set was refused, so a set that stays
	// bad is logged once and not at every sync.
	manualErr string
	captures  capturer
	// offer is the capture in the last answer, asked for at asked.
	offer *CaptureOffer
	asked time.Time
}

func (d *banSyncer) run(ctx context.Context) {
	defer d.captures.wg.Wait()
	failures := 0
	for {
		var more bool
		err := errors.New("panic")
		guard(d.p.m, d.p.log, "ban sync", func() { more, err = d.sync(ctx, d.p.store.load().active.banRules) })
		if err == nil {
			// Not from sync, which also runs before this edge serves a policy.
			d.captures.follow(ctx, d.offer, d.asked)
		}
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
	in := BanSync{Instance: d.p.cfg.Instance, Cursor: d.cursor, ManualTag: d.manualTag}
	for ip, b := range pending {
		in.Bans = append(in.Bans, BanReport{IP: ip.String(), Rule: b.Rule, Host: b.Host, Path: b.Path, Start: b.Start, End: b.End, Country: b.Country, ASN: b.ASN, UserAgent: b.UserAgent})
	}
	body, _ := json.Marshal(in) // only marshalable fields
	d.asked = d.edge.now()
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
	// Before the lifts: a person who changes a trap's ban lifts it and sets
	// their own, and the client must not get through in between.
	d.applyManual(a.Manual)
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
	d.cursor, d.offer = a.Cursor, a.Capture
	return a.More, nil
}

// applyManual puts the bans people set in service, all of them at once. A set
// this edge can't use keeps the current one and is counted, but does not fail
// the sync: trap bans and lifts must still get through.
func (d *banSyncer) applyManual(m *ManualBans) {
	if m == nil {
		return
	}
	set, err := manualSet(m.Bans, d.edge.now())
	if err != nil {
		d.p.m.banSyncFailures.Add(1)
		if msg := err.Error(); msg != d.manualErr {
			d.manualErr = msg
			d.p.log.Warn("manual bans refused; keeping the current ones", "error", msg)
		}
		return
	}
	d.manualTag, d.manualErr = m.Tag, ""
	d.p.m.manualBans.Store(int64(len(set)))
	if len(set) == 0 {
		d.edge.manualBans.Store(nil)
		return
	}
	d.edge.manualBans.Store(&set)
}

// manualSet keys the bans by address. An end past MaxManualBan from now is cut
// to it, not refused: one bad end must not hold up every other change.
func manualSet(bans []ManualBan, now time.Time) (map[netip.Addr]ratelimit.Ban, error) {
	if len(bans) > MaxManualBans {
		return nil, fmt.Errorf("%d bans, over the limit of %d", len(bans), MaxManualBans)
	}
	latest := now.Add(MaxManualBan).UnixMilli()
	set := make(map[netip.Addr]ratelimit.Ban, len(bans))
	for i, b := range bans {
		ip, err := netip.ParseAddr(b.IP)
		if err != nil {
			return nil, fmt.Errorf("ban %d: %w", i, err)
		}
		// Requests look up the key, so any other address would match no one.
		if clean(ip) != ip || ratelimit.BanKey(ip) != ip {
			return nil, fmt.Errorf("ban %d: %s is not a ban key", i, b.IP)
		}
		set[ip] = ratelimit.Ban{Start: b.Start, End: min(b.End, latest)}
	}
	return set, nil
}
