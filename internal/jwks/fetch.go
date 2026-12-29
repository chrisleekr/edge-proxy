package jwks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Client fetches JWKS URLs that admin users entered, so every connection
// passes the SSRF guard.
type Client struct{ http *http.Client }

// NewClient builds a fetcher. allowedHosts may resolve to private addresses
// (JWKS_ALLOWED_HOSTS); roots is nil for the system pool.
func NewClient(allowedHosts []string, timeout time.Duration, roots *x509.CertPool) *Client {
	allowed := map[string]bool{}
	for _, h := range allowedHosts {
		allowed[strings.ToLower(h)] = true
	}
	tr := &http.Transport{
		// No proxy: a proxy would make the dial check see only the proxy.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			if host, _, _ := net.SplitHostPort(addr); !allowed[strings.ToLower(host)] {
				// Checked on the address actually dialed, so a name that
				// resolves differently between a check and the dial (DNS
				// rebinding) can't reach a private address.
				d.Control = guard
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: timeout,
	}
	return &Client{http: &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
				return errors.New("redirect must stay on the same https host")
			}
			return nil
		},
	}}
}

// ErrNonPublic marks a fetch the SSRF guard refused, so callers can say so
// in words rather than as a dial error.
var ErrNonPublic = errors.New("non-public address")

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10") // shared address space, internal in many clouds
	nat64 = netip.MustParsePrefix("64:ff9b::/96")  // embeds an IPv4 address
	// Global unicast IPv6 is allocated only from 2000::/3; anything else is
	// reserved, local or a transition form.
	globalV6 = netip.MustParsePrefix("2000::/3")
	// Special-purpose blocks the standard library counts as global unicast.
	// Labs, tunnels and translators can route them to internal hosts.
	reserved = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),    // documentation
		netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // documentation
		netip.MustParsePrefix("203.0.113.0/24"),  // documentation
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"),     // protocol assignments: Teredo, benchmarking, ORCHID
		netip.MustParsePrefix("2001:db8::/32"), // documentation
		netip.MustParsePrefix("2002::/16"),     // 6to4
		netip.MustParsePrefix("3fff::/20"),     // documentation
	}
)

func guard(_, address string, _ syscall.RawConn) error {
	// Control always gets ip:port; anything else parses to the zero
	// address, which blocked refuses.
	ap, _ := netip.ParseAddrPort(address)
	if blocked(ap.Addr()) {
		return fmt.Errorf("fetch to %w %s refused", ErrNonPublic, ap.Addr())
	}
	return nil
}

// blocked covers loopback, link-local (cloud metadata), private, multicast,
// unspecified and shared addresses.
func blocked(a netip.Addr) bool {
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a) || a.Is6() && !globalV6.Contains(a) {
		return true
	}
	return slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Fetch GETs a JWKS URL and returns the body, at most MaxBytes.
func (c *Client) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	return c.fetch(ctx, rawURL, MaxBytes, "jwks")
}

// FetchMax GETs any other URL the SSRF guard covers, such as a crawler
// range list, and returns the body, at most maxBytes.
func (c *Client) FetchMax(ctx context.Context, rawURL string, maxBytes int) ([]byte, error) {
	return c.fetch(ctx, rawURL, maxBytes, "source")
}

// fetch names what it fetches in its errors, which are logged.
func (c *Client) fetch(ctx context.Context, rawURL string, maxBytes int, what string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		// The parse error quotes the URL, whose query may hold a secret.
		return nil, fmt.Errorf("%s url is not a valid URL", what)
	}
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("%s url must be https", what)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Do returns a *url.Error, which quotes the URL; fetch errors are
		// logged and the query may hold a secret, so keep only the cause.
		return nil, fmt.Errorf("%s fetch: %w", what, errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s fetch: status %d", what, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", what, maxBytes)
	}
	return b, nil
}
