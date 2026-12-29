package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	errUpstreamTimeout = errors.New("upstream response headers timed out")
	// errBodyStalled is the same deadline passing while the client still owed body bytes.
	errBodyStalled = errors.New("client body stalled past the upstream timeout")
	errShutdown    = errors.New("the edge is shutting down")
)

// upstreamRoots is nil (the system pool) except in tests.
var upstreamRoots *x509.CertPool

func newTransport(c *Config) *http.Transport {
	d := &net.Dialer{Timeout: c.DialTimeout, KeepAlive: 30 * time.Second}
	addr := c.Upstream.Host // config sets the port
	return &http.Transport{
		// Never use an environment proxy: the upstream is deployment-defined.
		Proxy: nil,
		// Every connection goes to UPSTREAM_URL. The request URL's host can
		// differ (see rewrite) but only names the TLS server, never the address.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: upstreamRoots, MinVersion: tls.VersionTLS12},
		// Pools are per Host for an https upstream, and a client picks the
		// Host, so the total is capped too.
		MaxIdleConns:        c.MaxIdleConns,
		MaxIdleConnsPerHost: c.MaxIdleConns,
		// Below the 60s idle timeout common to load balancers and gateways,
		// so the edge closes idle upstream connections first. Go does not
		// resend a non-idempotent request, such as a POST, that meets a
		// connection the upstream just closed, and the client gets a 502.
		IdleConnTimeout: 50 * time.Second,
		// The edge forwards the client's Accept-Encoding as sent. Otherwise
		// the transport asks for gzip itself and decompresses the response,
		// dropping its Content-Length.
		DisableCompression:    true,
		TLSHandshakeTimeout:   c.DialTimeout,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
	}
}

// proxy is step 10. It never retries: a request may not be safe to repeat,
// and retries multiply load during an incident.
func (e *Edge) proxy(st *reqState, r *http.Request) {
	if r.ContentLength > st.set.bodyLimit {
		e.reject(st, kPayloadTooLarge, reasonPayloadTooLarge)
		return
	}
	// A failed buffered read consumed part of the body, so it can't be forwarded.
	switch {
	case st.bodyLarge.Load():
		e.reject(st, kPayloadTooLarge, reasonPayloadTooLarge)
		return
	case st.bodySlow.Load():
		e.reject(st, kBadRequest, reasonBodyTimeout)
		return
	case st.bodyBad.Load():
		e.reject(st, kBadRequest, reasonBodyInvalid)
		return
	}
	// A body the rules already buffered is in memory: net/http's background read
	// would hit a re-armed deadline while the upstream is slow to take the body,
	// and cancel the request. The limit and deadline were enforced during that read.
	// Only a held body with an unread rest still comes from the client; an oversize
	// state alone does not say so, as a body read whole can be oversize too.
	hb, buffered := r.Body.(*heldBody)
	buffered = buffered && hb.rest == nil
	// The rules are done: drop the second reference to the buffer, so it is freed
	// once the upstream has read it, when its budget share is returned.
	st.fields.body.data = nil
	// Header rules can't read body fields and the access line names only the
	// fields read, so nothing reads the decoded text from here on: drop it and
	// return its room before the transport can release the buffer's share. With
	// textRoom 0 a later build returns "" too.
	if b := &st.fields.body; b.textRoom > 0 {
		st.fields.bodyText = ""
		st.bodyKeep -= b.textRoom
		st.bodyReserved.Add(-b.textRoom)
		st.bodies.held.Add(-b.textRoom)
		b.textRoom = 0
	}
	var upload *body
	if r.ContentLength != 0 && !buffered {
		// A slow-body client can't hold a connection forever, and the
		// deadline is cleared at EOF so it never cuts a response stream.
		rc := http.NewResponseController(st.sw.ResponseWriter)
		_ = rc.SetReadDeadline(st.start.Add(time.Duration(st.ver.c.Config.Global.Defaults.BodyReadTimeout)))
		upload = &body{ReadCloser: http.MaxBytesReader(st.sw.ResponseWriter, r.Body, st.set.bodyLimit), rc: rc, st: st}
		r.Body = upload
	}

	// The upstream must send response headers within the timeout; the body
	// may then stream for as long as it needs (SSE, downloads).
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	timer := time.AfterFunc(st.set.upstreamTimeout, func() {
		// The upstream can't answer a body it has not been sent, so a read
		// still waiting on the client is the client's delay.
		if st.bodyWait.Load() {
			cancel(errBodyStalled)
			return
		}
		cancel(errUpstreamTimeout)
	})
	defer timer.Stop()
	if upload != nil {
		defer upload.cutWhenDone(ctx)()
	}

	st.upTimer = timer
	// st.ctx wraps ctx, so one WithContext copy of r carries both.
	st.ctx = stateCtx{Context: ctx, st: st}
	e.rp.ServeHTTP(&st.sw, r.WithContext(&st.ctx))
}

// newReverseProxy is the one ReverseProxy every request shares. Its hooks
// find the request's state in its context, so a request builds no proxy
// or closures of its own.
func (e *Edge) newReverseProxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			e.rewrite(pr, stateOf(pr.In))
		},
		Transport:  newTransport(e.cfg),
		BufferPool: e.pool,
		ModifyResponse: func(resp *http.Response) error {
			st := stateOf(resp.Request)
			st.upTimer.Stop()
			st.upstream, st.headersAt = true, e.now()
			e.countResponse(st, resp.StatusCode)
			// Edge-managed: replaces any the upstream sent.
			st.setRateLimitHeaders(resp.Header)
			st.setCORS(resp.Header)
			return nil
		},
		ErrorHandler: func(_ http.ResponseWriter, r *http.Request, err error) { e.proxyError(stateOf(r), r, err) },
	}
}

// stateCtx carries the request's state to the shared proxy's hooks. It
// lives inside reqState, so attaching it allocates nothing.
type stateCtx struct {
	context.Context
	st *reqState
}

type stateKey struct{}

func (c *stateCtx) Value(key any) any {
	if key == (stateKey{}) {
		return c.st
	}
	return c.Context.Value(key)
}

// stateOf is the state proxy attached to r, or to the request r was cloned from.
func stateOf(r *http.Request) *reqState { return r.Context().Value(stateKey{}).(*reqState) }

// rewrite builds the upstream request. Forwarding headers come only from
// trusted values; SetXForwarded would use the LB's address.
// ReverseProxy has already removed hop-by-hop, Forwarded and X-Forwarded-*.
func (e *Edge) rewrite(pr *httputil.ProxyRequest, st *reqState) {
	u := e.cfg.Upstream
	pr.SetURL(u)
	if raw := pr.In.URL.RawPath; raw != "" {
		// Go sends EscapedPath, which re-encodes the decoded path, turning
		// %2F into "/", when RawPath has a byte a path can't carry raw.
		pr.Out.URL.RawPath = strings.TrimSuffix(u.EscapedPath(), "/") + escapeRaw(raw)
	}
	pr.Out.Host = pr.In.Host
	if u.Scheme == "https" {
		// TLS names the request's own host, as the Host header does, so a
		// load balancer or gateway that picks its certificate and route by
		// SNI serves this host. The dial still goes to UPSTREAM_URL.
		h := st.fields.host
		if h == "" {
			// HTTP/1.0 may omit Host: name the upstream, as an http one is reached.
			h = u.Hostname()
		}
		if u.Port() == "443" && !strings.Contains(h, ":") {
			pr.Out.URL.Host = h // the default port, without an allocation per request
		} else {
			pr.Out.URL.Host = net.JoinHostPort(h, u.Port())
		}
	}
	h := pr.Out.Header
	upstreamHeaders(st.ver.c, &st.ver.headers, st, h, e.strip)
	ip := st.client.ip.String()
	proto := "http"
	if st.client.ssl {
		proto = "https"
	}
	v := make(headerValues, 0, 11)
	v.set(h, "X-Forwarded-For", ip)
	v.set(h, "X-Forwarded-Proto", proto)
	v.set(h, "X-Forwarded-Host", pr.In.Host)
	v.set(h, "X-Request-Id", st.requestID)
	v.set(h, "X-Edge-Client-Ip", ip)
	injectTrace(st, h)
	if c := st.client.country; c != "" {
		v.set(h, "X-Edge-Geo-Country", c)
	}
	if c := st.client.continent; c != "" {
		v.set(h, "X-Edge-Geo-Continent", c)
	}
	if st.client.hasASN {
		v.set(h, "X-Edge-Geo-Asn", strconv.FormatInt(st.client.asn, 10))
	}
	if st.client.ja4 != "" {
		v.set(h, "X-Edge-Tls-Ja4", st.client.ja4)
	}
	if st.authIssuer != "" {
		v.set(h, "X-Edge-Auth-Issuer", st.authIssuer)
		if st.authSub != "" {
			v.set(h, "X-Edge-Auth-Sub", headerSafe(st.authSub))
		}
	}
}

// headerValues hands out one-value slices from a single allocation, for
// edge-owned headers set together. Keys must be canonical, as Header.Set
// would write them; a non-canonical key costs Set another allocation.
type headerValues []string

func (v *headerValues) set(h http.Header, key, val string) {
	*v = append(*v, val)
	n := len(*v)
	h[key] = (*v)[n-1 : n : n]
}

// proxyError maps a failed upstream exchange to a templated response.
func (e *Edge) proxyError(st *reqState, r *http.Request, err error) {
	if st.sw.status == http.StatusSwitchingProtocols {
		// The upstream's 101 was relayed and writing it to the hijacked
		// client connection failed; the upstream answered.
		st.reason, st.rejected = reasonClientGone, true
		e.m.rejected[reasonClientGone].Add(1)
		return
	}
	// ReverseProxy runs ModifyResponse before it checks a 101's Upgrade; the edge writes this response.
	st.upstream = false
	// The transport may have drained the body as it closed it, so net/http would
	// keep a connection whose deadline was cut, and the next request on it would
	// get an empty 200.
	if r.ContentLength != 0 && st.bodyEnd.Load() != bodyAtEnd {
		st.sw.Header().Set("Connection", "close")
	}
	var ne net.Error
	switch {
	case st.bodyLarge.Load():
		e.reject(st, kPayloadTooLarge, reasonPayloadTooLarge)
	// The causes come before bodySlow: ending the exchange also ends a pending
	// body read, which sets it.
	case errors.Is(context.Cause(r.Context()), errUpstreamTimeout):
		// err is the cancellation; the cause says which deadline passed.
		e.upstreamFailed(st, causeTimeout, context.Cause(r.Context()))
		e.reject(st, kGatewayTimeout, reasonUpstreamTimeout)
	case errors.Is(context.Cause(r.Context()), errShutdown):
		// Unanswered, net/http would send an empty 200.
		e.reject(st, kUnavailable, reasonShutdown)
	case st.bodySlow.Load(), errors.Is(context.Cause(r.Context()), errBodyStalled):
		e.reject(st, kBadRequest, reasonBodyTimeout)
	case r.Context().Err() != nil:
		// The client left; there is no one to answer.
		st.reason, st.rejected = reasonClientGone, true
		e.m.rejected[reasonClientGone].Add(1)
	case st.bodyBad.Load():
		e.reject(st, kBadRequest, reasonBodyInvalid)
	case errors.As(err, &ne) && ne.Timeout():
		e.upstreamFailed(st, causeTimeout, err)
		e.reject(st, kGatewayTimeout, reasonUpstreamTimeout)
	case isTLSRefusal(err):
		// The LB has no certificate for this Host, which the client chose.
		e.upstreamFailed(st, causeTLS, err)
		e.reject(st, kBadGateway, reasonUpstreamTLS)
	default:
		e.upstreamFailed(st, causeOf(err), err)
		e.reject(st, kBadGateway, reasonUpstreamError)
	}
}

// upstreamCause is why the edge got no answer from the upstream. 0 is none;
// otherwise it names UpstreamCauses[c-1].
type upstreamCause uint8

const (
	causeNone upstreamCause = iota
	causeDNS
	causeRefused
	causeReset
	causeTLS
	causeTimeout
	causeOther
)

// UpstreamCauses names each upstreamCause from causeDNS on. Reports and the
// access line use these names, and admin accepts only them.
var UpstreamCauses = [...]string{"dns", "refused", "reset", "tls", "timeout", "other"}

// causeOf sorts a failed exchange that is neither a timeout nor a TLS
// refusal: a name that doesn't resolve, nothing listening, a connection the
// upstream dropped, or anything else.
func causeOf(err error) upstreamCause {
	switch _, dns := errors.AsType[*net.DNSError](err); {
	case dns:
		return causeDNS
	case errors.Is(err, syscall.ECONNREFUSED):
		return causeRefused
	case errors.Is(err, syscall.ECONNRESET):
		return causeReset
	}
	return causeOther
}

// upstreamFailed counts the cause once, here on the error path, and keeps it
// and the error for the access line. The writer goroutine formats the error:
// a warn line per failure would take the log handler's lock on the request
// path during an outage. A proxied request always has a version.
func (e *Edge) upstreamFailed(st *reqState, c upstreamCause, err error) {
	st.cause, st.upErr = c, err
	e.m.upstreamErrors[c-1].Add(1)
	st.ver.stats.causes[c-1].Add(1)
}

// isTLSRefusal reports a handshake the upstream refused, or whose certificate
// doesn't name the request's host. crypto/tls returns a received alert as a
// *net.OpError with Op "remote error".
func isTLSRefusal(err error) bool {
	var cve *tls.CertificateVerificationError
	var oe *net.OpError
	return errors.As(err, &cve) || errors.As(err, &oe) && oe.Op == "remote error"
}

// body enforces the limit and read deadline and records why reading failed,
// because the transport doesn't preserve the error type.
type body struct {
	io.ReadCloser
	rc *http.ResponseController
	st *reqState
}

func (b *body) Read(p []byte) (int, error) {
	b.st.bodyWait.Store(true)
	n, err := b.ReadCloser.Read(p)
	b.st.bodyWait.Store(false)
	var mbe *http.MaxBytesError
	switch {
	case err == nil:
	case errors.Is(err, io.EOF):
		b.st.bodyEnd.CompareAndSwap(0, bodyAtEnd)
		_ = b.rc.SetReadDeadline(time.Time{})
	case errors.As(err, &mbe):
		b.st.bodyLarge.Store(true)
	case errors.Is(err, os.ErrDeadlineExceeded):
		b.st.bodySlow.Store(true)
	case errors.Is(err, http.ErrBodyReadAfterClose):
		// The transport closes the body when the exchange fails, such as an HTTP/2 reset mid-upload; not the client's fault.
	default:
		// Broken framing, such as a bad chunk length. The transport returns
		// it as the exchange's error, which would read as an upstream failure.
		b.st.bodyBad.Store(true)
	}
	return n, err
}

// How a request's body ended. The first to be set wins.
const (
	bodyAtEnd int32 = iota + 1 // read to its end
	bodyCut                    // its read deadline was expired
)

// cutWhenDone expires the read deadline when ctx is done, until the returned
// stop is called. Reading a body, or closing it unread, waits on the client,
// so a silent one would hold up the answer. At the end of the body net/http
// watches the connection for the next request, and the deadline would break it.
func (b *body) cutWhenDone(ctx context.Context) (stop func() bool) {
	return context.AfterFunc(ctx, func() {
		if b.st.bodyEnd.CompareAndSwap(0, bodyCut) {
			_ = b.rc.SetReadDeadline(time.Unix(1, 0))
		}
	})
}

// rejectCutBody answers a request whose body shutdown cut while a rule read it.
// The rules saw an unreadable body, so acting on them would refuse or ban a
// client for the edge's own shutdown.
func (e *Edge) rejectCutBody(st *reqState, r *http.Request) bool {
	if st.bodyEnd.Load() != bodyCut || !errors.Is(context.Cause(r.Context()), errShutdown) {
		return false
	}
	e.reject(st, kUnavailable, reasonShutdown)
	return true
}

// bufferSize is the size of every pooled buffer.
const bufferSize = 32 << 10

// bufferPool shares 32 KB buffers between the proxy's copies and responses.
// It holds array pointers, so Put converts the slice back without the
// allocation that boxing a slice header would cost.
type bufferPool struct{ p sync.Pool }

func newBufferPool() *bufferPool {
	return &bufferPool{p: sync.Pool{New: func() any { return new([bufferSize]byte) }}}
}

func (b *bufferPool) Get() []byte { return b.p.Get().(*[bufferSize]byte)[:] }

// Put takes back a buffer from Get; both callers return it unchanged.
func (b *bufferPool) Put(buf []byte) { b.p.Put((*[bufferSize]byte)(buf)) }

// pathSafe are the bytes RFC 3986 §3.3 allows raw in a path, plus "%".
const pathSafe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/%"

// escapeRaw percent-encodes only the bytes a path can't carry raw, keeping
// every escape the client sent, so the upstream decodes the same path.
func escapeRaw(p string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if c := p[i]; strings.IndexByte(pathSafe, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.Write([]byte{'%', hex[c>>4], hex[c&15]})
		}
	}
	return b.String()
}
