package edge

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/chrisleekr/edge-proxy/internal/expr"
)

// fields implements expr.Request for one request. Values that cost work to
// extract (query args, cookies, the full URI) are computed on first use only.
type fields struct {
	r    *http.Request
	c    *client
	path string // normalized
	host string // lowercase, no port
	// loc resolves edge.locale on first read; nil when the
	// request's locale setting is off.
	loc       *localeResolver
	locale    string
	localeSet bool
	// claims holds verified JWT claims as strings; nil without a verified token.
	claims map[string][]string
	// bots is the snapshot's verified crawler ranges.
	bots *expr.IPSet
	// lists is the IP list set admin serves; nil until the first fetch or
	// while no list is on.
	lists *expr.IPLists
	// ipLists are the names of the lists holding the client address.
	ipLists []string
	// floor is the snapshot's browser_outdated floor by browser kind.
	floor   [4]int
	signals uint16

	args url.Values
	// cookies are sorted by name, in request order within a name, so one
	// name's values are a contiguous run of cookieVals.
	cookies                   []*http.Cookie
	cookieVals                []string
	uri, fullURI, cookie, xff string
	query                     string // http.request.uri.query.decoded
	bodyText                  string // http.request.body.decoded
	parsed                    uint16 // bit set of what has been parsed

	// st is the request's state, for the lazy body read.
	st *reqState
	// body is what the one buffered read found, valid once parsedBody is set.
	// reads are the body fields rules read, for the access line.
	body   bodyData
	reads  [maxBodyReads]bodyRef
	nReads int
}

const (
	parsedArgs uint16 = 1 << iota
	parsedCookies
	parsedURI
	parsedFullURI
	parsedCookie
	parsedXFF
	parsedSignals
	parsedIPLists
	parsedBody
	parsedQuery
	parsedBodyText
)

// once returns *v, computing it on the first call for bit. Every rule in
// every phase reads the same fields, so each value is built once.
func (f *fields) once(bit uint16, v *string, build func(*fields) string) string {
	if f.parsed&bit == 0 {
		*v = build(f)
		f.parsed |= bit
	}
	return *v
}

func newFields(r *http.Request, c *client, path string) fields {
	return fields{r: r, c: c, path: path, host: hostOnly(r.Host)}
}

// hostOnly lowercases the host and drops any port, IPv6 brackets and a
// trailing dot.
func hostOnly(h string) string {
	// Most hosts have no port; SplitHostPort would allocate an error for them.
	if strings.Contains(h, ":") {
		if hp, _, err := net.SplitHostPort(h); err == nil {
			h = hp
		}
	}
	// A trailing dot names the same DNS host (an absolute name).
	return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"), "."))
}

func (f *fields) String(name string) string {
	r := f.r
	switch name {
	case "http.request.full_uri":
		return f.once(parsedFullURI, &f.fullURI, buildFullURI)
	case "http.request.uri":
		return f.once(parsedURI, &f.uri, func(f *fields) string { return f.r.URL.RequestURI() })
	case "http.request.uri.path":
		return f.path
	case "http.request.uri.query":
		return r.URL.RawQuery
	case expr.QueryDecodedField:
		return f.once(parsedQuery, &f.query, buildDecodedQuery)
	case "http.host":
		return f.host
	case "http.request.method":
		return r.Method
	case "http.cookie":
		return f.once(parsedCookie, &f.cookie, func(f *fields) string { return strings.Join(f.r.Header.Values("Cookie"), "; ") })
	// The server canonicalizes header names, so a map read skips the
	// canonicalization Header.Get repeats for every rule.
	case "http.referer":
		v, _ := first(r.Header["Referer"])
		return v
	case "http.user_agent":
		v, _ := first(r.Header["User-Agent"])
		return v
	case "http.x_forwarded_for":
		return f.once(parsedXFF, &f.xff, func(f *fields) string { return strings.Join(f.r.Header.Values("X-Forwarded-For"), ", ") })
	case "ip.src.country":
		return f.c.country
	case "ip.src.continent":
		return f.c.continent
	case "http.request.version":
		return f.c.version
	case "tls.client.ja4":
		return f.c.ja4
	case "tls.client.ja3":
		return f.c.ja3
	case expr.BodyStateField:
		return f.readBody(name, "").state
	case expr.BodyDecodedField:
		// The read records the field for the access line on every call.
		f.readBody(name, "")
		return f.once(parsedBodyText, &f.bodyText, buildDecodedBody)
	default: // edge.locale; expr only passes string fields
		return f.localeValue()
	}
}

func buildDecodedQuery(f *fields) string { return decodedQuery(f.r.URL.RawQuery) }

// emptyPairs is Go's default limit of 10,000 pairs, which spares pairsAllowed a
// copy for any query within it.
var emptyPairs = strings.Repeat("&", 10000-1)

// pairsAllowed reports whether url.ParseQuery reads a query with this many "&".
// Past its limit, which GODEBUG=urlmaxqueryparams changes, the reverse proxy
// forwards no argument at all. Empty pairs can fail only on their number.
func pairsAllowed(separators int) bool {
	pairs := emptyPairs
	if separators > len(pairs) {
		pairs = strings.Repeat("&", separators)
	}
	_, err := url.ParseQuery(pairs[:separators])
	return err == nil
}

// decodedQuery is every pair url.ParseQuery keeps from raw, in request order,
// name and value each decoded once, joined as name=value by &. Pairs with a
// semicolon or a malformed escape are left out, as the reverse proxy drops them
// from the forwarded query.
func decodedQuery(raw string) string {
	if !pairsAllowed(strings.Count(raw, "&")) {
		return ""
	}
	if !queryNeedsDecoding(raw) {
		return raw
	}
	// Decoding only shrinks a pair, so one buffer holds it unless bare names add "=".
	var b strings.Builder
	b.Grow(len(raw))
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" || strings.Contains(pair, ";") || !validEscapes(pair) {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		writeUnescaped(&b, k)
		b.WriteByte('=')
		writeUnescaped(&b, v)
	}
	return b.String()
}

// validEscapes reports whether every % in s starts a two-digit hex escape, the
// only check url.QueryUnescape makes. "=" is not a hex digit, so checking the
// whole pair checks its name and value.
func validEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || unhex(s[i+1]) > 15 || unhex(s[i+2]) > 15 {
				return false
			}
			i += 2
		}
	}
	return true
}

// writeUnescaped writes s as url.QueryUnescape decodes it, without the copy
// QueryUnescape makes per name and value. s has only valid escapes.
func writeUnescaped(b *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		default:
			b.WriteByte(s[i])
		}
	}
}

// unhex is the value of hex digit c, or 16 when c is not one.
func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10
	}
	return 16
}

// queryNeedsDecoding reports whether decodedQuery would differ from raw: an
// escape, a plus, a semicolon, or a pair without "=" (an empty pair included).
func queryNeedsDecoding(raw string) bool {
	if strings.ContainsAny(raw, "%+;") {
		return true
	}
	for pair := range strings.SplitSeq(raw, "&") {
		if !strings.Contains(pair, "=") {
			return true
		}
	}
	return false
}

func buildFullURI(f *fields) string {
	scheme := "http"
	if f.c.ssl {
		scheme = "https"
	}
	host := f.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 literal, as a URI writes it
	}
	return scheme + "://" + host + f.String("http.request.uri")
}

// localeValue is the request's locale, resolved once; "" when locale is off.
func (f *fields) localeValue() string {
	if !f.localeSet && f.loc != nil {
		f.locale = f.loc.resolve(f.r.Header.Get("Accept-Language"))
	}
	f.localeSet = true
	return f.locale
}

func (f *fields) List(name, key string) []string {
	switch name {
	case "http.request.headers":
		// key is canonical (expr canonicalizes at compile time): a map read.
		return f.r.Header[key]
	case "http.request.uri.args":
		if f.parsed&parsedArgs == 0 {
			// ParseQuery skips malformed pairs, as Rewrite drops them from the
			// forwarded query, so rules see what the upstream sees.
			f.args, _ = url.ParseQuery(f.r.URL.RawQuery)
			f.parsed |= parsedArgs
		}
		return f.args[key]
	case "http.request.cookies":
		if f.parsed&parsedCookies == 0 {
			f.cookies = f.r.Cookies()
			slices.SortStableFunc(f.cookies, func(a, b *http.Cookie) int { return strings.Compare(a.Name, b.Name) })
			f.cookieVals = make([]string, len(f.cookies))
			for i, c := range f.cookies {
				f.cookieVals[i] = c.Value
			}
			f.parsed |= parsedCookies
		}
		i, _ := slices.BinarySearchFunc(f.cookies, key, func(c *http.Cookie, k string) int { return strings.Compare(c.Name, k) })
		j := i
		for j < len(f.cookies) && f.cookies[j].Name == key {
			j++
		}
		// Capped, so a caller appending can't overwrite the next name's values.
		return f.cookieVals[i:j:j]
	case expr.SignalsField:
		return signalLists[f.signalBits()]
	case expr.IPListsField:
		return f.ipListNames()
	case expr.BodyJSONField:
		return f.readBody(name, key).json.all[key]
	case expr.BodyFormField:
		return f.readBody(name, key).form.all[key]
	default: // http.request.jwt.claims; expr only passes list fields
		return f.claims[key]
	}
}

// signalBits computes the request's client signals once, on first use.
// Stats count the signals of every request that reaches the config step, so
// every such request computes them, whether or not a rule reads them.
func (f *fields) signalBits() uint16 {
	if f.parsed&parsedSignals == 0 {
		f.signals = signalsOf(f.r.Header, f.c, f.floor)
		f.parsed |= parsedSignals
	}
	return f.signals
}

// ipListNames looks the client address up once per request.
func (f *fields) ipListNames() []string {
	if f.parsed&parsedIPLists == 0 {
		f.ipLists = f.lists.Lookup(f.c.ip)
		f.parsed |= parsedIPLists
	}
	return f.ipLists
}

func (f *fields) IP(string) netip.Addr { return f.c.ip }

func (f *fields) Int(name string) (int64, bool) {
	if name == expr.BodySizeField {
		return f.readBody(name, "").size, true
	}
	return f.c.asn, f.c.hasASN
}

func (f *fields) Bool(name string) bool {
	switch name {
	case "ssl":
		return f.c.ssl
	case expr.DenylistedField:
		return len(f.ipListNames()) > 0
	case "client.verified_bot":
		// No ranges loaded means no verified crawler: an exemption fails closed.
		return f.bots != nil && f.bots.Contains(f.c.ip)
	}
	return f.c.certVerified
}
