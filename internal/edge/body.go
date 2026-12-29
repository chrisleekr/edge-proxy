package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// Body states, as http.request.body.state names them.
const (
	bodyOK                  = "ok"
	bodyAbsent              = "absent"
	bodyOversize            = "oversize"
	bodyUnparsed            = "unparsed"
	bodyUnsupportedEncoding = "unsupported_encoding"
	bodyUnsupportedCharset  = "unsupported_charset"
)

// bodyVals are the values found in one body, by dotted path ("user.role"). A path
// with none has no entry.
type bodyVals struct {
	// all holds every value at a path a condition reads, in body order, so a
	// repeated name can't hide one from a rule.
	all map[string][]string
	// one holds the value the app would read at a path a rate-limit rule counts
	// by. A path with an array or a repeated form name has no entry: picking one
	// of several values would let a client choose its count.
	one map[string]string
}

// parseBody returns the body's state and the values at each path c reads. data is
// the complete body. Only bodyOK comes with values, except that a body read whole but
// over maxBodyValues is bodyUnparsed and keeps the single values rules count by.
// It reads the body the way an Express body-parser upstream does, so a rule on a body
// value cannot be bypassed by a parser difference. bodyOversize is set by the caller.
func parseBody(h http.Header, data []byte, c *snapshot.Compiled) (state string, jsonVals, formVals bodyVals) {
	if len(data) == 0 {
		return bodyAbsent, bodyVals{}, bodyVals{}
	}
	state, isJSON := bodyMedia(h)
	if state != "" {
		return state, bodyVals{}, bodyVals{}
	}
	// body-parser's decoder strips one leading BOM, from form bodies too.
	data = bytes.TrimPrefix(data, bom)
	var ok bool
	if isJSON {
		jsonVals, ok = parseJSONBody(data, c.BodyJSON, c.BodyJSONKeys)
	} else {
		formVals, ok = parseFormBody(data, c.BodyForm, c.BodyFormKeys)
	}
	if !ok {
		return bodyUnparsed, jsonVals, formVals
	}
	return bodyOK, jsonVals, formVals
}

var bom = []byte{0xEF, 0xBB, 0xBF}

// bodyMedia returns the state of a body the headers say the edge can't read, or
// "" and whether it is JSON rather than a form.
func bodyMedia(h http.Header) (state string, isJSON bool) {
	// The edge never decompresses, and body-parser inflates gzip, deflate and br,
	// so an encoded body must never look like an empty one.
	for _, line := range h.Values("Content-Encoding") {
		for tok := range strings.SplitSeq(line, ",") {
			if tok = strings.TrimSpace(tok); tok != "" && !strings.EqualFold(tok, "identity") {
				return bodyUnsupportedEncoding, false
			}
		}
	}
	// Go merges an RFC 2231 starred parameter over the plain one (charset*0=utf-8
	// replaces charset=utf-7) while Node keeps the plain one, so the edge cannot
	// know which charset the upstream reads.
	ct := h.Get("Content-Type")
	if strings.Contains(ct, "*") {
		return bodyUnparsed, false
	}
	// An app may parse other types itself, so a body the edge does not parse is
	// reported as unparsed, never treated as having no value.
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return bodyUnparsed, false
	}
	isJSON = mt == "application/json" || strings.HasSuffix(mt, "+json")
	if !isJSON && mt != "application/x-www-form-urlencoded" {
		return bodyUnparsed, false
	}
	// The edge decodes only UTF-8, while body-parser also reads other utf-* JSON and
	// iso-8859-1 forms, so any other charset ("utf8" included) is reported instead of
	// misread. Go keeps the backslash of a quoted-pair, so charset="utf\-16" is never utf-8.
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return bodyUnsupportedCharset, false
	}
	return "", isJSON
}

func splitPaths(paths []string) [][]string {
	parts := make([][]string, len(paths))
	for i, p := range paths {
		parts[i] = strings.Split(p, ".")
	}
	return parts
}

type jsonWalk struct {
	dec   *json.Decoder
	paths []string // the paths conditions read, then from index keys on those rules count by
	keys  int
	parts [][]string
	out   bodyVals
	n     int  // values recorded
	over  bool // more than maxBodyValues
}

// parseJSONBody collects values the way JSON.parse would expose them, except that
// for paths duplicate keys all count (JSON.parse keeps only the last, and the rule
// must see it). For keys the last one counts, as in JSON.parse.
// Invalid UTF-8 inside strings becomes U+FFFD, as in the upstream's decoder.
func parseJSONBody(data []byte, paths, keys []string) (bodyVals, bool) {
	// Valid also rejects a second top-level value, which Decoder would accept, and
	// guarantees the walk below sees well-formed tokens, so it ignores Token errors.
	if !json.Valid(data) {
		return bodyVals{}, false
	}
	wanted := slices.Concat(paths, keys)
	w := &jsonWalk{dec: json.NewDecoder(bytes.NewReader(data)), paths: wanted, keys: len(paths), parts: splitPaths(wanted)}
	w.dec.UseNumber()
	all := make([]int, len(wanted))
	for i := range all {
		all[i] = i
	}
	w.value(all, 0)
	if w.over {
		// A condition, maybe one for another route, can't see every value. The
		// single values are still known, so filling that up can't dodge a count.
		return bodyVals{one: w.out.one}, false
	}
	return w.out, true
}

// writeJSONText writes every object key and scalar of valid JSON data at any
// depth, in body order, one per line, so a token in any key or value, however
// escaped, is one match. Strings are unescaped, numbers kept as sent, and null
// adds nothing.
func writeJSONText(b *strings.Builder, data []byte) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	first := true
	// data is valid, so the only error is io.EOF at the end.
	for tok, err := dec.Token(); err == nil; tok, err = dec.Token() {
		var s string
		switch t := tok.(type) {
		case string:
			s = t
		case json.Number:
			s = t.String()
		case bool:
			s = strconv.FormatBool(t)
		default: // a delimiter or null
			continue
		}
		if !first {
			b.WriteByte('\n')
		}
		first = false
		b.WriteString(s)
	}
}

// object walks the members of an object whose opening brace is consumed. Every
// candidate matches the keys above depth d.
func (w *jsonWalk) object(cands []int, d int) {
	for w.dec.More() {
		tok, _ := w.dec.Token()
		key, _ := tok.(string)
		var next []int
		for _, i := range cands {
			if w.parts[i][d] == key {
				next = append(next, i)
				// A repeated key replaces the whole earlier value, even with
				// one that has nothing at this path.
				delete(w.out.one, w.paths[i])
			}
		}
		w.value(next, d+1)
	}
	_, _ = w.dec.Token() // the closing delimiter
}

// value consumes one value. Candidates whose path ends here record it, the rest
// descend only into objects: a path step names an object key, never an array index.
func (w *jsonWalk) value(cands []int, d int) {
	tok, _ := w.dec.Token()
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		w.record(cands, d, tok)
		w.single(cands, d, tok)
		return
	}
	if delim == '[' {
		w.array(cands, d)
		return
	}
	var deeper []int
	for _, i := range cands {
		if len(w.parts[i]) > d {
			deeper = append(deeper, i)
		}
	}
	if len(deeper) == 0 {
		w.skip()
		return
	}
	w.object(deeper, d)
}

// array records scalar elements one level deep for candidates ending here.
func (w *jsonWalk) array(cands []int, d int) {
	for w.dec.More() {
		tok, _ := w.dec.Token()
		if _, isDelim := tok.(json.Delim); isDelim {
			w.skip()
			continue
		}
		w.record(cands, d, tok)
	}
	_, _ = w.dec.Token() // the closing delimiter
}

// skip consumes the rest of a container whose opening delimiter is consumed.
func (w *jsonWalk) skip() {
	for depth := 1; depth > 0; {
		tok, _ := w.dec.Token()
		if delim, ok := tok.(json.Delim); ok {
			if delim == '{' || delim == '[' {
				depth++
			} else {
				depth--
			}
		}
	}
}

// record stores a scalar for each candidate whose path ends at depth d. null gives nothing.
func (w *jsonWalk) record(cands []int, d int, tok json.Token) {
	var s string
	switch t := tok.(type) {
	case string:
		s = t
	case json.Number:
		s = t.String()
	case bool:
		s = strconv.FormatBool(t)
	default:
		return
	}
	for _, i := range cands {
		if i < w.keys && len(w.parts[i]) == d {
			if w.n++; w.n > maxBodyValues {
				w.over = true
				return
			}
			if w.out.all == nil {
				w.out.all = map[string][]string{}
			}
			w.out.all[w.paths[i]] = append(w.out.all[w.paths[i]], s)
		}
	}
}

// single stores the scalar a rule counts by for each key path that ends at depth d.
func (w *jsonWalk) single(cands []int, d int, tok json.Token) {
	var s string
	switch t := tok.(type) {
	case string:
		s = t
	case json.Number:
		// 100, 1e2 and 100.0 are one number to the app, so they share one text.
		// Out of range gives an infinity, as in JSON.parse.
		n, _ := t.Float64()
		if s = "0"; n != 0 { // -0 is 0 too
			s = strconv.FormatFloat(n, 'f', -1, 64)
		}
	case bool:
		s = strconv.FormatBool(t)
	default: // null
		return
	}
	for _, i := range cands {
		if i >= w.keys && len(w.parts[i]) == d {
			if w.out.one == nil {
				w.out.one = map[string]string{}
			}
			w.out.one[w.paths[i]] = s
		}
	}
}

// formKey collects what a form has at one path a rule counts by.
type formKey struct {
	parts []string
	name  string // the path as a form writes it, such as user[role]
	val   string
	n     int // values seen; more than one, or an array, is no single value
}

func (k *formKey) add(name, val string) {
	switch {
	case name == k.name:
		k.n, k.val = k.n+1, val
	case strings.HasPrefix(name, k.name):
		k.n += 2 // name[] or name[0]: the app reads an array
	}
	// Else an index is in the middle, such as user[0][role]: another place.
}

// parseFormBody reads application/x-www-form-urlencoded pairs in body order.
func parseFormBody(data []byte, paths, keys []string) (bodyVals, bool) {
	// The upstream gets the bytes unchanged and may read pairs Go would skip, so a
	// semicolon or a bad escape makes the body unparsed rather than partly read.
	s := string(data)
	if strings.Contains(s, ";") {
		return bodyVals{}, false
	}
	parts := splitPaths(paths)
	singles := make([]formKey, len(keys))
	for i, p := range splitPaths(keys) {
		singles[i] = formKey{parts: p, name: p[0]}
		for _, part := range p[1:] {
			singles[i].name += "[" + part + "]"
		}
	}
	var out bodyVals
	n := 0
	// A name seen whole (a=1) and as the parent of another (a[x]=1) is merged by
	// qs into one object, which this reader does not model.
	wholes, parents := map[string]bool{}, map[string]bool{}
	for pair := range strings.SplitSeq(s, "&") {
		// qs cuts a pair at its first "]=" (older versions also "%5D="), even after
		// the first "=", so it may read another name than the one cut here. Browsers
		// encode both characters in a value.
		rawKey, rawVal, _ := strings.Cut(pair, "=")
		if strings.Contains(rawVal, "]=") || strings.Contains(rawVal, "%5D=") || strings.Contains(rawVal, "%5d=") {
			return bodyVals{}, false
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil || !utf8.ValidString(key) {
			return bodyVals{}, false
		}
		val, err := url.QueryUnescape(rawVal)
		if err != nil || !utf8.ValidString(val) {
			return bodyVals{}, false
		}
		keyParts, ok := formKeyParts(key)
		if !ok {
			return bodyVals{}, false
		}
		// "\x00" can appear in a key, so two names may share a join; that only
		// reports a conflict that is not there, never hides one.
		for i := 1; i < len(keyParts); i++ {
			parent := strings.Join(keyParts[:i], "\x00")
			if wholes[parent] {
				return bodyVals{}, false
			}
			parents[parent] = true
		}
		name := strings.Join(keyParts, "\x00")
		if parents[name] {
			return bodyVals{}, false
		}
		wholes[name] = true
		for i, p := range parts {
			if slices.Equal(p, keyParts) {
				if n++; n > maxBodyValues {
					break // read on for the values rules count by
				}
				if out.all == nil {
					out.all = map[string][]string{}
				}
				// The value may alias s, which would keep the whole body alive.
				out.all[paths[i]] = append(out.all[paths[i]], strings.Clone(val))
			}
		}
		for i := range singles {
			if slices.Equal(singles[i].parts, keyParts) {
				singles[i].add(key, val)
			}
		}
	}
	for i, k := range singles {
		if k.n == 1 {
			if out.one == nil {
				out.one = map[string]string{}
			}
			out.one[keys[i]] = strings.Clone(k.val)
		}
	}
	if n > maxBodyValues {
		out.all = nil // a condition can't see every value
		return out, false
	}
	return out, true
}

// writeFormText writes every non-empty pair of a form parseFormBody read, name
// and value each decoded once, joined as name=value by &.
func writeFormText(b *strings.Builder, data []byte) {
	for pair := range strings.SplitSeq(string(data), "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		writeUnescaped(b, k)
		b.WriteByte('=')
		writeUnescaped(b, v)
	}
}

// decodedSize bounds the decoded text of a body in state ok. JSON text drops the
// quotes and separators but turns each invalid UTF-8 byte into 3-byte U+FFFD, 2
// more than it takes; a form's decoding only shrinks, and a bare name adds one "=".
func decodedSize(data []byte, isJSON bool) int {
	switch {
	case !isJSON:
		return len(data) + bytes.Count(data, []byte("&")) + 1
	case utf8.Valid(data):
		return len(data)
	}
	n := len(data)
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			n += 2
		}
		i += size
	}
	return n
}

// buildDecodedBody builds http.request.body.decoded on its first read, so only a
// request a rule reads it for pays for it, into the room readBody reserved.
func buildDecodedBody(f *fields) string {
	b := &f.body
	// No room is reserved unless the body is ok.
	if b.textRoom == 0 {
		return ""
	}
	_, isJSON := bodyMedia(f.r.Header)
	// The text never outgrows its half of the room, so this is its one allocation.
	var sb strings.Builder
	sb.Grow(int(b.textRoom / 2))
	data := bytes.TrimPrefix(b.data, bom)
	if isJSON {
		writeJSONText(&sb, data)
	} else {
		writeFormText(&sb, data)
	}
	return sb.String()
}

// formKeyParts nests bracket names the way qs does: a[b][c] is a, b, c, and an
// all-digit group is an array index and is dropped. qs also reads keys such as
// "[a]", "a[]x" and "a[0]]" as a, so any other use of a bracket returns false and
// the body is not parsed, rather than a literal key hiding a value from a rule.
// Dropping every all-digit group, not only canonical indexes, only shows rules more.
func formKeyParts(key string) (parts []string, ok bool) {
	i := strings.IndexAny(key, "[]")
	if i < 0 {
		return []string{key}, true
	}
	if i == 0 || key[i] != '[' {
		return nil, false
	}
	parts = []string{key[:i]}
	for rest := key[i:]; rest != ""; {
		if rest[0] != '[' {
			return nil, false
		}
		inner, after, found := strings.Cut(rest[1:], "]")
		if !found || strings.Contains(inner, "[") {
			return nil, false
		}
		if strings.Trim(inner, "0123456789") != "" {
			parts = append(parts, inner)
			// Rules read at most this many parts, and the conflict tracking stores
			// every prefix of a key, which is quadratic in the depth.
			if len(parts) > expr.MaxBodyPathDepth {
				return nil, false
			}
		}
		rest = after
	}
	return parts, true
}

// bodyBudget counts the bytes held by buffered request bodies, so many large
// bodies read at once cannot grow memory without bound.
type bodyBudget struct {
	held atomic.Int64
	max  int64
}

// maxBodyValues bounds the values recorded from one body: an array of empty
// strings costs 3 wire bytes per 16-byte string header.
const maxBodyValues = 1000

// bodyReserveStep is the budget a read reserves at a time, so a sender that has
// not sent anything holds one step.
const bodyReserveStep = 64 << 10

// maxBodyReads bounds the body fields one access line lists.
const maxBodyReads = 8

// bodyRef is one body field a rule read. key is a path from the compiled policy,
// never from the request, so it is held without a copy.
type bodyRef struct{ field, key string }

// bodyData is what the buffered body read found.
type bodyData struct {
	state      string
	size       int64
	json, form bodyVals
	// data is the buffered body, for http.request.body.decoded; proxy drops it
	// before forwarding. textRoom is the budget reserved for its decoded text
	// and one copy of it, which proxy returns, with the text, before forwarding.
	data     []byte
	textRoom int64
}

// readBody buffers and parses the body on the first read of any body field, so a
// request no rule reads a body field for never touches r.Body, and reads it once.
func (f *fields) readBody(field, key string) *bodyData {
	ref := bodyRef{field, key}
	if !slices.Contains(f.reads[:f.nReads], ref) && f.nReads < maxBodyReads {
		f.reads[f.nReads] = ref
		f.nReads++
	}
	if f.parsed&parsedBody != 0 {
		return &f.body
	}
	f.parsed |= parsedBody
	st, r := f.st, f.r
	c := st.ver.c
	limit := bodyLimitFor(c, f)
	b := &f.body
	switch {
	case r.ContentLength == 0:
		b.state = bodyAbsent
	case r.ContentLength > limit:
		b.state, b.size = bodyOversize, r.ContentLength
	default:
		// As proxy does: a slow body can't hold the connection, and the
		// deadline is cleared at EOF.
		rc := http.NewResponseController(st.sw.ResponseWriter)
		_ = rc.SetReadDeadline(st.start.Add(time.Duration(c.Config.Global.Defaults.BodyReadTimeout)))
		src := &body{ReadCloser: http.MaxBytesReader(st.sw.ResponseWriter, r.Body, limit), rc: rc, st: st}
		defer src.cutWhenDone(r.Context())()
		// Capacity is reserved as bytes arrive, so a sender that has sent nothing
		// holds one step. The extra byte lets the read see EOF without growing.
		maxLen := limit
		if r.ContentLength > 0 {
			maxLen = r.ContentLength
		}
		// body_limit and Content-Length may both be MaxInt64, and maxLen+1 below must not wrap negative.
		maxLen = min(maxLen, math.MaxInt64-1)
		// The size an oversize body reports: the declared length, or past the limit when none was sent.
		overSize := r.ContentLength
		if overSize < 0 {
			overSize = maxLen + 1
		}
		var data []byte
		var err error
		var full bool
		for err == nil {
			if len(data) == cap(data) {
				// Doubling keeps the copying linear; what is held stays within twice what arrived.
				n := min(max(int64(len(data)), bodyReserveStep), maxLen+1-int64(cap(data)))
				if full = !st.reserveBody(n); full {
					break
				}
				grown := make([]byte, len(data), cap(data)+int(n))
				copy(grown, data)
				data = grown
			}
			var n int
			n, err = src.Read(data[len(data):cap(data)])
			data = data[:len(data)+n]
		}
		if full {
			// Budget ran out: the rules see oversize, and the upstream gets the
			// bytes read so far followed by the rest of the same limited reader.
			b.state, b.size = bodyOversize, overSize
			r.Body = &heldBody{data: bytes.NewReader(data), rest: src, st: st}
			return b
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		// Forward exactly the bytes the rules saw; the framing is left as sent.
		r.Body = &heldBody{data: bytes.NewReader(data), st: st}
		switch {
		case st.bodyLarge.Load():
			b.state, b.size = bodyOversize, limit+1
		case err != nil:
			b.state, b.size = bodyUnparsed, int64(len(data))
		default:
			b.size, b.data = int64(len(data)), data
			b.state, b.json, b.form = parseBody(r.Header, data, c)
			// The recorded values are copies held beside the buffer until finish,
			// so they are reserved on top of it with the room the decoded text can
			// need, which a rule may build later and must then not fail to fit.
			// Done before the transport can read r.Body. A body with none must not
			// turn oversize when another request briefly holds the budget past its max.
			var keep int64
			for _, m := range [2]bodyVals{b.json, b.form} {
				for _, vals := range m.all {
					for _, v := range vals {
						keep += int64(len(v))
					}
				}
				for _, v := range m.one {
					keep += int64(len(v))
				}
			}
			var room int64
			if c.BodyDecoded && b.state == bodyOK {
				_, isJSON := bodyMedia(r.Header)
				// Twice: a wildcard on the text folds the case of a whole copy of it. Rules
				// run one at a time, so one copy is in use at once.
				room = 2 * int64(decodedSize(bytes.TrimPrefix(data, bom), isJSON))
			}
			if keep += room; keep > 0 && !st.reserveBody(keep) {
				// As when the budget fills mid-read: oversize, with no values.
				b.state, b.size, b.json, b.form = bodyOversize, overSize, bodyVals{}, bodyVals{}
				return b
			}
			st.bodyKeep, b.textRoom = keep, room
		}
	}
	return b
}

// heldBody replays the buffered bytes to the upstream and returns their budget
// share once they are consumed, so a long response does not hold it. Read runs
// on the transport's goroutine, so data is touched only there. Close does not
// release: the transport may still be reading, and r.Body keeps the buffer
// referenced until the request ends.
type heldBody struct {
	data *bytes.Reader
	rest io.Reader // unread remainder when the budget filled mid-read, never reserved
	st   *reqState
}

func (h *heldBody) Read(p []byte) (int, error) {
	if h.data != nil {
		if n, err := h.data.Read(p); n > 0 || err == nil {
			return n, nil
		}
		h.data = nil
		h.st.releaseBodyEarly()
	}
	if h.rest == nil {
		return 0, io.EOF
	}
	return h.rest.Read(p)
}

func (h *heldBody) Close() error { return nil }

// releaseBody returns the whole reservation when the request ends.
func (st *reqState) releaseBody() {
	if n := st.bodyReserved.Swap(0); n != 0 {
		st.bodies.held.Add(-n)
	}
}

// releaseBodyEarly returns the buffer's share, the reservation above bodyKeep,
// once the buffered bytes are dropped. It can run after finish, so it only
// lowers the reservation.
func (st *reqState) releaseBodyEarly() {
	for {
		n := st.bodyReserved.Load()
		if n <= st.bodyKeep {
			return
		}
		if st.bodyReserved.CompareAndSwap(n, st.bodyKeep) {
			st.bodies.held.Add(-(n - st.bodyKeep))
			return
		}
	}
}

// reserveBody takes n bytes of the budget for this request until the upstream
// has read the body or the request ends, and reports false when the budget is
// full. Simulate has no budget.
func (st *reqState) reserveBody(n int64) bool {
	if st.bodies == nil {
		return true
	}
	if st.bodies.held.Add(n) > st.bodies.max {
		st.bodies.held.Add(-n)
		return false
	}
	st.bodyReserved.Add(n)
	return true
}

// bodyLimitFor is the request's final body_limit, worked out without waiting for
// the config phase to end: the last matching rule wins, as in resolve. Validation
// keeps rules that set body_limit from reading a body field, so evaluating them
// cannot recurse.
func bodyLimitFor(c *snapshot.Compiled, req expr.Request) int64 {
	limit := c.Config.Global.Defaults.BodyLimit
	for i, cr := range c.Config.ConfigRules {
		if cr.Settings.BodyLimit != nil && c.ConfigRules[i](req) {
			limit = *cr.Settings.BodyLimit
		}
	}
	return limit
}

// bodyFieldText writes a read body field as expression text, quoting the key.
func bodyFieldText(b bodyRef) string {
	if b.field == expr.BodyJSONField || b.field == expr.BodyFormField {
		return b.field + "[" + strconv.Quote(b.key) + "]"
	}
	return b.field
}
