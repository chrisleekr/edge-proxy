package edge

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

type bodyCase struct {
	name      string
	ct        string
	encodings []string
	body      string
	paths     []string
	state     string
	want      map[string][]string
}

func bodyHeader(ct string, encodings []string) http.Header {
	h := http.Header{}
	if ct != "" {
		h.Set("Content-Type", ct)
	}
	for _, e := range encodings {
		h.Add("Content-Encoding", e)
	}
	return h
}

var role = []string{"role"}

func bodyCases() []bodyCase {
	const js = "application/json"
	const form = "application/x-www-form-urlencoded"
	m := func(k string, v ...string) map[string][]string { return map[string][]string{k: v} }
	return []bodyCase{
		{name: "empty body is absent", ct: js, body: "", paths: role, state: bodyAbsent},
		// JSON bypasses
		{name: "json escaped value decodes", ct: js, body: `{"role":"adm\u0069n"}`, paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "json escaped key is the plain key", ct: js, body: `{"r\u006fle":"admin"}`, paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "json duplicate keys give both values in order", ct: js, body: `{"role":"x","role":"admin"}`, paths: role, state: bodyOK, want: m("role", "x", "admin")},
		{name: "json BOM prefix parses", ct: js, body: "\xEF\xBB\xBF" + `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		{name: "json invalid utf-8 in a string becomes U+FFFD", ct: js, body: "{\"role\":\"a\xffb\"}", paths: role, state: bodyOK, want: m("role", "a�b")},
		// content encoding
		{name: "gzip body is unsupported encoding", ct: js, encodings: []string{"gzip"}, body: `{"role":"a"}`, paths: role, state: bodyUnsupportedEncoding},
		{name: "deflate body is unsupported encoding", ct: js, encodings: []string{"deflate"}, body: `{"role":"a"}`, paths: role, state: bodyUnsupportedEncoding},
		{name: "br body is unsupported encoding", ct: js, encodings: []string{"br"}, body: `{"role":"a"}`, paths: role, state: bodyUnsupportedEncoding},
		{name: "gzip listed after identity is unsupported encoding", ct: js, encodings: []string{"gzip, identity"}, body: `{"role":"a"}`, paths: role, state: bodyUnsupportedEncoding},
		{name: "encoding on a second header line is unsupported", ct: js, encodings: []string{"identity", "gzip"}, body: `{"role":"a"}`, paths: role, state: bodyUnsupportedEncoding},
		{name: "identity encoding parses", ct: js, encodings: []string{"identity"}, body: `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		{name: "IDENTITY and empty tokens parse", ct: js, encodings: []string{"IDENTITY, ,"}, body: `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		// charset
		{name: "charset utf-8 parses", ct: js + "; charset=utf-8", body: `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		{name: "charset UTF-8 parses", ct: js + "; charset=UTF-8", body: `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		{name: "absent charset parses", ct: js, body: `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		{name: "charset utf-16 is unsupported", ct: js + "; charset=utf-16", body: `{"role":"a"}`, paths: role, state: bodyUnsupportedCharset},
		{name: "charset utf8 without dash is unsupported", ct: js + "; charset=utf8", body: `{"role":"a"}`, paths: role, state: bodyUnsupportedCharset},
		{name: "quoted-pair charset utf\\-16 is unsupported", ct: js + `; charset="utf\-16"`, body: `{"role":"a"}`, paths: role, state: bodyUnsupportedCharset},
		{name: "starred charset continuation overriding utf-7 is unparsed", ct: js + "; charset=utf-7; charset*0=utf-8", body: `{"role":"adm+AGk-n"}`, paths: role, state: bodyUnparsed},
		{name: "starred charset with encoding prefix is unparsed", ct: js + "; charset=utf-7; charset*=utf-8''utf-8", body: `{"role":"adm+AGk-n"}`, paths: role, state: bodyUnparsed},
		{name: "form charset utf-16 is unsupported", ct: form + "; charset=utf-16", body: `role=a`, paths: role, state: bodyUnsupportedCharset},
		// content type
		{name: "vnd.api+json parses as json", ct: "application/vnd.api+json", body: `{"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		{name: "text/plain with json bytes is unparsed", ct: "text/plain", body: `{"role":"a"}`, paths: role, state: bodyUnparsed},
		{name: "multipart is unparsed", ct: "multipart/form-data; boundary=x", body: `--x`, paths: role, state: bodyUnparsed},
		{name: "missing content type is unparsed", ct: "", body: `{"role":"a"}`, paths: role, state: bodyUnparsed},
		{name: "malformed content type is unparsed", ct: "application/json; charset", body: `{"role":"a"}`, paths: role, state: bodyUnparsed},
		// JSON syntax
		{name: "malformed json is unparsed with no values", ct: js, body: `{"role":"a",`, paths: role, state: bodyUnparsed},
		{name: "trailing second json value is unparsed", ct: js, body: `{"role":"a"} {"b":2}`, paths: role, state: bodyUnparsed},
		{name: "trailing whitespace is fine", ct: js, body: "{\"role\":\"a\"} \n\t", paths: role, state: bodyOK, want: m("role", "a")},
		{name: "whitespace only body is unparsed", ct: js, body: " ", paths: role, state: bodyUnparsed},
		// JSON values
		{name: "json numbers keep their text", ct: js, body: `{"a":1e2,"b":-0,"c":1.50}`, paths: []string{"a", "b", "c"}, state: bodyOK, want: map[string][]string{"a": {"1e2"}, "b": {"-0"}, "c": {"1.50"}}},
		{name: "json bools give true and false", ct: js, body: `{"a":true,"b":false}`, paths: []string{"a", "b"}, state: bodyOK, want: map[string][]string{"a": {"true"}, "b": {"false"}}},
		{name: "json null gives nothing", ct: js, body: `{"role":null}`, paths: role, state: bodyOK},
		{name: "json array gives scalar elements one level", ct: js, body: `{"role":["a",1,true,null,["n"],{"k":"o"},"b"]}`, paths: role, state: bodyOK, want: m("role", "a", "1", "true", "b")},
		{name: "json nested path", ct: js, body: `{"user":{"x":[1],"role":"a"},"other":{"role":"b"}}`, paths: []string{"user.role"}, state: bodyOK, want: m("user.role", "a")},
		{name: "json path under duplicate parents sees both", ct: js, body: `{"user":{"role":"a"},"user":{"role":"b"}}`, paths: []string{"user.role"}, state: bodyOK, want: m("user.role", "a", "b")},
		{name: "json array in the middle of a path gives nothing", ct: js, body: `{"user":[{"role":"a"}]}`, paths: []string{"user.role"}, state: bodyOK},
		{name: "json object at the path gives nothing", ct: js, body: `{"role":{"x":"a"}}`, paths: role, state: bodyOK},
		{name: "json scalar under a longer path gives nothing", ct: js, body: `{"user":"a"}`, paths: []string{"user.role"}, state: bodyOK},
		{name: "json top level array gives nothing", ct: js, body: `[{"role":"a"}]`, paths: role, state: bodyOK},
		{name: "json top level scalar gives nothing", ct: js, body: `"a"`, paths: role, state: bodyOK},
		{name: "json no wanted paths is still ok", ct: js, body: `{"role":"a"}`, state: bodyOK},
		{name: "json unwanted deep nesting is skipped", ct: js, body: `{"x":{"y":[[[{"z":{}}]]]},"role":"a"}`, paths: role, state: bodyOK, want: m("role", "a")},
		// form
		{name: "form plain pair", ct: form, body: "role=admin", paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "form repeated key gives both in order", ct: form, body: "role=x&role=admin", paths: role, state: bodyOK, want: m("role", "x", "admin")},
		{name: "form empty brackets are an array", ct: form, body: "role[]=admin", paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "form indexed brackets are an array", ct: form, body: "role[0]=admin", paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "form escaped brackets are an array", ct: form, body: "role%5B%5D=admin", paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "form bracket nesting matches a dotted path", ct: form, body: "user[role]=admin&user[role][]=b", paths: []string{"user.role"}, state: bodyOK, want: m("user.role", "admin", "b")},
		{name: "form literal dotted key does not match a nested path", ct: form, body: "user.role=x", paths: []string{"user.role"}, state: bodyOK},
		{name: "form plus is a space", ct: form, body: "role=super+admin", paths: role, state: bodyOK, want: m("role", "super admin")},
		{name: "form key without equals has empty value", ct: form, body: "role&&x=1", paths: role, state: bodyOK, want: m("role", "")},
		{name: "form semicolon is unparsed", ct: form, body: "role=admin;x", paths: role, state: bodyUnparsed},
		{name: "form bad escape in value is unparsed", ct: form, body: "role=%zz", paths: role, state: bodyUnparsed},
		{name: "form bad escape in key is unparsed", ct: form, body: "ro%zle=a", paths: role, state: bodyUnparsed},
		{name: "form percent-escaped invalid utf-8 in a value is unparsed", ct: form, body: "role=%FF", paths: role, state: bodyUnparsed},
		{name: "form percent-escaped invalid utf-8 in a key is unparsed", ct: form, body: "ro%FFle=a", paths: role, state: bodyUnparsed},
		{name: "form raw invalid utf-8 in a value is unparsed", ct: form, body: "role=a\xffb", paths: role, state: bodyUnparsed},
		{name: "form scalar then object under one name is unparsed", ct: form, body: "user=admin&user[x]=1", paths: []string{"user.x"}, state: bodyUnparsed},
		{name: "form object then scalar under one name is unparsed", ct: form, body: "user[x]=1&user=admin", paths: []string{"user.x"}, state: bodyUnparsed},
		{name: "form scalar under a deeper object name is unparsed", ct: form, body: "a[b]=1&a[b][c]=2", paths: []string{"a.b.c"}, state: bodyUnparsed},
		{name: "form empty-bracket array then scalar of one name is ok", ct: form, body: "a[]=1&a=2", paths: []string{"a"}, state: bodyOK, want: m("a", "1", "2")},
		{name: "form repeated scalar is ok", ct: form, body: "a=1&a=2", paths: []string{"a"}, state: bodyOK, want: m("a", "1", "2")},
		{name: "form sibling object keys are ok", ct: form, body: "user[x]=1&user[y]=2&users=3", paths: []string{"user.x"}, state: bodyOK, want: m("user.x", "1")},
		{name: "form unbalanced bracket is unparsed", ct: form, body: "role[=a&role[x=b&role[a]c=d&role[a[b]=e&[role]=f", paths: role, state: bodyUnparsed},
		{name: "form group-only key is unparsed", ct: form, body: "[role]=admin", paths: role, state: bodyUnparsed},
		{name: "form text after an empty group is unparsed", ct: form, body: "role[]x=admin", paths: role, state: bodyUnparsed},
		{name: "form stray closing bracket is unparsed", ct: form, body: "role[0]]=admin", paths: role, state: bodyUnparsed},
		{name: "form equals inside a group is unparsed", ct: form, body: "role[x=1]=admin", paths: role, state: bodyUnparsed},
		{name: "form value that holds ]= is unparsed", ct: form, body: "role=a&role=x[y]=1", paths: role, state: bodyUnparsed},
		{name: "form value that holds %5D= is unparsed", ct: form, body: "role=a&role=x[y%5D=1", paths: role, state: bodyUnparsed},
		{name: "form value that holds %5d= is unparsed", ct: form, body: "role=a&role=x[y%5d=1", paths: role, state: bodyUnparsed},
		{name: "form value with ]= written as a browser does is ok", ct: form, body: "role=x%5By%5D%3D1", paths: role, state: bodyOK, want: m("role", "x[y]=1")},
		{name: "form text after a group is unparsed", ct: form, body: "user[role]x=admin", paths: []string{"user.role"}, state: bodyUnparsed},
		{name: "form BOM prefix parses", ct: form, body: "\xEF\xBB\xBFrole=admin", paths: role, state: bodyOK, want: m("role", "admin")},
		{name: "form key at the deepest readable path is ok", ct: form, body: "a[b][c][d][e][f][g][h]=1", paths: []string{"a.b.c.d.e.f.g.h"}, state: bodyOK, want: m("a.b.c.d.e.f.g.h", "1")},
		{name: "form key one part deeper than any rule reads is unparsed", ct: form, body: "a[b][c][d][e][f][g][h][i]=1", paths: []string{"a.b.c.d.e.f.g.h"}, state: bodyUnparsed},
		{name: "form key of thousands of groups is unparsed", ct: form, body: "a" + strings.Repeat("[x]", 20000) + "=1", paths: role, state: bodyUnparsed},
		{name: "form non numeric bracket group is a name part", ct: form, body: "role[x]=a", paths: []string{"role.x", "role"}, state: bodyOK, want: m("role.x", "a")},
	}
}

// reads is a policy whose conditions read these paths.
func reads(jsonPaths, formPaths []string) *snapshot.Compiled {
	return &snapshot.Compiled{BodyJSON: jsonPaths, BodyForm: formPaths}
}

// countsBy is a policy whose rate-limit rules count by these paths.
func countsBy(jsonPaths, formPaths []string) *snapshot.Compiled {
	return &snapshot.Compiled{BodyJSONKeys: jsonPaths, BodyFormKeys: formPaths}
}

func TestParseBody(t *testing.T) {
	for _, tc := range bodyCases() {
		t.Run(tc.name, func(t *testing.T) {
			h := bodyHeader(tc.ct, tc.encodings)
			var jsonPaths, formPaths []string
			if strings.HasPrefix(tc.ct, "application/x-www-form-urlencoded") {
				formPaths = tc.paths
			} else {
				jsonPaths = tc.paths
			}
			state, j, f := parseBody(h, []byte(tc.body), reads(jsonPaths, formPaths))
			if state != tc.state {
				t.Fatalf("state = %q, want %q", state, tc.state)
			}
			got := j.all
			if formPaths != nil {
				got = f.all
			}
			if len(tc.want) == 0 && len(got) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("values = %v, want %v", got, tc.want)
			}
		})
	}
}

// A body the edge can't read whole never carries values, even when part of it parsed.
func TestParseBodyReturnsNoValuesFromAPartlyReadBody(t *testing.T) {
	h := bodyHeader("application/json", nil)
	state, j, f := parseBody(h, []byte(`{"role":"a"} x`), &snapshot.Compiled{BodyJSON: role, BodyForm: role, BodyJSONKeys: role, BodyFormKeys: role})
	if state != bodyUnparsed || !reflect.DeepEqual([]bodyVals{j, f}, make([]bodyVals, 2)) {
		t.Fatalf("got %q %v %v", state, j, f)
	}
}

func FuzzParseBody(f *testing.F) {
	for _, tc := range bodyCases() {
		f.Add(tc.ct, strings.Join(tc.encodings, ","), []byte(tc.body), strings.Join(tc.paths, ","))
	}
	f.Add("application/json", "", []byte(`{"user":"ann","role":[`+strings.TrimSuffix(strings.Repeat(`"",`, maxBodyValues+1), ",")+`]}`), "user,role")
	f.Add("application/x-www-form-urlencoded", "", []byte("user=ann"+strings.Repeat("&role=", maxBodyValues+1)), "user,role")
	f.Fuzz(func(t *testing.T, ct, ce string, body []byte, paths string) {
		h := http.Header{"Content-Type": {ct}, "Content-Encoding": {ce}}
		p := strings.Split(paths, ",")
		state, j, form := parseBody(h, body, &snapshot.Compiled{BodyJSON: p, BodyForm: p, BodyJSONKeys: p, BodyFormKeys: p})
		if state != bodyOK {
			// A body read whole but over maxBodyValues keeps the single values it
			// has when no condition reads anything.
			if s, jAlone, fAlone := parseBody(h, body, countsBy(p, p)); s == bodyOK && reflect.DeepEqual([]bodyVals{{one: j.one}, {one: form.one}}, []bodyVals{jAlone, fAlone}) {
				j.one, form.one = nil, nil
			}
			if !reflect.DeepEqual([]bodyVals{j, form}, make([]bodyVals, 2)) {
				t.Fatalf("values returned with state %q", state)
			}
			return
		}
		for _, m := range []bodyVals{j, form} {
			for k, v := range m.all {
				if !slices.Contains(p, k) || len(v) == 0 {
					t.Fatalf("unexpected key %q with %v", k, v)
				}
			}
			for k := range m.one {
				// Conditions see a value wherever a rule can count by one.
				if !slices.Contains(p, k) || len(m.all[k]) == 0 {
					t.Fatalf("single value at %q, where conditions see %v", k, m.all[k])
				}
			}
		}
		// In a form it is the same text. A JSON number is written another way.
		for k, v := range form.one {
			if !slices.Contains(form.all[k], v) {
				t.Fatalf("single form value %q at %q, where conditions see %q", v, k, form.all[k])
			}
		}
	})
}

// refNode is a JSON value with object members kept in body order, duplicates included.
type refNode struct {
	scalar  *string
	members []refMember // set for an object
	elems   []refNode   // set for an array
}

type refMember struct {
	key  string
	node refNode
}

func refParse(dec *json.Decoder) refNode {
	tok, _ := dec.Token()
	switch tok {
	case json.Delim('{'):
		n := refNode{members: []refMember{}}
		for dec.More() {
			k, _ := dec.Token()
			n.members = append(n.members, refMember{k.(string), refParse(dec)})
		}
		dec.Token()
		return n
	case json.Delim('['):
		n := refNode{elems: []refNode{}}
		for dec.More() {
			n.elems = append(n.elems, refParse(dec))
		}
		dec.Token()
		return n
	}
	var s string
	switch t := tok.(type) {
	case string:
		s = t
	case json.Number:
		s = t.String()
	case bool:
		s = strconv.FormatBool(t)
	default:
		return refNode{} // null
	}
	return refNode{scalar: &s}
}

// refLookup follows parts through objects only, taking every duplicate key in
// order; at the end it gives a scalar, or the scalar elements of an array.
func refLookup(n refNode, parts []string) []string {
	if len(parts) == 0 {
		if n.scalar != nil {
			return []string{*n.scalar}
		}
		var out []string
		for _, e := range n.elems {
			if e.scalar != nil {
				out = append(out, *e.scalar)
			}
		}
		return out
	}
	var out []string
	for _, m := range n.members {
		if m.key == parts[0] {
			out = append(out, refLookup(m.node, parts[1:])...)
		}
	}
	return out
}

// refPaths collects dotted paths to keys up to depth 3, skipping keys the dotted
// syntax cannot express.
func refPaths(n refNode, prefix string, depth int, seen map[string]bool) {
	if depth == 3 || len(seen) > 50 {
		return
	}
	for _, m := range n.members {
		if m.key == "" || strings.Contains(m.key, ".") {
			continue
		}
		seen[prefix+m.key] = true
		refPaths(m.node, prefix+m.key+".", depth+1, seen)
	}
}

func FuzzParseBodyJSONMatchesReference(f *testing.F) {
	for _, tc := range bodyCases() {
		f.Add([]byte(tc.body))
	}
	f.Add([]byte(`{"r":[` + strings.TrimSuffix(strings.Repeat(`"",`, maxBodyValues+1), ",") + `]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		// The reference reads tokens, so it takes the body as the parser sees it.
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		if !json.Valid(data) {
			return
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		root := refParse(dec)
		seen := map[string]bool{}
		refPaths(root, "", 0, seen)
		var paths []string
		for p := range seen {
			paths = append(paths, p)
		}
		total := 0
		for _, p := range paths {
			total += len(refLookup(root, strings.Split(p, ".")))
		}
		state, got, _ := parseBody(bodyHeader("application/json", nil), data, reads(paths, nil))
		if total > maxBodyValues {
			if state != bodyUnparsed || len(got.all) != 0 {
				t.Fatalf("%d values over the cap: state %q, values %v", total, state, got)
			}
			return
		}
		if state != bodyOK {
			t.Fatalf("valid json state = %q", state)
		}
		for _, p := range paths {
			want := refLookup(root, strings.Split(p, "."))
			if len(want) == 0 && len(got.all[p]) == 0 {
				continue
			}
			if !reflect.DeepEqual(got.all[p], want) {
				t.Fatalf("path %q = %v, want %v", p, got.all[p], want)
			}
		}
		var text strings.Builder
		writeJSONText(&text, data)
		if want := strings.Join(refFlatten(root, nil), "\n"); text.String() != want {
			t.Fatalf("decoded text %q, want %q", text.String(), want)
		}
		if n := decodedSize(data, true); text.Len() > n {
			t.Fatalf("decoded text of %d bytes over its reserved %d", text.Len(), n)
		}
	})
}

// refFlatten lists every object key and scalar of n depth first, in body order.
func refFlatten(n refNode, out []string) []string {
	if n.scalar != nil {
		return append(out, *n.scalar)
	}
	for _, m := range n.members {
		out = refFlatten(m.node, append(out, m.key))
	}
	for _, e := range n.elems {
		out = refFlatten(e, out)
	}
	return out
}

// The decoded text of a form the edge reads is every non-empty pair, name and
// value each decoded as url.QueryUnescape does, in body order; a form it can't
// read has none.
func FuzzParseFormBodyDecodedMatchesReference(f *testing.F) {
	for _, tc := range bodyCases() {
		f.Add([]byte(tc.body))
	}
	f.Add([]byte("q=1+AND+pg%5Fsleep%285%29&&role=admin&"))
	f.Add([]byte("\xEF\xBB\xBFa=1&=&b"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// The text is built only for a form the parser reads.
		if state, _, _ := parseBody(bodyHeader("application/x-www-form-urlencoded", nil), data, &snapshot.Compiled{}); state != bodyOK {
			return
		}
		data = bytes.TrimPrefix(data, bom)
		var want []string
		for pair := range strings.SplitSeq(string(data), "&") {
			if pair == "" {
				continue
			}
			k, v, _ := strings.Cut(pair, "=")
			k, err1 := url.QueryUnescape(k)
			v, err2 := url.QueryUnescape(v)
			if err1 != nil || err2 != nil {
				t.Fatalf("state ok for a pair QueryUnescape refuses: %q", pair)
			}
			want = append(want, k+"="+v)
		}
		var text strings.Builder
		writeFormText(&text, data)
		if text.String() != strings.Join(want, "&") {
			t.Fatalf("decoded text %q, want %q", text.String(), strings.Join(want, "&"))
		}
		if n := decodedSize(data, false); text.Len() > n {
			t.Fatalf("decoded text of %d bytes over its reserved %d", text.Len(), n)
		}
	})
}

// qsNames ports qs's key handling (splitKeyIntoSegments, then parseObject's
// stripWrappingBrackets and array-index rule) with body-parser's depth of 32.
// It omits qs's prototype-name guards, which only make qs see fewer keys than
// the edge does. An all-digit wrapped group is dropped, where qs drops only
// canonical indexes: the edge dropping more only shows rules more values.
func qsNames(key string) []string {
	first := strings.IndexByte(key, '[')
	parent := key
	if first >= 0 {
		parent = key[:first]
	}
	var segs []string
	if parent != "" {
		segs = append(segs, parent)
	}
	open, collected := first, 0
	for open >= 0 && collected < 32 {
		level, closeAt := 1, -1
		for i := open + 1; i < len(key) && closeAt < 0; i++ {
			switch key[i] {
			case '[':
				level++
			case ']':
				if level--; level == 0 {
					closeAt = i
				}
			}
		}
		if closeAt < 0 {
			segs = append(segs, "["+key[open:]+"]")
			open = -1
			break
		}
		segs = append(segs, key[open:closeAt+1])
		collected++
		open = -1
		if next := strings.IndexByte(key[closeAt+1:], '['); next >= 0 {
			open = closeAt + 1 + next
		}
	}
	if open >= 0 {
		segs = append(segs, "["+key[open:]+"]")
	}
	var names []string
	for _, root := range segs {
		if root == "[]" {
			continue
		}
		clean := root
		if len(root) >= 2 && root[0] == '[' && root[len(root)-1] == ']' {
			clean = root[1 : len(root)-1]
		}
		if clean != root && clean != "" && strings.Trim(clean, "0123456789") == "" {
			continue
		}
		names = append(names, clean)
	}
	return names
}

// Whenever the edge reads a key, it names the same fields qs does, so a value
// qs would store under a path is never hidden from a rule on that path.
func FuzzFormKeyPartsMatchesQS(f *testing.F) {
	for _, k := range []string{"role", "role[]", "role[0]", "user[role]", "user[role][]", "[role]", "role[]x", "role[0]]", "role[x=1]", "user[role]x", "role[", "role[a[b]", "a[b][c][0][d]", "a[007]", "[", "]", "a]", ""} {
		f.Add(k)
	}
	f.Fuzz(func(t *testing.T, key string) {
		parts, ok := formKeyParts(key)
		// Past qs's depth it joins the rest into one name; the edge's paths are shorter than that.
		if !ok || key == "" || strings.Count(key, "[") > 32 {
			return
		}
		if want := qsNames(key); !slices.Equal(parts, want) {
			t.Fatalf("formKeyParts(%q) = %q, qs names %q", key, parts, want)
		}
	})
}

// More recorded values than maxBodyValues make the body unparsed, never a
// truncated list reported as ok, so a rule cannot be fed a harmless prefix.
func TestParseBodyCapsRecordedValues(t *testing.T) {
	jsonBody := func(n int) string { return `{"r":[` + strings.TrimSuffix(strings.Repeat(`"",`, n), ",") + `]}` }
	formBody := func(n int) string { return strings.TrimSuffix(strings.Repeat("r=&", n), "&") }
	cases := []struct {
		name, ct, body string
		state          string
	}{
		{"json at the cap", "application/json", jsonBody(maxBodyValues), bodyOK},
		{"json over the cap", "application/json", jsonBody(maxBodyValues + 1), bodyUnparsed},
		{"form at the cap", "application/x-www-form-urlencoded", formBody(maxBodyValues), bodyOK},
		{"form over the cap", "application/x-www-form-urlencoded", formBody(maxBodyValues + 1), bodyUnparsed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state, j, f := parseBody(bodyHeader(tc.ct, nil), []byte(tc.body), reads([]string{"r"}, []string{"r"}))
			if state != tc.state {
				t.Fatalf("state %q, want %q", state, tc.state)
			}
			if state == bodyOK && len(j.all["r"])+len(f.all["r"]) != maxBodyValues {
				t.Fatalf("recorded %d values", len(j.all["r"])+len(f.all["r"]))
			}
		})
	}
}

// More values than a condition may read hide nothing from a rule that counts by
// another field: the whole body was read, so its single value is known.
func TestParseBodyOverTheValueCapKeepsTheSingleValue(t *testing.T) {
	long := strings.TrimSuffix(strings.Repeat(`"",`, maxBodyValues+1), ",")
	c := &snapshot.Compiled{BodyJSON: role, BodyJSONKeys: []string{"user"}}
	for _, body := range []string{`{"user":"ann","role":[` + long + `]}`, `{"role":[` + long + `],"user":"ann"}`} {
		state, j, _ := parseBody(bodyHeader("application/json", nil), []byte(body), c)
		if state != bodyUnparsed || !reflect.DeepEqual(j, bodyVals{one: map[string]string{"user": "ann"}}) {
			t.Fatalf("state %q, values %v", state, j)
		}
	}
	pairs := strings.Repeat("&role=", maxBodyValues+1)
	c = &snapshot.Compiled{BodyForm: role, BodyFormKeys: []string{"user"}}
	for _, body := range []string{"user=ann" + pairs, pairs[1:] + "&user=ann"} {
		state, _, f := parseBody(bodyHeader("application/x-www-form-urlencoded", nil), []byte(body), c)
		if state != bodyUnparsed || !reflect.DeepEqual(f, bodyVals{one: map[string]string{"user": "ann"}}) {
			t.Fatalf("form state %q, values %v", state, f)
		}
	}
}

// singleCases pair a body with the one value the app reads at path, or want ""
// and none where it reads an array, an object, nothing or one of several values.
func singleCases() []struct {
	name, ct, body, path, want string
	none                       bool
} {
	const js, form = "application/json", "application/x-www-form-urlencoded"
	return []struct {
		name, ct, body, path, want string
		none                       bool
	}{
		{"json string", js, `{"user":"a"}`, "user", "a", false},
		{"json empty string is a value", js, `{"user":""}`, "user", "", false},
		{"json bool", js, `{"user":true}`, "user", "true", false},
		{"json nested string", js, `{"user":{"email":"a"}}`, "user.email", "a", false},
		{"json last duplicate wins", js, `{"user":"a","user":"b"}`, "user", "b", false},
		{"json later null clears the value", js, `{"user":"a","user":null}`, "user", "", true},
		{"json later array clears the value", js, `{"user":"a","user":["b"]}`, "user", "", true},
		{"json later object clears the value", js, `{"user":"a","user":{"x":"b"}}`, "user", "", true},
		{"json value after an array wins", js, `{"user":["b"],"user":"a"}`, "user", "a", false},
		{"json later parent without the child clears the value", js, `{"user":{"name":"a"},"user":{"x":1}}`, "user.name", "", true},
		{"json later scalar parent clears the value", js, `{"user":{"name":"a"},"user":"b"}`, "user.name", "", true},
		{"json last parent wins", js, `{"user":{"name":"a"},"user":{"name":"b"}}`, "user.name", "b", false},
		{"json sibling of the same name elsewhere is ignored", js, `{"user":"a","x":{"user":"b"}}`, "user", "a", false},
		{"json array in the middle of the path", js, `{"user":[{"name":"a"}]}`, "user.name", "", true},
		{"json integer", js, `{"id":100}`, "id", "100", false},
		{"json exponent", js, `{"id":1e2}`, "id", "100", false},
		{"json trailing zeros", js, `{"id":100.00}`, "id", "100", false},
		{"json fraction", js, `{"id":1.50}`, "id", "1.5", false},
		{"json negative zero", js, `{"id":-0}`, "id", "0", false},
		{"json number beyond a double", js, `{"id":1e999}`, "id", "+Inf", false},
		{"form value", form, "user=a", "user", "a", false},
		{"form empty value", form, "user=", "user", "", false},
		{"form nested value", form, "user[email]=a", "user.email", "a", false},
		{"form escaped brackets", form, "user%5Bemail%5D=a", "user.email", "a", false},
		{"form repeated name", form, "user=a&user=a", "user", "", true},
		{"form empty brackets", form, "user[]=a", "user", "", true},
		{"form index", form, "user[0]=a", "user", "", true},
		{"form value and array", form, "user=a&user[]=b", "user", "", true},
		{"form array then value", form, "user[]=b&user=a", "user", "", true},
		{"form nested array", form, "user[email][]=a", "user.email", "", true},
		{"form array of objects is another place", form, "user[0][email]=a", "user.email", "", true},
		{"form array of objects beside the value hides nothing", form, "user[email]=a&user[0][email]=b", "user.email", "a", false},
		{"form longer name is another field", form, "user=a&username=b", "user", "a", false},
	}
}

// A rule counts by the one value the app reads, so a body can't offer a choice of
// values or of spellings to get a fresh count.
func TestParseBodySingleValue(t *testing.T) {
	for _, tc := range singleCases() {
		t.Run(tc.name, func(t *testing.T) {
			state, j, f := parseBody(bodyHeader(tc.ct, nil), []byte(tc.body), countsBy([]string{tc.path}, []string{tc.path}))
			vals := j
			if tc.ct != "application/json" {
				vals = f
			}
			got, ok := vals.one[tc.path]
			if state != bodyOK || ok == tc.none || got != tc.want {
				t.Fatalf("state %q, value %q present %v; want %q present %v", state, got, ok, tc.want, !tc.none)
			}
		})
	}
}

// Counting by a path adds nothing to what conditions see: an array longer than
// maxBodyValues there leaves the body readable, with the conditions' values.
func TestBodyKeyPathDoesNotChangeWhatConditionsRead(t *testing.T) {
	long := strings.TrimSuffix(strings.Repeat(`"",`, maxBodyValues+1), ",")
	c := &snapshot.Compiled{BodyJSON: role, BodyJSONKeys: []string{"role", "tags"}}
	state, j, _ := parseBody(bodyHeader("application/json", nil), []byte(`{"role":"a","role":"b","tags":[`+long+`]}`), c)
	if state != bodyOK || !reflect.DeepEqual(j, bodyVals{all: map[string][]string{"role": {"a", "b"}}, one: map[string]string{"role": "b"}}) {
		t.Fatalf("state %q, values %v", state, j)
	}
}

// The single value agrees with a plain decode, where Go keeps the last of a
// repeated key as JSON.parse does.
func FuzzBodySingleValueMatchesDecode(f *testing.F) {
	for _, tc := range singleCases() {
		f.Add([]byte(tc.body))
	}
	for _, tc := range bodyCases() {
		f.Add([]byte(tc.body))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		if !json.Valid(data) {
			return
		}
		newDec := func() *json.Decoder {
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			return dec
		}
		var root any
		if err := newDec().Decode(&root); err != nil {
			return // deeper than Decode allows
		}
		seen := map[string]bool{}
		refPaths(refParse(newDec()), "", 0, seen)
		var paths []string
		for p := range seen {
			paths = append(paths, p)
		}
		state, got, _ := parseBody(bodyHeader("application/json", nil), data, countsBy(paths, nil))
		if state != bodyOK || got.all != nil {
			t.Fatalf("valid json state %q, condition values %v", state, got.all)
		}
		for _, p := range paths {
			v := root
			for part := range strings.SplitSeq(p, ".") {
				m, _ := v.(map[string]any)
				v = m[part]
			}
			one, ok := got.one[p]
			switch want := v.(type) {
			case string:
				ok = ok && one == want
			case bool:
				ok = ok && one == strconv.FormatBool(want)
			case json.Number:
				// Equal numbers share one text, and different ones don't.
				w, _ := want.Float64()
				g, err := strconv.ParseFloat(one, 64)
				ok = ok && err == nil && g == w && !math.Signbit(g) == (w >= 0) && !strings.ContainsAny(one, "eE")
			default:
				ok = !ok
			}
			if !ok {
				t.Fatalf("path %q = %q, decode gives %#v", p, one, v)
			}
		}
	})
}

// A recorded form value must not pin the whole copy of the body.
func TestParseFormValueDoesNotPinTheBody(t *testing.T) {
	// Measured as growth over a baseline, so heap other tests left live doesn't count.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	vals, ok := parseFormBody([]byte("role=x&pad="+strings.Repeat("y", 8<<20)), role, role)
	if !ok {
		t.Fatal("not parsed")
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 4<<20 {
		t.Fatalf("heap grew %d bytes with only a one byte value kept", grew)
	}
	runtime.KeepAlive(vals)
}
