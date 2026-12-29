package expr

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Env is what the checker and compiler need to know about the deployment.
type Env struct {
	Phase Phase
	// ViewerAvailable reports whether the deployment configured a trusted
	// source for a viewer field, or VERIFIED_BOT_SOURCES for
	// VerifiedBotField. Nil means none are available.
	ViewerAvailable func(field string) bool
	// BrowserFloor is whether the config sets global.browser_floor; without
	// it browser_outdated never fires.
	BrowserFloor bool
	// CDNHeader returns what a CDN signal reading a header (lower case) still
	// needs, as a phrase following "it needs", or "" when nothing. Nil means
	// no CDN header is listed or trusted.
	CDNHeader func(name string) string
	// AllowRegex enables the "matches" operator (off by default).
	AllowRegex bool
	// RelativePaths accepts a path literal without its leading "/", as
	// checks did before, so a version stored then still loads.
	RelativePaths bool
	// Lists are the config's global.lists, which $name values name.
	Lists map[string]ValueList
}

// Issue is one validation problem, located by a path such as "rules[1].rules[0]".
type Issue struct {
	Path string `json:"path"`
	Msg  string `json:"message"`
}

// Issues formats a list of issues as one error message.
type Issues []Issue

func (is Issues) Error() string {
	parts := make([]string, len(is))
	for i, x := range is {
		parts[i] = x.Path + ": " + x.Msg
	}
	return strings.Join(parts, "; ")
}

// MaxValueLen bounds one literal so a single condition can't be huge.
const MaxValueLen = 4096

// MaxKeyLen bounds header, cookie, argument and claim names.
const MaxKeyLen = 256

type checker struct {
	env        Env
	issues     []Issue
	conditions int
}

func (c *checker) add(path, format string, args ...any) {
	c.issues = append(c.issues, Issue{Path: path, Msg: fmt.Sprintf(format, args...)})
}

// Check validates n against the schema, the phase and the deployment. It
// returns every problem found, or nil. The result is a plain slice, not an
// error, so it can't become a non-nil error holding an empty list.
func Check(n Node, env Env) []Issue {
	n = Normalize(n)
	c := &checker{env: env}
	c.group(n, "expression", 1)
	if c.conditions > MaxConditions {
		c.add("expression", "has %d conditions; at most %d are allowed", c.conditions, MaxConditions)
	}
	if l := len(Render(n)); l > MaxTextLen {
		c.add("expression", "is %d characters as text; at most %d are allowed", l, MaxTextLen)
	}
	return c.issues
}

func (c *checker) group(g Node, path string, depth int) {
	if depth > MaxDepth {
		c.add(path, "nesting deeper than %d", MaxDepth)
		return
	}
	if g.Combinator != "and" && g.Combinator != "or" {
		c.add(path, "combinator must be \"and\" or \"or\"")
	}
	for i, r := range g.Rules {
		p := fmt.Sprintf("%s.rules[%d]", path, i)
		if r.IsGroup() {
			c.group(r, p, depth+1)
		} else {
			c.rule(r, p)
		}
	}
}

func (c *checker) rule(r Node, path string) {
	c.conditions++
	// The compiler reads only a condition's own fields, so a group field here
	// would be saved and shown but never enforced.
	if r.Combinator != "" || r.Not || r.Rules != nil {
		c.add(path, "a condition can't have group fields (combinator, not, rules); wrap it in a group")
	}
	f, ok := LookupField(r.Field)
	if !ok {
		c.add(path, "unknown field %q", r.Field)
		return
	}
	available := c.env.ViewerAvailable != nil && c.env.ViewerAvailable(f.Name)
	switch {
	case f.Source == SourceViewer && !available:
		c.add(path, "field %q has no trusted source configured in this deployment", f.Name)
	case f.Name == VerifiedBotField && !available:
		c.add(path, "client.verified_bot needs VERIFIED_BOT_SOURCES")
	}
	if !f.InPhase(c.env.Phase) {
		c.add(path, "field %q is not available in the %s phase", f.Name, c.env.Phase)
	}
	c.key(f, r.Key, path)
	op, ok := LookupOp(r.Operator)
	if !ok {
		c.add(path, "unknown operator %q", r.Operator)
		return
	}
	if !op.accepts(f.Type) || f.Exact && !exactOp(op) {
		c.add(path, "operator %q can't be used with field %q", op.Name, f.Name)
		return
	}
	if r.Value.ListName != "" {
		c.listRef(f, op, r.Value.ListName, path)
		return
	}
	c.value(f, op, r.Value, path)
}

// listRef checks $name as if the list's values were written in the
// condition, so a value that can never match with this operator is refused
// where the list is used. A pattern operator tests each value in turn, so
// each counts as a condition; "in" is one set lookup and counts once.
func (c *checker) listRef(f FieldDef, op OpDef, name, path string) {
	g, ok := c.env.Lists[name]
	switch {
	case !ok:
		c.add(path, "value list %q doesn't exist", name)
	case f.Type == TypeIP:
		c.add(path, "addresses go in an IP list: match it with client.ip_lists")
	case f.ListKind == "":
		c.add(path, "field %q takes values written in the condition, not a value list", f.Name)
	case g.Field != f.Name:
		c.add(path, "value list %q holds values for %s, not %s", name, g.Field, f.Name)
	case !slices.Contains(ListOps(f), op.Name):
		c.add(path, `operator %q can't take a value list of %s; use "is in" or "is not in"`, op.Name, strings.ToLower(f.ListKind))
	case op.List:
		c.value(f, op, Value{List: g.Values, IsList: true}, path)
	default:
		c.conditions += len(g.Values) - 1
		// Refused with its count at the end; skip checking each value.
		if len(g.Values) > MaxConditions {
			return
		}
		for _, s := range g.Values {
			n := len(c.issues)
			if c.value(f, op, Value{One: s}, path); len(c.issues) > n {
				return
			}
		}
	}
}

func (c *checker) key(f FieldDef, key, path string) {
	switch {
	case f.Keyed && key == "":
		c.add(path, "field %q needs a name, e.g. %s[\"name\"]", f.Name, f.Name)
	case !f.Keyed && key != "":
		c.add(path, "field %q doesn't take a name", f.Name)
	case len(key) > MaxKeyLen:
		c.add(path, "name is longer than %d characters", MaxKeyLen)
	case HasControl(key):
		c.add(path, "name contains control characters")
	case !utf8.ValidString(key):
		c.add(path, "name is not valid UTF-8")
	case f.TokenKey && !IsToken(key):
		c.add(path, "%q can never match: header and cookie names contain only letters, digits and !#$%%&'*+-.^_`|~", key)
	case f.Name == BodyJSONField || f.Name == BodyFormField:
		if msg := BodyPathProblem(f.Name, key); msg != "" {
			c.add(path, "%s", msg)
		}
	}
}

// BodyPathProblem says why key can't name a value in field, BodyJSONField or
// BodyFormField, or "" when it can. Rate-limit keys use it too, so a condition
// and a key take the same paths.
func BodyPathProblem(field, key string) string {
	parts := strings.Split(key, ".")
	if slices.Contains(parts, "") {
		return fmt.Sprintf("%q has an empty part; write a dotted path such as user.role", key)
	}
	if len(parts) > MaxBodyPathDepth {
		return fmt.Sprintf("%q has %d parts; at most %d are allowed", key, len(parts), MaxBodyPathDepth)
	}
	if field == BodyFormField {
		// The edge reads brackets and index groups itself, so these paths can never match.
		for i, part := range parts {
			if strings.ContainsAny(part, "[]") {
				return fmt.Sprintf("%q has a bracket; write nested form fields as a dotted path such as user.role", part)
			}
			if i > 0 && strings.Trim(part, "0123456789") == "" {
				return fmt.Sprintf("%q names an array index; form arrays match by their name, such as items", part)
			}
		}
	}
	return ""
}

func (c *checker) value(f FieldDef, op OpDef, v Value, path string) {
	f.Slash = f.Slash && !c.env.RelativePaths
	switch {
	case op.NoValue:
		if !v.IsZero() {
			c.add(path, "operator %q takes no value", op.Name)
		}
	case op.List:
		if !v.IsList {
			c.add(path, "operator %q needs a list of values", op.Name)
			return
		}
		// Size is bounded by MaxTextLen.
		if len(v.List) == 0 {
			c.add(path, "list must have at least 1 value")
			return
		}
		for _, item := range v.List {
			if msg := c.literal(f, op, item, true); msg != "" {
				c.add(path, "%s", msg)
				return
			}
		}
	default:
		if v.IsList {
			c.add(path, "operator %q takes a single value", op.Name)
			return
		}
		if msg := c.literal(f, op, v.One, false); msg != "" {
			c.add(path, "%s", msg)
			return
		}
		c.pattern(op, v.One, path)
	}
}

// exactOp reports eq, ne, in and not_in.
func exactOp(op OpDef) bool {
	name := cmp.Or(op.Negates, op.Name)
	return name == "eq" || name == "in"
}

// literal is literalProblem plus what depends on the deployment: a signal
// whose viewer field has no source can never fire.
func (c *checker) literal(f FieldDef, op OpDef, s string, inList bool) string {
	if msg := literalProblem(f, op, s, inList); msg != "" {
		return msg
	}
	if f.Name == IPListsField {
		if !ValidListName(s) {
			return fmt.Sprintf("%q is not an IP list name: use lowercase letters, digits and hyphens", s)
		}
		return ""
	}
	if f.Name == BodyStateField && !slices.Contains(BodyStates, s) {
		return fmt.Sprintf("unknown body state %q; use %s", s, strings.Join(BodyStates, ", "))
	}
	if f.Name != SignalsField {
		return ""
	}
	i := slices.IndexFunc(Signals, func(d SignalDef) bool { return d.Name == s })
	if i < 0 {
		names := make([]string, len(Signals))
		for k, d := range Signals {
			names[k] = d.Name
		}
		return fmt.Sprintf("unknown signal %q; use %s", s, strings.Join(names, ", "))
	}
	if Signals[i].NeedsFloor && !c.env.BrowserFloor {
		return fmt.Sprintf("%q can never match: it needs global.browser_floor, which is not set", s)
	}
	for _, n := range Signals[i].Needs {
		if c.env.ViewerAvailable == nil || !c.env.ViewerAvailable(n) {
			return fmt.Sprintf("%q can never match: it needs %s, which has no trusted source configured in this deployment", s, n)
		}
	}
	for _, n := range Signals[i].NeedsHeaders {
		need := "the " + n + " header listed in CDN_HEADERS and trusted in global.cdn_trusted_headers"
		if c.env.CDNHeader != nil {
			need = c.env.CDNHeader(n)
		}
		if need != "" {
			return fmt.Sprintf("%q can never match: it needs %s", s, need)
		}
	}
	return ""
}

func (c *checker) pattern(op OpDef, v, path string) {
	switch op.Name {
	case "matches":
		if !c.env.AllowRegex {
			c.add(path, "the matches operator is disabled in this deployment")
			return
		}
		if len(v) > MaxRegexLen {
			c.add(path, "regex is longer than %d characters", MaxRegexLen)
			return
		}
		if _, err := regexp.Compile(v); err != nil {
			c.add(path, "invalid regex: %v", err)
		}
	case "wildcard", "strict_wildcard":
		if _, err := compileWildcard(v, false); err != nil {
			c.add(path, "%v", err)
		}
	}
}

// literalProblem returns why s is not a valid literal for field f with
// operator op, or "". inList allows CIDR prefixes for IP fields.
func literalProblem(f FieldDef, op OpDef, s string, inList bool) string {
	if len(s) > MaxValueLen {
		return fmt.Sprintf("value is longer than %d characters", MaxValueLen)
	}
	if HasControl(s) {
		return "value contains control characters"
	}
	if !utf8.ValidString(s) {
		return "value is not valid UTF-8"
	}
	if msg := neverMatches(f, op, s); msg != "" {
		return msg
	}
	switch f.Type {
	case TypeIP:
		if a, err := netip.ParseAddr(s); err == nil {
			// Client IPs never carry a zone, so a zoned literal can't match.
			if a.Zone() != "" {
				return fmt.Sprintf("%q can never match: client IPs have no zone", s)
			}
			return ""
		}
		if inList {
			if p, err := netip.ParsePrefix(s); err == nil {
				// Requests are matched unmapped, and only /96 or longer converts to an IPv4 range.
				if p.Addr().Is4In6() && p.Bits() < 96 {
					return fmt.Sprintf("%q can never match an IPv4 client: write the IPv4 range", s)
				}
				return ""
			}
			return fmt.Sprintf("%q is not an IP address or CIDR range", s)
		}
		return fmt.Sprintf("%q is not an IP address", s)
	case TypeInt:
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Sprintf("%q is not an integer", s)
		}
	}
	return ""
}

// neverMatches reports a literal that a comparison can never match, because
// of how the edge delivers the field. Regex and case-insensitive wildcard are
// exempt from the letter checks: they don't compare letters exactly.
func neverMatches(f FieldDef, op OpDef, s string) string {
	name := op.Name
	if op.Negates != "" {
		name = op.Negates
	}
	// These compare from the first character, and a pattern without a
	// leading * must match it too.
	anchored := name == "eq" || name == "in" || name == "starts_with" || ((name == "wildcard" || name == "strict_wildcard") && !strings.HasPrefix(s, "*"))
	if f.Slash && anchored && !strings.HasPrefix(s, "/") {
		return fmt.Sprintf("%q can never match: paths start with \"/\", such as %q", s, "/"+s)
	}
	if name == "matches" || name == "wildcard" {
		return ""
	}
	if name == "eq" || name == "in" {
		switch {
		case f.Name == "tls.client.ja4" && !ValidJA4(s):
			return fmt.Sprintf("%q can never match: tls.client.ja4 values are JA4 fingerprints such as t13d1516h2_8daaf6152771_02713d6af862", s)
		case f.Name == "tls.client.ja3" && !ValidJA3(s):
			return fmt.Sprintf("%q can never match: tls.client.ja3 values are JA3 fingerprints, 32 lowercase hex characters", s)
		case f.Name == BodySizeField && strings.HasPrefix(s, "-") && strings.Trim(s, "-0") != "":
			return fmt.Sprintf("%q can never match: a request body is never shorter than 0 bytes", s)
		}
	}
	switch {
	case f.Case == CaseLower && strings.ToLower(s) != s:
		return fmt.Sprintf("%q can never match: %s values are lowercase, use %q", s, f.Name, strings.ToLower(s))
	case f.Case == CaseUpper && strings.ToUpper(s) != s:
		return fmt.Sprintf("%q can never match: %s values are uppercase, use %q", s, f.Name, strings.ToUpper(s))
	case f.TokenValue && name != "strict_wildcard" && !IsToken(s):
		return fmt.Sprintf("%q can never match: %s values contain only letters, digits and !#$%%&'*+-.^_`|~", s, f.Name)
	}
	return ""
}

// IsToken reports whether s is an RFC 9110 token (section 5.6.2).
func IsToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(tchars, s[i]) < 0 {
			return false
		}
	}
	return true
}

const tchars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// HasControl reports whether s has an ASCII control character.
func HasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
