package expr

import (
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Truth is what an expression says about a request when some of its fields
// can't be read.
type Truth int8

// Truths. The zero Truth is No.
const (
	No Truth = iota
	Yes
	Unknown
)

func truth(b bool) Truth {
	if b {
		return Yes
	}
	return No
}

// Explainer evaluates one expression as its Matcher does, also when some
// fields can't be read, and names the conditions that decided. It is for
// showing what a rule does with a request, never for the request path. It is
// not safe for concurrent use.
type Explainer struct {
	root       part
	conditions []*Condition
}

// part is one group or condition of the normalized expression.
type part struct {
	or, not bool
	parts   []part
	cond    *Condition // nil for a group
}

// Condition is one comparison of the expression, as written: a value list is
// still a reference. Index is its place in reading order.
type Condition struct {
	Index int
	Node  Node
	Field FieldDef

	match  Matcher
	values []string // the patterns, with a value list replaced by its values
	marks  []marker // built on first use, one for each pattern
}

// Decided is one condition that decided an expression, and what it said.
type Decided struct {
	*Condition
	Truth Truth
}

// NewExplainer builds an Explainer for n, which must have compiled with the
// same lists.
func NewExplainer(n Node, lists map[string]ValueList) *Explainer {
	x := &Explainer{}
	x.root = x.add(Normalize(n), lists)
	return x
}

func (x *Explainer) add(n Node, lists map[string]ValueList) part {
	if n.IsGroup() {
		p := part{or: n.Combinator == "or", not: n.Not}
		for _, c := range n.Rules {
			p.parts = append(p.parts, x.add(c, lists))
		}
		return p
	}
	f, _ := LookupField(n.Field)
	v := n.Value
	switch {
	case v.ListName != "":
		v = Value{List: lists[v.ListName].Values}
	case !v.IsList:
		v = Value{List: []string{v.One}}
	}
	if f.Name == "http.request.version" {
		v = versionLiterals(v)
	}
	c := &Condition{Index: len(x.conditions), Node: n, Field: f, values: v.List, match: compileGroup(Normalize(Expand(n, lists)))}
	x.conditions = append(x.conditions, c)
	return part{cond: c}
}

// Conditions are the expression's conditions in reading order.
func (x *Explainer) Conditions() []*Condition { return x.conditions }

// Eval evaluates the expression. A condition readable refuses is Unknown, and
// what it compares is never read. Without one, Eval agrees with the Matcher.
func (x *Explainer) Eval(req Request, readable func(*Condition) bool) Truth {
	t, _ := x.root.eval(req, readable, nil, false)
	return t
}

// Explain is Eval with the conditions that decided: for a group that needs
// all its parts, every part when it holds and the first that failed when it
// doesn't. For Unknown they are the conditions that couldn't be read.
func (x *Explainer) Explain(req Request, readable func(*Condition) bool) (Truth, []Decided) {
	return x.root.eval(req, readable, nil, true)
}

func (p *part) eval(req Request, readable func(*Condition) bool, why []Decided, record bool) (Truth, []Decided) {
	if p.cond != nil {
		t := Unknown
		if readable(p.cond) {
			t = truth(p.cond.match(req))
		}
		if record {
			why = append(why, Decided{p.cond, t})
		}
		return t, why
	}
	// One part with this truth decides the group whatever the others say.
	deciding, out := No, Yes
	if p.or {
		deciding, out = Yes, No
	}
	start := len(why)
	for i := range p.parts {
		before := len(why)
		var t Truth
		t, why = p.parts[i].eval(req, readable, why, record)
		if t == deciding {
			why = append(why[:start], why[before:]...)
			out = t
			break
		}
		if t == Unknown {
			out = Unknown
		}
	}
	if out == Unknown {
		// The parts that could be read decided nothing.
		why = append(why[:start], slices.DeleteFunc(why[start:], func(d Decided) bool { return d.Truth != Unknown })...)
	}
	if p.not && out != Unknown {
		out = truth(out == No)
	}
	return out, why
}

// Holds reports what the condition says about req.
func (c *Condition) Holds(req Request) bool { return c.match(req) }

// Found is where a condition's comparison was met in the request: the value,
// the bytes of it that met the pattern, and the pattern, "" when the whole
// value was compared.
type Found struct {
	Value    string
	From, To int
	Pattern  string
}

// marker finds a pattern in a value.
type marker func(s string) (from, to int, ok bool)

// Find reports what met the condition's comparison, read without its
// negation: for "does not contain" it finds what the value contains. ok is
// false when nothing did, and for a yes/no field, which has no text.
func (c *Condition) Find(req Request) (f Found, ok bool) {
	op, _ := LookupOp(c.Node.Operator)
	switch c.Field.Type {
	case TypeBool:
		return f, false
	case TypeIP, TypeInt:
		if c.match(req) == (op.Negates != "") {
			return f, false
		}
		v := req.IP(c.Field.Name).String()
		if c.Field.Type == TypeInt {
			n, _ := req.Int(c.Field.Name)
			v = strconv.FormatInt(n, 10)
		}
		return Found{Value: v, To: len(v)}, true
	}
	name := op.Name
	if op.Negates != "" {
		name = op.Negates
	}
	if name == "in" {
		for _, s := range c.read(req) {
			if slices.Contains(c.values, s) {
				return Found{Value: s, To: len(s)}, true
			}
		}
		return f, false
	}
	if c.marks == nil {
		c.marks = make([]marker, len(c.values))
		for i, v := range c.values {
			c.marks[i] = newMarker(name, v)
		}
	}
	for _, s := range c.read(req) {
		for i, m := range c.marks {
			if from, to, ok := m(s); ok {
				f = Found{Value: s, From: from, To: to}
				if name != "eq" {
					f.Pattern = c.values[i]
				}
				return f, true
			}
		}
	}
	return f, false
}

// First is the first text the condition reads, "" when there is none.
func (c *Condition) First(req Request) string {
	if c.Field.Type != TypeString && c.Field.Type != TypeStringList {
		return ""
	}
	for _, s := range c.read(req) {
		return s
	}
	return ""
}

// read returns the values a condition on text compares.
func (c *Condition) read(req Request) []string {
	if c.Field.Type == TypeString {
		return []string{req.String(c.Field.Name)}
	}
	key := c.Node.Key
	if c.Field.LowerKey {
		key = textproto.CanonicalMIMEHeaderKey(key)
	}
	return req.List(c.Field.Name, key)
}

// newMarker finds where pattern is met. An equal value and a regular
// expression mark the whole value.
func newMarker(op, pattern string) marker {
	at := func(from int, ok bool) (int, int, bool) { return from, from + len(pattern), ok }
	switch op {
	case "contains":
		return func(s string) (int, int, bool) { i := strings.Index(s, pattern); return at(i, i >= 0) }
	case "starts_with":
		return func(s string) (int, int, bool) { return at(0, strings.HasPrefix(s, pattern)) }
	case "ends_with":
		return func(s string) (int, int, bool) { return at(len(s)-len(pattern), strings.HasSuffix(s, pattern)) }
	case "wildcard", "strict_wildcard":
		w, _ := compileWildcard(pattern, op == "wildcard")
		return w.mark
	case "matches":
		re := regexp.MustCompile(pattern) // validated by Check
		return func(s string) (int, int, bool) { return 0, len(s), re.MatchString(s) }
	}
	return func(s string) (int, int, bool) { return 0, len(s), s == pattern }
}
