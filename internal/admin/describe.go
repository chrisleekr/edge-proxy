package admin

import (
	"cmp"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/expr"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
)

// description says what a rule does in words a person who has never seen it
// can read. A wrong sentence is worse than a short one, so a condition that
// does not fit one plain sentence is left to the Conditions tree.
type description struct {
	Sentence string `json:"sentence"`
	// Conditions is null when the rule matches every request, or none.
	Conditions *condition `json:"conditions"`
	// InSentence is set when the sentence already holds the whole condition.
	InSentence bool `json:"in_sentence"`
	// Live is set when the active version runs this rule as described.
	Live bool `json:"live"`
	// LiveVersion is the active version when it holds a rule with this ID.
	LiveVersion int64 `json:"live_version,omitempty"`
	// Canary is set while a canary runs a different rule than the active version.
	Canary *describedCanary `json:"canary,omitempty"`
}

// describedCanary is the running canary. Same is set when it runs the rule as described.
type describedCanary struct {
	Version int64   `json:"version"`
	Percent float64 `json:"percent"`
	Same    bool    `json:"same"`
}

// condition is one line of a rule's condition, or a heading over others.
type condition struct {
	Text string `json:"text"`
	// List is the value list the line compares with.
	List string `json:"list,omitempty"`
	// Values are the rule's own values when the line only counts them.
	Values []string `json:"values,omitempty"`
	// Notes say how the values are compared, where the line leaves that out.
	Notes []string    `json:"notes,omitempty"`
	Rules []condition `json:"rules,omitempty"`
}

const (
	// maxSentenceConditions and maxSentenceText keep the sentence readable in one go.
	maxSentenceConditions = 3
	maxSentenceText       = 260
	// maxNamedValues is how many values a line names before it counts them.
	maxNamedValues = 3
)

// fieldWords word a field. A field with one value is a subject ("its path"),
// one with several is a thing the request has ("query value"), named by its key.
type fieldWords struct {
	subject, thing string
	// missing says how a request can lack the field. A negated operator
	// matches such a request too, which the line has to say.
	missing string
	unit    string
	// yes and no word a bool field.
	yes, no string
}

const unreadBody = "its body could not be read"

var fieldText = map[string]fieldWords{
	"http.request.full_uri":   {subject: "its full address (as sent)"},
	"http.request.uri":        {subject: "its address after the host name (as sent)"},
	"http.request.uri.path":   {subject: "its path"},
	"http.request.uri.query":  {subject: "the text after ? in its address (as sent)"},
	"http.request.uri.args":   {thing: "query parameter"},
	expr.QueryDecodedField:    {subject: "the text after ? in its address"},
	expr.BodyJSONField:        {thing: "JSON body field", missing: unreadBody},
	expr.BodyFormField:        {thing: "form field", missing: unreadBody},
	expr.BodyDecodedField:     {subject: "the text of its body", missing: unreadBody},
	expr.BodySizeField:        {subject: "the size of its body", unit: " bytes"},
	expr.BodyStateField:       {subject: "the result of reading its body"},
	"http.host":               {subject: "its host name"},
	"http.request.method":     {subject: "its method"},
	"http.request.headers":    {thing: "header"},
	"http.cookie":             {subject: "its Cookie header", missing: "it has none"},
	"http.request.cookies":    {thing: "cookie"},
	"http.referer":            {subject: "the page it says it came from (Referer)", missing: "it names none"},
	"http.user_agent":         {subject: "the browser or tool it says it is (User-Agent)", missing: "it names none"},
	"http.x_forwarded_for":    {subject: "its X-Forwarded-For header", missing: "it has none"},
	"ip.src":                  {subject: "the client address"},
	"ip.src.country":          {subject: "the client's country", missing: "it is unknown"},
	"ip.src.continent":        {subject: "the client's continent", missing: "it is unknown"},
	"ip.src.asnum":            {subject: "the number of the client's network (AS number)", missing: "it is unknown"},
	"ssl":                     {yes: "it came over HTTPS", no: "it is not known to have come over HTTPS"},
	"http.request.version":    {subject: "its HTTP version", missing: "it is unknown"},
	"client_cert.verified":    {yes: "the client showed a certificate the CDN verified", no: "the client showed no certificate the CDN verified"},
	"tls.client.ja4":          {subject: "the fingerprint of the client's encryption setup (JA4)", missing: "it is unknown"},
	"tls.client.ja3":          {subject: "the fingerprint of the client's encryption setup (JA3)", missing: "it is unknown"},
	expr.VerifiedBotField:     {yes: "it comes from the address of a verified crawler", no: "it does not come from the address of a verified crawler"},
	expr.DenylistedField:      {yes: "the client is on an IP list", no: "the client is on no IP list"},
	"edge.locale":             {subject: "its language (locale)", missing: "it is unknown"},
	"http.request.jwt.claims": {thing: "verified sign-in token value"},
	expr.SignalsField:         {}, // worded by signalText
	expr.IPListsField:         {}, // worded by name
}

// signalText words each client signal after "it".
var signalText = map[string]string{
	"ua_missing":                 "names no browser or tool",
	"ua_tool":                    "names a scripting tool or scanner, such as curl",
	"ua_headless":                "names a browser run by a script",
	"browser_no_accept_language": "says it is a browser but sends no language",
	"browser_no_sec_fetch":       "says it is a browser but lacks a header browsers send (Sec-Fetch-Mode)",
	"chromium_no_client_hints":   "says it is Chrome but lacks a header Chrome sends (Sec-CH-UA)",
	"client_hints_mismatch":      "says it is one browser in one header and another in the next",
	"browser_http1":              "says it is a browser but uses an older HTTP version than browsers do",
	"browser_tls_mismatch":       "says it is a browser but encrypts unlike one",
	"browser_outdated":           "says it is a browser older than the oldest one allowed in Settings",
	"cdn_likely_automated":       "is likely automated, says the CDN",
	"crawler_impersonated":       "says it is a search engine, which the CDN did not verify",
	"cdn_tor":                    "comes from the Tor network, says the CDN",
	"browser_tls_old":            "says it is a browser but uses older encryption than browsers do",
}

// opText words a positive operator: before one value, and before one of
// several. patterns is what its values are when they are not plain text.
type opText struct{ verb, patterns string }

var opWords = map[string]opText{
	"eq":              {verb: "is"},
	"in":              {verb: "is"},
	"contains":        {verb: "contains"},
	"starts_with":     {verb: "starts with"},
	"ends_with":       {verb: "ends with"},
	"wildcard":        {verb: "fits", patterns: "pattern"},
	"strict_wildcard": {verb: "fits", patterns: "pattern"},
	"matches":         {verb: "fits", patterns: "regular expression"},
	"gt":              {verb: "is over"},
	"ge":              {verb: "is at least"},
	"lt":              {verb: "is under"},
	"le":              {verb: "is at most"},
}

// negatedVerbs word a negated operator on a field with one value.
var negatedVerbs = map[string]string{"is": "is not", "contains": "does not contain", "starts with": "does not start with", "ends with": "does not end with"}

func quote(s string) string { return "“" + s + "”" }

func quoted(vals []string) string {
	q := make([]string, len(vals))
	for i, v := range vals {
		q[i] = quote(v)
	}
	return strings.Join(q, ", ")
}

func plural(n int64, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return commas(n) + " " + one + "s"
}

// commas writes n with thousands separators.
func commas(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// describeLeaf words one comparison. ok is false for one it has no words for.
func describeLeaf(n expr.Node, lists map[string]expr.ValueList) (c condition, ok bool) {
	f, known := fieldText[n.Field]
	op, found := expr.LookupOp(n.Operator)
	if !known || !found {
		return c, false
	}
	negated := op.Negates != ""
	if op.NoValue {
		c.Text = f.yes
		if negated {
			c.Text = f.no
		}
		return c, c.Text != ""
	}
	o, found := opWords[cmp.Or(op.Negates, op.Name)]
	if !found {
		return c, false
	}
	vals := n.Value.List
	if !n.Value.IsList {
		vals = []string{n.Value.One}
	}
	switch n.Field {
	case expr.SignalsField:
		return signalLine(vals, negated)
	case expr.IPListsField:
		word := "is on the IP list "
		switch {
		case negated && len(vals) == 1:
			word = "is not on the IP list "
		case negated:
			word = "is on none of the IP lists "
		case len(vals) > 1:
			word = "is on one of the IP lists "
		}
		return condition{Text: "the client " + word + quoted(vals)}, true
	}

	def, _ := expr.LookupField(n.Field)
	show := quoted
	if def.Type == expr.TypeInt {
		show = func(v []string) string { return strings.Join(v, ", ") + f.unit }
	}
	noun, verb, letters := o.patterns, o.verb, ""
	if noun == "pattern" && n.Value.ListName == "" {
		if f.thing != "" && len(vals) == 1 && vals[0] == "*" {
			return condition{Text: fmt.Sprintf("it has a %s %s", f.thing, quote(n.Key))}, true
		}
		// Without a * or an escape, a pattern is the text itself.
		if !slices.ContainsFunc(vals, func(v string) bool { return strings.ContainsAny(v, "*\\") }) {
			noun, verb = "", "is"
			if op.Name == "wildcard" {
				letters = ", in capital or small letters"
			}
		}
	}
	if noun == "pattern" {
		star := "* stands for any text"
		in := vals
		if n.Value.ListName != "" {
			in = lists[n.Value.ListName].Values
		}
		if slices.ContainsFunc(in, func(v string) bool { return strings.Contains(v, `\`) }) {
			star += `, and \* for the character *`
		}
		c.Notes = append(c.Notes, star+".")
		if strings.HasSuffix(op.Name, "strict_wildcard") {
			c.Notes = append(c.Notes, "Capital and small letters count as different.")
		} else {
			c.Notes = append(c.Notes, "Capital and small letters count as the same.")
		}
	}
	if n.Field == expr.QueryDecodedField || n.Field == expr.BodyDecodedField {
		c.Notes = append(c.Notes, "Compared after decoding, so %27 counts as '.")
	}
	one, among := "", "" // the values as a single one, and as a set of n
	switch {
	case n.Value.ListName != "":
		list := lists[n.Value.ListName]
		c.List = n.Value.ListName
		if len(list.Values) == 1 {
			one = fmt.Sprintf("the only %s in the list %s", cmp.Or(noun, "value"), quote(c.List))
		} else {
			among = fmt.Sprintf("the %s in the list %s", plural(int64(len(list.Values)), cmp.Or(noun, "value")), quote(c.List))
		}
	case len(vals) == 1:
		one = show(vals)
		if noun != "" {
			one = "the " + noun + " " + one
		}
		if vals[0] == "" {
			one = "empty text"
		}
	case len(vals) <= maxNamedValues:
		among = show(vals)
		if noun != "" {
			among = "the " + noun + "s " + among
		}
	default:
		c.Values = vals
		among = plural(int64(len(vals)), cmp.Or(noun, "value"))
	}

	// A field with several values holds when any one of them does, and its
	// negation when none does.
	if f.thing != "" {
		has := "it has a "
		if negated {
			has = "it has no "
		}
		what := one
		if one == "" {
			what = "one of " + among
		}
		c.Text = fmt.Sprintf("%s%s %s that %s %s", has, f.thing, quote(n.Key), verb, what)
	} else {
		switch {
		case one == "" && negated:
			c.Text = fmt.Sprintf("%s %s none of %s", f.subject, verb, among)
		case one == "":
			c.Text = fmt.Sprintf("%s %s one of %s", f.subject, verb, among)
		case negated:
			c.Text = fmt.Sprintf("%s %s %s", f.subject, cmp.Or(negatedVerbs[verb], "does not fit"), one)
		default:
			c.Text = fmt.Sprintf("%s %s %s", f.subject, verb, one)
		}
	}
	c.Text += letters
	if negated && f.missing != "" && fitsMissing(n, def, lists) {
		c.Text += " (or " + f.missing + ")"
	}
	return c, true
}

// noFields is a request that lacks every field.
type noFields struct{}

func (noFields) String(string) string          { return "" }
func (noFields) List(string, string) []string  { return nil }
func (noFields) IP(string) (a netip.Addr)      { return a }
func (noFields) Int(string) (n int64, ok bool) { return 0, false }
func (noFields) Bool(string) bool              { return false }

// fitsMissing reports whether n matches a request without its field. The edge
// reads a missing text as empty, so ne "" does not. The compiler decides, so
// the words can't differ from what the edge does.
func fitsMissing(n expr.Node, def expr.FieldDef, lists map[string]expr.ValueList) bool {
	phase := expr.PhaseConfig
	if !def.InPhase(phase) {
		phase = expr.PhaseRateLimit // it has every field
	}
	m, problems := expr.Compile(n, expr.Env{Phase: phase, ViewerAvailable: func(string) bool { return true }, AllowRegex: true, RelativePaths: true, Lists: lists})
	return problems != nil || m(noFields{})
}

func signalLine(names []string, negated bool) (condition, bool) {
	lines := make([]condition, len(names))
	for i, n := range names {
		t, ok := signalText[n]
		if !ok {
			return condition{}, false
		}
		lines[i].Text = "it " + t
	}
	if len(lines) == 1 && !negated {
		return lines[0], true
	}
	c := condition{Text: "any of these is true", Rules: lines}
	if negated {
		c.Text = "none of these is true"
	}
	return c, true
}

// describeTree words a normalized condition.
func describeTree(n expr.Node, lists map[string]expr.ValueList) (condition, bool) {
	if !n.IsGroup() {
		return describeLeaf(n, lists)
	}
	c := condition{Text: "all of these are true"}
	switch {
	case len(n.Rules) == 1 && !n.Not:
		return describeTree(n.Rules[0], lists)
	case len(n.Rules) == 1:
		c.Text = "this is not true"
	case n.Combinator == "or" && n.Not:
		c.Text = "none of these is true"
	case n.Combinator == "or":
		c.Text = "any of these is true"
	case n.Not:
		c.Text = "at least one of these is not true"
	}
	for _, r := range n.Rules {
		k, ok := describeTree(r, lists)
		if !ok {
			return condition{}, false
		}
		c.Rules = append(c.Rules, k)
	}
	return c, true
}

// joinSame turns "path is /a or path is /b" into one comparison with both values,
// which means the same and reads shorter.
func joinSame(n expr.Node) expr.Node {
	if !n.IsGroup() {
		return n
	}
	rules := make([]expr.Node, len(n.Rules))
	vals := make([]string, len(n.Rules))
	same := n.Combinator == "or" && len(n.Rules) > 1
	for i, r := range n.Rules {
		rules[i] = joinSame(r)
		op, _ := expr.LookupOp(r.Operator)
		vals[i] = r.Value.One
		same = same && !r.IsGroup() && r.Field == n.Rules[0].Field && r.Key == n.Rules[0].Key && r.Operator == n.Rules[0].Operator &&
			op.Negates == "" && !op.List && !op.NoValue && r.Value.ListName == ""
	}
	n.Rules = rules
	if same {
		one := rules[0]
		one.Value = expr.Value{List: vals, IsList: true}
		if !n.Not {
			return one
		}
		n.Rules = []expr.Node{one}
	}
	return n
}

// oneSentence is the condition as part of a sentence, or "" when that could
// be misread: a group inside, a negated group, "or" across fields, or too much.
func oneSentence(n expr.Node, lists map[string]expr.ValueList) string {
	if n.Not || len(n.Rules) > maxSentenceConditions {
		return ""
	}
	parts := make([]string, len(n.Rules))
	for i, r := range n.Rules {
		if r.IsGroup() || (n.Combinator == "or" && (r.Field != n.Rules[0].Field || r.Key != n.Rules[0].Key)) {
			return ""
		}
		c, ok := describeLeaf(r, lists)
		if !ok {
			return ""
		}
		parts[i] = c.Text
		if c.Rules != nil { // several client signals
			if len(n.Rules) > 1 || r.Operator != "in" || len(c.Rules) > maxSentenceConditions {
				return ""
			}
			var signs []string
			for _, k := range c.Rules {
				signs = append(signs, k.Text)
			}
			parts[i] = strings.Join(signs, ", or ")
		}
	}
	s := strings.Join(parts, ", "+cmp.Or(n.Combinator, "and")+" ")
	if len(s) > maxSentenceText {
		return ""
	}
	return s
}

// durationWords writes d as "1 hour 30 minutes", and whole days past the first
// as "30 days", as the Banned IPs page does.
func durationWords(d snapshot.Duration) string {
	const day = 24 * time.Hour
	if t := time.Duration(d); t > day && t%day == 0 {
		return plural(int64(t/day), "day")
	}
	left := time.Duration(d)
	var out []string
	for _, u := range []struct {
		size time.Duration
		name string
	}{{time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}, {time.Millisecond, "millisecond"}} {
		if n := left / u.size; n > 0 {
			out = append(out, plural(int64(n), u.name))
			left -= n * u.size
		}
	}
	return strings.Join(out, " ")
}

// sizeWords writes n bytes in the largest unit that divides it.
func sizeWords(n int64) string {
	for _, u := range []struct {
		size int64
		name string
	}{{1 << 30, " GiB"}, {1 << 20, " MiB"}, {1 << 10, " KiB"}} {
		if n >= u.size && n%u.size == 0 {
			return commas(n/u.size) + u.name
		}
	}
	return plural(n, "byte")
}

// every writes a period as "every minute" or "every 5 minutes". A longer one
// keeps its 1: "every minute 30 seconds" would read as a limit per minute.
func every(d snapshot.Duration) string {
	words := durationWords(d)
	if unit, one := strings.CutPrefix(words, "1 "); one && !strings.Contains(unit, " ") {
		words = unit
	}
	return "every " + words
}

// effect is a rule's sentence around the requests it is about.
type effect struct{ before, after, more string }

const seeThen = " It also changes what is listed under What happens then."

// settingsEffect words an access rule by its strongest setting.
func settingsEffect(s snapshot.Settings, kill snapshot.KillSwitch) effect {
	block := ""
	if s.Block != nil {
		block = *s.Block
	}
	mode := ""
	if s.Auth != nil {
		mode = s.Auth.Mode
	}
	var e effect
	set := 0 // settings the sentence does not cover
	for _, on := range []bool{s.Allow, block != "", mode != "", s.CORSPolicy != nil, s.Locale != nil, len(s.Responses) > 0, s.BodyLimit != nil, s.UpstreamTimeout != nil, s.RateLimitHeaders != nil} {
		if on {
			set++
		}
	}
	switch {
	case s.Allow:
		e = effect{before: "Lets ", after: " skip every block, ban, rate limit and token requirement"}
		switch {
		case kill.Auth:
			e.more = " The kill switch for tokens is on, so no token is checked."
		case mode == "required" || mode == "optional":
			e.more = " A token it sends is still checked."
		default:
			e.more = " A token it sends is still checked if another rule checks tokens."
		}
	case block == "block" && kill.Block:
		e = effect{before: "Would refuse ", more: " The kill switch for blocks is on, so it is only recorded."}
	case block == "block":
		e = effect{before: "Refuses "}
		if s.Ban != nil {
			e.more = " It also bans the client address for " + durationWords(*s.Ban) + "."
		}
	case mode == "required" && kill.Auth:
		e = effect{before: "Would refuse ", after: " without a valid sign-in token", more: " The kill switch for tokens is on, so no token is checked."}
	case mode == "required":
		e = effect{before: "Refuses ", after: " without a valid sign-in token"}
	case mode == "optional" && kill.Auth:
		e = effect{before: "Would check the sign-in token of ", after: ", if it sends one,", more: " The kill switch for tokens is on, so no token is checked."}
	case mode == "optional":
		e = effect{before: "Checks the sign-in token of ", after: ", if it sends one,", more: " One that fails the check is refused."}
	case block == "log":
		e = effect{before: "Only records "}
		if set == 1 {
			e.more = " It refuses nothing."
		}
	case mode == "none":
		e = effect{before: "Asks for no sign-in token on "}
	case set != 1:
		return effect{before: "Changes how the edge handles ", more: " What it changes is listed under What happens then."}
	case s.CORSPolicy != nil && *s.CORSPolicy == "":
		return effect{before: "Turns off access from other websites (CORS) for "}
	case s.CORSPolicy != nil:
		return effect{before: "Uses the policy " + quote(*s.CORSPolicy) + " for access from other websites (CORS) on "}
	case s.Locale != nil && *s.Locale:
		return effect{before: "Works out the language of "}
	case s.Locale != nil:
		return effect{before: "Does not work out the language of "}
	case len(s.Responses) > 0:
		return effect{before: "Uses its own answer pages for "}
	case s.BodyLimit != nil:
		return effect{before: "Refuses ", after: " with a body over " + sizeWords(*s.BodyLimit)}
	case s.UpstreamTimeout != nil:
		return effect{before: "Gives the app " + durationWords(*s.UpstreamTimeout) + " to start answering "}
	case s.RateLimitHeaders != nil && *s.RateLimitHeaders:
		return effect{before: "Tells the client how much of its rate limit is left on "}
	default:
		return effect{before: "Does not tell the client how much of its rate limit is left on "}
	}
	if set > 1 {
		e.more += seeThen
	}
	return e
}

// keyText words each part a rate limit counts by, and partsText what the
// distinct algorithm counts different ones of.
var keyText = map[string]string{
	"ip": "client address", "header": "value of the header", "cookie": "value of the cookie", "query": "value of the query parameter",
	"body_json": "value of the JSON body field", "body_form": "value of the form field", "jwt_claim": "sign-in token value",
	"host": "host name", "method": "method", "country": "country", "asnum": "network (AS number)",
	"ja4": "encryption fingerprint (JA4)", "locale": "language",
}

var partsText = map[string]string{
	"path": "paths", "query": "values of the query parameter", "body_json": "values of the JSON body field", "body_form": "values of the form field",
	"ip": "client addresses", "asnum": "networks (AS numbers)", "ja4": "encryption fingerprints (JA4)",
}

func named(words map[string]string, part string) string {
	kind, name, has := strings.Cut(part, ":")
	if has {
		return words[kind] + " " + quote(name)
	}
	return words[kind]
}

// limitText words what a rate limit rule allows, after the sentence that says
// which requests it counts.
func limitText(r snapshot.RateLimitRule, kill bool) string {
	var by []string
	for _, k := range r.Key {
		if k != "constant" { // the same for every request
			by = append(by, named(keyText, k))
		}
	}
	who := "All clients together"
	switch len(by) {
	case 0:
	case 1:
		who = "Each " + by[0]
	default:
		who = "Each combination of " + strings.Join(by, " and ")
	}
	may, they := "", "they"
	switch n := commas(r.Limit); {
	case r.Algorithm == "distinct":
		may = fmt.Sprintf("may use up to %s different %s %s", n, named(partsText, r.DistinctOf), every(r.Period))
		they = "these requests"
	case len(r.CountStatuses) > 0:
		may = fmt.Sprintf("may get up to %s answers with status %s %s", n, strings.Join(r.CountStatuses, ", "), every(r.Period))
		they = "later requests"
	default:
		may = fmt.Sprintf("may send up to %s of these %s", n, every(r.Period))
	}
	if r.Burst > 0 {
		may += fmt.Sprintf(" on average, and at most %s at once", commas(r.Burst))
	}
	over := " Over that, " + they + " are only recorded. It refuses nothing."
	if r.Action == "block" {
		over = " Over that, " + they + " are refused"
		if kill {
			over = " Over that, " + they + " would be refused"
		}
		if r.Penalty > 0 {
			over += " for " + durationWords(r.Penalty)
		}
		over += "."
		if kill {
			over += " The kill switch for rate limits is on, so they are only recorded."
		}
	}
	return " " + who + " " + may + "." + over + lacksKey(r, kill)
}

// lacksKey words what happens to a matching request without a value the rule
// needs. The edge looks for the value a distinct rule counts first, and one
// without it is neither counted nor refused, whatever on_missing_key says.
func lacksKey(r snapshot.RateLimitRule, kill bool) string {
	out, without := "", " A matching request"
	if r.Algorithm == "distinct" && r.DistinctOf != "ip" && r.DistinctOf != "path" {
		out = without + " with no " + named(keyText, r.DistinctOf) + " is not counted."
		without = " Any other"
	}
	// Every request has these.
	if !slices.ContainsFunc(r.Key, func(k string) bool { return !slices.Contains([]string{"ip", "constant", "host", "method"}, k) }) {
		return out
	}
	if len(r.Key) == 1 {
		without += " with no " + named(keyText, r.Key[0])
	} else {
		without += " that lacks part of the combination"
	}
	switch {
	case r.OnMissingKey == "fallback_ip":
		return out + without + " is counted by client address."
	case r.OnMissingKey == "reject" && r.Action == "block" && !kill:
		return out + without + " is refused."
	}
	return out + without + " is not counted."
}

// placeholderText words a header value that is one placeholder.
var placeholderText = map[string]string{
	"header": "the value of the header", "client_ip": "the client address", "jwt_claim": "the sign-in token value",
	"country": "the client's country", "locale": "the language", "request_id": "the request ID",
}

func headerValue(v string) string {
	name, ok := strings.CutPrefix(v, "{{")
	name, end := strings.CutSuffix(name, "}}")
	if w := named(placeholderText, name); ok && end && w != "" && !strings.Contains(name, "{{") {
		return w
	}
	return quote(v)
}

func headerEffect(ops []snapshot.HeaderOp) effect {
	if len(ops) != 1 {
		return effect{before: "Changes the headers of ", more: " Each change is listed under What happens then."}
	}
	o := ops[0]
	switch o.Op {
	case "set":
		return effect{before: fmt.Sprintf("Sets the header %s to %s on ", quote(o.Name), headerValue(o.Value))}
	case "append":
		return effect{before: fmt.Sprintf("Adds %s to the header %s on ", headerValue(o.Value), quote(o.Name))}
	case "remove":
		return effect{before: fmt.Sprintf("Removes the header %s from ", quote(o.Name))}
	case "copy":
		return effect{before: fmt.Sprintf("Copies the header %s to %s on ", quote(o.From), quote(o.To))}
	case "rename":
		return effect{before: fmt.Sprintf("Renames the header %s to %s on ", quote(o.From), quote(o.To))}
	}
	switch o.Mode {
	case "allowlist":
		return effect{before: "Passes on only the headers listed under What happens then from "}
	case "denylist":
		return effect{before: "Holds back the headers listed under What happens then from "}
	}
	return effect{before: "Passes on all headers of "}
}

// describe words the one rule in c, with c's kill switch and value lists.
func describe(c *snapshot.Config) description {
	var hosts []string
	var node expr.Node
	var e effect
	switch {
	case len(c.ConfigRules) > 0:
		r := c.ConfigRules[0]
		hosts, node, e = r.Hosts, r.Expression, settingsEffect(r.Settings, c.KillSwitch)
	case len(c.RateLimitRules) > 0:
		r := c.RateLimitRules[0]
		hosts, node, e = r.Hosts, r.Expression, effect{before: "Counts ", more: limitText(r, c.KillSwitch.RateLimit)}
		if len(r.CountStatuses) > 0 {
			e.before = "Counts the app's answers to "
		}
	default:
		r := c.RequestHeaderRules[0]
		hosts, node, e = r.Hosts, r.Expression, headerEffect(r.Ops)
		e.after = " to the app"
	}
	lists := c.Global.Lists
	n := expr.Normalize(joinSame(expr.Normalize(node)))
	if len(n.Rules) == 0 && n.Not {
		return description{Sentence: "Does nothing: its condition matches no request."}
	}
	var d description
	object, when := "every request", ""
	if len(n.Rules) > 0 {
		object, when = "a request", " when it meets the conditions below"
		if t := oneSentence(n, lists); t != "" {
			when, d.InSentence = " when "+t, true
		}
		if t, ok := describeTree(n, lists); ok {
			d.Conditions = &t
		}
	}
	if len(hosts) > 0 {
		d.Sentence = "On " + strings.Join(hosts, ", ") + ": "
	}
	d.Sentence += e.before + object + e.after + when + "." + e.more
	return d
}

// listsIn adds the names of the value lists n compares with to into.
func listsIn(n expr.Node, into map[string]bool) {
	if n.Value.ListName != "" {
		into[n.Value.ListName] = true
	}
	for _, r := range n.Rules {
		listsIn(r, into)
	}
}

// runs reports whether c has a rule with the ID of the one rule in screen,
// and whether it is the same rule, value lists included.
func runs(c, screen *snapshot.Config, lists map[string]bool) (found, same bool) {
	for phase, want := range rulesOf(screen) {
		for _, r := range rulesOf(c)[phase] {
			if r.id != want[0].id {
				continue
			}
			same = jsonEqual(r.body, want[0].body)
			for name := range lists {
				same = same && jsonEqual(c.Global.Lists[name], screen.Global.Lists[name])
			}
			return true, same
		}
	}
	return false, false
}

// describeRule words a rule as it is on screen. The config holds that rule
// alone, with the settings and value lists on screen: the saved draft can
// lack them.
func (s *Server) describeRule(w http.ResponseWriter, r *http.Request, _ *principal) error {
	var in struct {
		Config snapshot.Config `json:"config"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	c := &in.Config
	if len(c.ConfigRules)+len(c.RateLimitRules)+len(c.RequestHeaderRules) != 1 {
		return fail(http.StatusUnprocessableEntity, "config must hold exactly one rule")
	}
	var node expr.Node
	var phase expr.Phase
	switch {
	case len(c.ConfigRules) > 0:
		node, phase = c.ConfigRules[0].Expression, expr.PhaseConfig
	case len(c.RateLimitRules) > 0:
		node, phase = c.RateLimitRules[0].Expression, expr.PhaseRateLimit
	default:
		node, phase = c.RequestHeaderRules[0].Expression, expr.PhaseRequestHeaders
	}
	if errs, _ := snapshot.CheckExpression(node, phase, c, s.cfg.Deployment); len(errs) > 0 {
		return &problem{Status: http.StatusUnprocessableEntity, Title: "Invalid condition", Errors: errs}
	}
	lists := map[string]bool{}
	listsIn(node, lists)

	ctx := r.Context()
	var live, onTrial bool
	var liveVersion int64
	var trial *describedCanary
	active, err := s.activeConfig(ctx, s.db)
	if err != nil {
		return err
	}
	running, err := loadCanary(ctx, s.db)
	if err != nil {
		return err
	}
	if active != nil {
		var found bool
		if found, live = runs(active, c, lists); found {
			liveVersion = active.Version
		}
	}
	// The kill switch is the one the edges run where they run this rule, not
	// one flipped only on screen.
	if live {
		c.KillSwitch = active.KillSwitch
	}
	if running != nil {
		v, err := s.loadVersion(ctx, s.db, running.Version)
		if err != nil {
			return err
		}
		_, onTrial = runs(&v.Config, c, lists)
		// A canary that only flips a kill switch still changes what the rule does.
		if live && onTrial {
			switched := *c
			switched.KillSwitch = v.Config.KillSwitch
			onTrial = describe(&switched).Sentence == describe(c).Sentence
		}
		if onTrial != live {
			trial = &describedCanary{Version: running.Version, Percent: running.Percent, Same: onTrial}
			if onTrial {
				c.KillSwitch = v.Config.KillSwitch
			}
		}
	}
	d := describe(c)
	d.Live, d.LiveVersion, d.Canary = live, liveVersion, trial
	return writeJSON(w, http.StatusOK, d)
}
