// Package admin is the admin service: identity, sessions, permissions,
// audit, config publishing and the endpoints edges call.
package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
	"github.com/chrisleekr/edge-proxy/internal/edge"
	"github.com/chrisleekr/edge-proxy/internal/envparse"
	"github.com/chrisleekr/edge-proxy/internal/snapshot"
	"github.com/chrisleekr/edge-proxy/internal/tracing"
)

// Config is admin's deployment config.
type Config struct {
	ListenAddr string
	// InternalAddr serves /metrics, unauthenticated: never expose it publicly.
	InternalAddr string
	Tracing      tracing.Config
	DatabaseURL  string // the runtime role
	Audit        admindb.AuditKeys
	// Deployment is the edges' deployment, read from the same variables.
	Deployment       snapshot.Deployment
	Blocklist        map[string]bool // lowercased, from PASSWORD_BLOCKLIST_PATH
	JWKSAllowedHosts []string
	// VerifiedBotSources are the crawler range lists admin fetches, in
	// Google's JSON format. Deployment config, like JWKS_ALLOWED_HOSTS: no
	// admin user can point admin at another URL.
	VerifiedBotSources []string
	DrainDelay         time.Duration
	SessionIdle        time.Duration
	SessionMaxAge      time.Duration
	// TrustedProxies are admin's own HTTPS proxies (ADMIN_TRUSTED_PROXIES),
	// whose X-Forwarded-For names the client for the login throttle and audit.
	TrustedProxies []netip.Prefix
	// Replica names this admin instance (INSTANCE, default the hostname).
	Replica string
	// BootstrapUser and BootstrapPassword create the first admin when no user
	// exists, so an automated install needs no shell in the pod.
	BootstrapUser     string
	BootstrapPassword string
	// BootstrapPublish publishes the starter policy when no version has ever
	// been published, so edges on a fresh install load a policy and serve.
	BootstrapPublish bool
	// EdgeToken is the hash of an edge token defined by the deployment
	// (EDGE_SERVICE_TOKEN_FILE), the same file the edges read. It is accepted
	// alongside tokens created in admin and rotates with the deployment.
	EdgeToken []byte
	// LogToken is the hash of the log shipper's token (LOG_INGEST_TOKEN_FILE).
	// It may only post access logs.
	LogToken []byte
	// AutopilotToken is the hash of the autopilot runner's token
	// (AUTOPILOT_TOKEN_FILE). It holds only autopilot.agent.
	AutopilotToken []byte
	// AlertmanagerURL is where notifications send anomalies
	// (ALERTMANAGER_URL). Empty records them in admin only.
	AlertmanagerURL string
	// LogSearchURL is the deployment's log store search, a URL template
	// the UI fills to link counts to their lines (LOG_SEARCH_URL). Empty
	// shows no links.
	LogSearchURL string
	// Prometheus, Grafana and Datadog are the read-only connectors the
	// autopilot's tools query. Deployment config, so admin calls them
	// without the SSRF guard. An empty URL or API leaves its tools out.
	Prometheus Connector
	Grafana    Connector
	Datadog    DatadogConnector
	// MetricsLinkURL is a template for links to a Prometheus query a
	// person can open, with {query}, {from_ms} and {to_ms}.
	MetricsLinkURL string
	// PublicURL is the origin people reach admin at (ADMIN_PUBLIC_URL). OIDC
	// redirect URIs are built from it, never from the request's Host.
	PublicURL string
	// OIDC lists the sign-in providers (OIDC_PROVIDERS_FILE). It is deployment
	// config so an admin can't add an identity provider they control.
	OIDC []OIDCProvider
	// PasswordSignIn is false (PASSWORD_SIGN_IN) to leave only the providers.
	PasswordSignIn bool
	// UI is the built admin UI, or nil or empty to serve the API only.
	UI fs.FS
}

// OIDCProvider is one OpenID Connect provider people can sign in with.
type OIDCProvider struct {
	ID           string `json:"id"`     // in URLs: ^[a-z0-9-]{1,32}$
	Name         string `json:"name"`   // button label
	Issuer       string `json:"issuer"` // must equal discovery's issuer exactly
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// maxOIDCProviders bounds the sign-in page and the per-provider discovery cache.
const maxOIDCProviders = 8

// maxOIDCFile bounds the providers file read at startup.
const maxOIDCFile = 64 << 10

var oidcID = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Connector is an HTTP API and its bearer token, empty for none.
type Connector struct{ URL, Token string }

// DatadogConnector is a Datadog site: its API base URL and keys. EdgeLogs is
// the search that finds the edges' access lines there, "" when unset.
type DatadogConnector struct{ API, APIKey, AppKey, EdgeLogs string }

// ddSites are Datadog's site parameters, from
// https://docs.datadoghq.com/getting_started/site/
var ddSites = []string{"datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ap2.datadoghq.com",
	"uk1.datadoghq.com", "ddog-gov.com", "us2.ddog-gov.com"}

// minEdgeToken matches the 32 random bytes of tokens admin creates.
const minEdgeToken = 32

// minAuditKey is HMAC-SHA256's block-independent recommendation: a key at
// least as long as the hash output (RFC 2104 §3).
const minAuditKey = 32

// LoadConfig reads admin's config and reports every problem at once.
func LoadConfig(getenv func(string) string) (*Config, error) {
	p := &envparse.Parser{Get: getenv}
	c := &Config{
		ListenAddr:         p.Str("LISTEN_ADDR", ":8081"),
		InternalAddr:       p.Str("ADMIN_INTERNAL_ADDR", ":9091"),
		DatabaseURL:        getenv("DATABASE_URL"),
		DrainDelay:         p.Duration("DRAIN_DELAY", 5*time.Second),
		SessionIdle:        p.Duration("SESSION_IDLE_TIMEOUT", 30*time.Minute),
		SessionMaxAge:      p.Duration("SESSION_MAX_AGE", 12*time.Hour),
		Blocklist:          map[string]bool{},
		Replica:            getenv("INSTANCE"),
		JWKSAllowedHosts:   p.List("JWKS_ALLOWED_HOSTS"),
		VerifiedBotSources: p.List("VERIFIED_BOT_SOURCES"),
		TrustedProxies:     p.Prefixes("ADMIN_TRUSTED_PROXIES"),
		BootstrapUser:      strings.ToLower(getenv("BOOTSTRAP_ADMIN_USERNAME")),
		BootstrapPublish:   p.Bool("BOOTSTRAP_PUBLISH_DEFAULT"),
		Tracing:            tracing.Load(p, "edge-proxy-admin"),
		AlertmanagerURL:    getenv("ALERTMANAGER_URL"),
		LogSearchURL:       getenv("LOG_SEARCH_URL"),
	}
	if u, err := url.Parse(c.AlertmanagerURL); c.AlertmanagerURL != "" && (err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.User != nil) {
		p.Fail("ALERTMANAGER_URL", "must be an http or https URL with no query or credentials, such as http://alertmanager:9093")
	}
	// Every signed-in user reads the template, so it must not carry credentials.
	if u, err := url.Parse(c.LogSearchURL); c.LogSearchURL != "" && (err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil) {
		p.Fail("LOG_SEARCH_URL", "must be an http or https URL with no credentials, such as https://logs.example.com/search?q=status:{status}&from={from}&to={to}")
	}
	if len(c.VerifiedBotSources) > snapshot.MaxBotSources {
		p.Fail("VERIFIED_BOT_SOURCES", fmt.Sprintf("lists %d URLs; at most %d are allowed", len(c.VerifiedBotSources), snapshot.MaxBotSources))
	}
	seen := map[string]bool{}
	for _, s := range c.VerifiedBotSources {
		if !validSourceURL(s) || seen[s] {
			p.Fail("VERIFIED_BOT_SOURCES", fmt.Sprintf("each must be a unique https URL of at most %d characters with no query, credentials or fragment", snapshot.MaxBotSourceLen))
			break
		}
		seen[s] = true
	}
	if c.Replica == "" {
		c.Replica, _ = os.Hostname()
	}
	if c.DatabaseURL == "" {
		p.Fail("DATABASE_URL", "is required")
	}
	c.Audit = admindb.AuditKeys{Current: getenv("AUDIT_HMAC_KEY_ID"), Keys: map[string][]byte{}}
	if c.Audit.Current == "" {
		p.Fail("AUDIT_HMAC_KEY_ID", "is required")
	}
	// AUDIT_HMAC_PREVIOUS_KEYS keeps rotated keys (id=base64,..., oldest
	// first) so older rows still verify; AUDIT_HMAC_KEY is the newest.
	pairs := append(p.List("AUDIT_HMAC_PREVIOUS_KEYS"), c.Audit.Current+"="+getenv("AUDIT_HMAC_KEY"))
	for _, pair := range pairs {
		id, b64, _ := strings.Cut(pair, "=")
		k, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(k) < minAuditKey || id == "" {
			p.Fail("AUDIT_HMAC_KEY", fmt.Sprintf("key %q must be base64 of at least %d bytes", id, minAuditKey))
			continue
		}
		c.Audit.Keys[id] = k
		c.Audit.Order = append(c.Audit.Order, id)
	}
	if path := getenv("PASSWORD_BLOCKLIST_PATH"); path != "" {
		b, err := os.ReadFile(path) //nolint:gosec // an operator-chosen path
		if err != nil {
			p.Fail("PASSWORD_BLOCKLIST_PATH", err.Error())
		}
		for l := range strings.SplitSeq(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				c.Blocklist[strings.ToLower(normalize(l))] = true
			}
		}
	}
	loadBootstrap(p, getenv, c)
	loadOIDC(p, getenv, c)
	loadConnectors(p, getenv, c)
	d, err := edge.LoadDeployment(getenv)
	// Without sources the field is always false, so a rule reading it is refused.
	d.VerifiedBots = len(c.VerifiedBotSources) > 0
	c.Deployment = d
	if err = errors.Join(p.Err(), err); err != nil {
		return nil, err
	}
	return c, nil
}

// loadBootstrap reads the first-admin and edge-token settings. Files rather
// than variables keep the secrets out of the process environment.
func loadBootstrap(p *envparse.Parser, getenv func(string) string, c *Config) {
	if path := getenv("BOOTSTRAP_ADMIN_PASSWORD_FILE"); path != "" {
		if b, err := os.ReadFile(path); err != nil { //nolint:gosec // an operator-chosen path
			p.Fail("BOOTSTRAP_ADMIN_PASSWORD_FILE", "cannot read the file")
		} else {
			// The first line, as create-user reads stdin.
			line, _, _ := strings.Cut(string(b), "\n")
			c.BootstrapPassword = strings.TrimRight(line, "\r")
		}
	}
	switch {
	case (c.BootstrapUser == "") != (getenv("BOOTSTRAP_ADMIN_PASSWORD_FILE") == ""):
		p.Fail("BOOTSTRAP_ADMIN_USERNAME", "set it together with BOOTSTRAP_ADMIN_PASSWORD_FILE")
	case c.BootstrapUser != "":
		if why := passwordProblem(c.BootstrapPassword, c.BootstrapUser, c.Blocklist); why != "" {
			p.Fail("BOOTSTRAP_ADMIN_PASSWORD_FILE", "password "+why)
		}
	}
	c.EdgeToken = readTokenFile(p, getenv, "EDGE_SERVICE_TOKEN_FILE")
	c.LogToken = readTokenFile(p, getenv, "LOG_INGEST_TOKEN_FILE")
	// The edge token is checked first, so a shared token would let the
	// shipper fetch snapshots and post stats.
	if c.LogToken != nil && bytes.Equal(c.EdgeToken, c.LogToken) {
		p.Fail("LOG_INGEST_TOKEN_FILE", "must hold a different token from EDGE_SERVICE_TOKEN_FILE")
	}
	// Checked after both, so a shared token would leave the runner with the
	// edge's or the shipper's access instead of its own.
	c.AutopilotToken = readTokenFile(p, getenv, "AUTOPILOT_TOKEN_FILE")
	if c.AutopilotToken != nil && bytes.Equal(c.AutopilotToken, c.EdgeToken) {
		p.Fail("AUTOPILOT_TOKEN_FILE", "must hold a different token from EDGE_SERVICE_TOKEN_FILE")
	}
	if c.AutopilotToken != nil && bytes.Equal(c.AutopilotToken, c.LogToken) {
		p.Fail("AUTOPILOT_TOKEN_FILE", "must hold a different token from LOG_INGEST_TOKEN_FILE")
	}
}

// readTokenFile returns the hash of the token in the file name points to,
// or nil when name is unset.
func readTokenFile(p *envparse.Parser, getenv func(string) string, name string) []byte {
	path := getenv(name)
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // an operator-chosen path
	switch token := strings.TrimSpace(string(b)); {
	case err != nil:
		p.Fail(name, "cannot read the file")
	case len(token) < minEdgeToken:
		p.Fail(name, fmt.Sprintf("must hold a token of at least %d characters", minEdgeToken))
	default:
		return hashSecret(token)
	}
	return nil
}

// loadConnectors reads the metrics connectors. Tokens come from files, as
// the other secrets do, and no message ever holds one.
func loadConnectors(p *envparse.Parser, getenv func(string) string, c *Config) {
	c.Prometheus.URL = connectorURL(p, getenv, "PROMETHEUS_URL")
	c.Prometheus.Token = readSecretFile(p, getenv, "PROMETHEUS_TOKEN_FILE")
	if getenv("PROMETHEUS_TOKEN_FILE") != "" && getenv("PROMETHEUS_URL") == "" {
		p.Fail("PROMETHEUS_TOKEN_FILE", "set it with PROMETHEUS_URL")
	}
	c.Grafana.URL = connectorURL(p, getenv, "GRAFANA_URL")
	c.Grafana.Token = readSecretFile(p, getenv, "GRAFANA_TOKEN_FILE")
	if (getenv("GRAFANA_URL") == "") != (getenv("GRAFANA_TOKEN_FILE") == "") {
		p.Fail("GRAFANA_TOKEN_FILE", "set it together with GRAFANA_URL")
	}
	site := getenv("DATADOG_SITE")
	apiKey, appKey := readSecretFile(p, getenv, "DATADOG_API_KEY_FILE"), readSecretFile(p, getenv, "DATADOG_APP_KEY_FILE")
	switch {
	case site == "":
		for _, name := range []string{"DATADOG_API_KEY_FILE", "DATADOG_APP_KEY_FILE", "DATADOG_EDGE_LOGS_QUERY"} {
			if getenv(name) != "" {
				p.Fail(name, "set it with DATADOG_SITE")
			}
		}
	case !slices.Contains(ddSites, site):
		p.Fail("DATADOG_SITE", "must be one of "+strings.Join(ddSites, ", "))
	default:
		for _, name := range []string{"DATADOG_API_KEY_FILE", "DATADOG_APP_KEY_FILE"} {
			if getenv(name) == "" {
				p.Fail(name, "is required with DATADOG_SITE")
			}
		}
		c.Datadog = DatadogConnector{API: "https://api." + site, APIKey: apiKey, AppKey: appKey, EdgeLogs: strings.TrimSpace(getenv("DATADOG_EDGE_LOGS_QUERY"))}
	}
	// Every signed-in user reads the links, so the template carries no credentials.
	c.MetricsLinkURL = getenv("METRICS_LINK_URL")
	if u, err := url.Parse(c.MetricsLinkURL); c.MetricsLinkURL != "" &&
		(err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || !strings.Contains(c.MetricsLinkURL, "{query}")) {
		p.Fail("METRICS_LINK_URL", "must be an http or https URL with no credentials that contains {query}, such as https://prometheus.example.com/query?g0.expr={query}&g0.tab=graph")
	}
	if c.MetricsLinkURL != "" && getenv("PROMETHEUS_URL") == "" {
		p.Fail("METRICS_LINK_URL", "set it with PROMETHEUS_URL")
	}
}

// connectorURL is the base URL in name with no trailing slash. A path is
// allowed, for a Prometheus behind a prefix such as Grafana Cloud's
// /api/prom; credentials, a query or a fragment are not, since the URL is
// logged and a token belongs in the token file.
func connectorURL(p *envparse.Parser, getenv func(string) string, name string) string {
	v := getenv(name)
	if v == "" {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		p.Fail(name, "must be an http or https URL with a host and no credentials, query or fragment, such as http://prometheus:9090")
		return ""
	}
	return strings.TrimSuffix(v, "/")
}

// readSecretFile is the trimmed token in the file name points to, or ""
// when name is unset. A token is printable ASCII with no spaces, so it
// can go in a header as it is.
func readSecretFile(p *envparse.Parser, getenv func(string) string, name string) string {
	path := getenv(name)
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path) //nolint:gosec // an operator-chosen path
	token := strings.TrimSpace(string(b))
	switch {
	case err != nil:
		p.Fail(name, "cannot read the file")
	case token == "":
		p.Fail(name, "the file is empty")
	case strings.ContainsFunc(token, func(r rune) bool { return r < '!' || r > '~' }):
		p.Fail(name, "must hold one token of printable ASCII with no spaces")
	default:
		return token
	}
	return ""
}

// validSourceURL says whether s may be fetched as a list source: https, no
// query, as the URL is logged and audited and a query could hold a secret,
// no credentials or fragment.
func validSourceURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(s) <= snapshot.MaxBotSourceLen
}

// loadOIDC reads the public URL, the providers file and the password switch.
// All three are read on every load so the docs check sees them.
func loadOIDC(p *envparse.Parser, getenv func(string) string, c *Config) {
	c.PublicURL = strings.TrimSuffix(getenv("ADMIN_PUBLIC_URL"), "/")
	c.OIDC = readOIDCProviders(p, getenv("OIDC_PROVIDERS_FILE"))
	c.PasswordSignIn = getenv("PASSWORD_SIGN_IN") == "" || p.Bool("PASSWORD_SIGN_IN")
	switch {
	case (c.PublicURL == "") != (getenv("OIDC_PROVIDERS_FILE") == ""):
		p.Fail("ADMIN_PUBLIC_URL", "set it together with OIDC_PROVIDERS_FILE")
	case c.PublicURL != "" && !validPublicURL(c.PublicURL):
		p.Fail("ADMIN_PUBLIC_URL", "must be an https origin with no path, or http://localhost or http://127.0.0.1")
	}
	if !c.PasswordSignIn && getenv("OIDC_PROVIDERS_FILE") == "" {
		p.Fail("PASSWORD_SIGN_IN", "false would leave no way to sign in; set OIDC_PROVIDERS_FILE")
	}
}

// validPublicURL accepts an https origin, or plain http on localhost for the demo.
func validPublicURL(s string) bool {
	// url.Parse drops an empty query or fragment, so "https://a.example#" would otherwise pass.
	if strings.ContainsAny(s, "?#") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))
}

// readOIDCProviders reads and checks the providers file; an empty path is none.
func readOIDCProviders(p *envparse.Parser, path string) []OIDCProvider {
	if path == "" {
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // an operator-chosen path
	if err != nil {
		p.Fail("OIDC_PROVIDERS_FILE", "cannot read the file")
		return nil
	}
	defer func() { _ = f.Close() }()
	// One byte past the limit tells a file of exactly the limit from a longer one.
	raw, err := io.ReadAll(io.LimitReader(f, maxOIDCFile+1))
	if err != nil {
		p.Fail("OIDC_PROVIDERS_FILE", "cannot read the file")
		return nil
	}
	if len(raw) > maxOIDCFile {
		p.Fail("OIDC_PROVIDERS_FILE", "is over 64 KiB")
		return nil
	}
	var list []OIDCProvider
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&list); err != nil {
		p.Fail("OIDC_PROVIDERS_FILE", "is not a JSON array of providers: "+err.Error())
		return nil
	}
	// Anything after the array would be silently ignored.
	if _, err := d.Token(); err != io.EOF {
		p.Fail("OIDC_PROVIDERS_FILE", "must hold one JSON array")
		return nil
	}
	if len(list) == 0 || len(list) > maxOIDCProviders {
		p.Fail("OIDC_PROVIDERS_FILE", fmt.Sprintf("must list 1 to %d providers", maxOIDCProviders))
		return nil
	}
	seen, issuers := map[string]bool{}, map[string]bool{}
	for i, o := range list {
		at := fmt.Sprintf("provider %d: ", i+1)
		u, err := url.Parse(o.Issuer)
		switch {
		case !oidcID.MatchString(o.ID):
			p.Fail("OIDC_PROVIDERS_FILE", at+"id must be 1 to 32 lowercase letters, digits or -")
		case seen[o.ID]:
			p.Fail("OIDC_PROVIDERS_FILE", at+"id "+o.ID+" is listed twice")
		case o.Name == "" || o.ClientID == "" || o.ClientSecret == "":
			p.Fail("OIDC_PROVIDERS_FILE", at+"name, client_id and client_secret are required")
		// go-oidc appends the discovery path to the raw issuer, so a query or fragment would swallow it.
		case err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(o.Issuer, "?#"):
			p.Fail("OIDC_PROVIDERS_FILE", at+"issuer must be an https URL with no query or fragment")
		case issuers[o.Issuer]:
			// Identities are keyed by issuer, so two providers sharing one would share users.
			p.Fail("OIDC_PROVIDERS_FILE", at+"issuer "+o.Issuer+" is listed twice")
		}
		seen[o.ID], issuers[o.Issuer] = true, true
	}
	return list
}
