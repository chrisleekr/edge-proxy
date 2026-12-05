package admin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// fakeIdP is an OpenID Connect provider over TLS: discovery, a JWKS, an
// authorize endpoint that approves at once, and a token endpoint that checks
// the PKCE verifier and counts its calls.
type fakeIdP struct {
	srv  *httptest.Server
	http *http.Client // trusts srv, never follows redirects
	key  *rsa.PrivateKey

	mu          sync.Mutex
	sub, email  string
	tamperNonce bool
	down        bool
	tweak       func(doc map[string]any) // edits the discovery document
	tokenBody   string                   // answers the token endpoint with 400 and this body when set
	tokenCalls  int
	lastQuery   url.Values
	codes       map[string]fakeCode
}

type fakeCode struct{ nonce, challenge, sub, email string }

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, sub: "sub-1", email: "alice@idp.example", codes: map[string]fakeCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		doc := map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}}
		if f.tweak != nil {
			f.tweak(doc)
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lastQuery = q
		code := rand.Text()
		f.codes[code] = fakeCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), sub: f.sub, email: f.email}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokenCalls++
		if f.tokenBody != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(f.tokenBody))
			return
		}
		c, ok := f.codes[r.PostFormValue("code")]
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		nonce := c.nonce
		if f.tamperNonce {
			nonce = "not-the-nonce"
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": f.srv.URL, "aud": "edge-admin", "sub": c.sub, "email": c.email,
			"nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
		tok.Header["kid"] = "k1"
		idToken, _ := tok.SignedString(key)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idToken})
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.srv.Certificate())
	f.http = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return f
}

func (f *fakeIdP) set(fn func()) { f.mu.Lock(); defer f.mu.Unlock(); fn() }

func (f *fakeIdP) calls() int { f.mu.Lock(); defer f.mu.Unlock(); return f.tokenCalls }

// oidcHarness is admin configured with the fake as providers "auth0" and "other".
func oidcHarness(t *testing.T, f *fakeIdP, extra map[string]string) *harness {
	t.Helper()
	list := []map[string]string{}
	// "other" is never reached: it only has to be a second provider.
	for id, issuer := range map[string]string{"auth0": f.srv.URL, "other": "https://other.example.test/"} {
		list = append(list, map[string]string{"id": id, "name": id, "issuer": issuer, "client_id": "edge-admin", "client_secret": "s3cret"})
	}
	slices.SortFunc(list, func(a, b map[string]string) int { return strings.Compare(a["id"], b["id"]) })
	b, _ := json.Marshal(list)
	path := filepath.Join(t.TempDir(), "providers.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	e := map[string]string{"ADMIN_PUBLIC_URL": "https://admin.example.test", "OIDC_PROVIDERS_FILE": path}
	maps.Copy(e, extra)
	h := newHarnessWith(t, e)
	h.s.oidcHTTP.Transport = &capTransport{base: f.http.Transport}
	h.s.cfg.PublicURL = h.srv.URL // the harness's own origin, so the callback reaches it
	return h
}

// browser is a client that shows redirects instead of following them.
func (h *harness) browser() *client {
	c := h.client()
	c.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// viaIdP takes a browser to the provider's authorize URL and back to admin's
// callback, and returns the callback's answer.
func (h *harness) viaIdP(c *client, f *fakeIdP, authorizeURL string) *http.Response {
	h.t.Helper()
	resp, err := f.http.Get(authorizeURL)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = resp.Body.Close()
	back := resp.Header.Get("Location")
	if !strings.HasPrefix(back, h.srv.URL+"/api/auth/oidc/") {
		h.t.Fatalf("provider sent the browser to %q", back)
	}
	return c.do("GET", strings.TrimPrefix(back, h.srv.URL), nil)
}

// continueWith is "Continue with <id>": start, authorize, callback.
func (h *harness) continueWith(c *client, f *fakeIdP, id string) *http.Response {
	h.t.Helper()
	resp := c.do("GET", "/api/auth/oidc/"+id+"/start", nil)
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), f.srv.URL+"/authorize?") {
		h.t.Fatalf("start: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return h.viaIdP(c, f, resp.Header.Get("Location"))
}

// linkAs links the signed-in client c to the provider account f now approves.
func (h *harness) linkAs(c *client, f *fakeIdP, id string) *http.Response {
	h.t.Helper()
	link := c.do("POST", "/api/auth/oidc/"+id+"/link", map[string]string{"current": goodPassword})
	if link.StatusCode != 200 {
		h.t.Fatalf("link: %d %s", link.StatusCode, body(link))
	}
	return h.viaIdP(c, f, decode[map[string]string](h.t, link)["url"])
}

func wantRedirect(t *testing.T, resp *http.Response, to string) {
	t.Helper()
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || loc != to {
		t.Fatalf("got %d to %q, want a redirect to %q", resp.StatusCode, loc, to)
	}
}

// wantSignedIn checks c holds a session for name.
func wantSignedIn(t *testing.T, c *client, name string, want bool) {
	t.Helper()
	resp := c.do("GET", "/api/auth/me", nil)
	if !want {
		status(t, resp, http.StatusUnauthorized)
		return
	}
	if resp.StatusCode != 200 {
		t.Fatalf("me: %d", resp.StatusCode)
	}
	if me := decode[map[string]any](t, resp); me["username"] != name {
		t.Fatalf("signed in as %v, want %s", me["username"], name)
	}
}

func (h *harness) auditDetail(action, key string) string {
	h.t.Helper()
	var v string
	err := h.owner.QueryRow(context.Background(), "SELECT details::jsonb->>$2 FROM audit_events WHERE action = $1 ORDER BY seq DESC LIMIT 1", action, key).Scan(&v)
	if err != nil {
		h.t.Fatal(err)
	}
	return v
}

func (h *harness) identityRows() int {
	h.t.Helper()
	var n int
	if err := h.owner.QueryRow(context.Background(), "SELECT count(*) FROM user_identities").Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// oidcCookieOf is the oidc cookie a response sets, nil when it sets none.
func oidcCookieOf(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == oidcCookie {
			return c
		}
	}
	return nil
}

func TestOIDCSignIn(t *testing.T) {
	t.Run("a linked user continues with the provider and lands signed in", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		pw := h.browser()
		if err := h.signInAs(pw, "alice"); err != nil {
			t.Fatal(err)
		}
		resp := h.linkAs(pw, f, "auth0")
		wantRedirect(t, resp, "/account?linked=auth0")
		if q := f.lastQuery; q.Get("prompt") != "login" || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != h.srv.URL+"/api/auth/oidc/auth0/callback" {
			t.Fatalf("link authorize query = %v", q)
		}
		if h.auditDetail("auth.identity.link", "method") != "auth0" {
			t.Fatal("link audit lacks the method")
		}

		fresh := h.browser()
		wantRedirect(t, h.continueWith(fresh, f, "auth0"), "/")
		if f.lastQuery.Get("prompt") != "" {
			t.Fatal("a plain sign-in forced a new provider login")
		}
		wantSignedIn(t, fresh, "alice", true)
		if h.auditDetail("auth.login.success", "method") != "auth0" {
			t.Fatal("sign-in audit lacks the method")
		}
		me := decode[struct{ Identities []map[string]string }](t, fresh.do("GET", "/api/auth/me", nil))
		if len(me.Identities) != 1 || me.Identities[0]["provider"] != "auth0" || me.Identities[0]["email"] != "alice@idp.example" {
			t.Fatalf("identities = %v", me.Identities)
		}
	})

	t.Run("a provider account nobody linked is refused", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		c := h.browser()
		wantRedirect(t, h.continueWith(c, f, "auth0"), "/?signin=not_linked")
		wantSignedIn(t, c, "", false)
		if got := h.actions(); got[len(got)-1] != "auth.login.failure oidc:auth0" {
			t.Fatalf("audit = %v", got)
		}
	})

	t.Run("a disabled user's linked identity is refused", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		pw := h.browser()
		_ = h.signInAs(pw, "alice")
		wantRedirect(t, h.linkAs(pw, f, "auth0"), "/account?linked=auth0")
		if _, err := h.owner.Exec(t.Context(), "UPDATE users SET disabled = true WHERE username = 'alice'"); err != nil {
			t.Fatal(err)
		}
		c := h.browser()
		wantRedirect(t, h.continueWith(c, f, "auth0"), "/?signin=not_linked")
		wantSignedIn(t, c, "", false)
	})

	t.Run("a callback that doesn't match its cookie is refused before any token call", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		wrongState := func(c *client) *http.Response {
			resp := c.do("GET", "/api/auth/oidc/auth0/start", nil)
			back, _ := f.http.Get(resp.Header.Get("Location"))
			_ = back.Body.Close()
			u, _ := url.Parse(back.Header.Get("Location"))
			return c.do("GET", "/api/auth/oidc/auth0/callback?code="+u.Query().Get("code")+"&state=forged", nil)
		}
		otherProvider := func(c *client) *http.Response {
			resp := c.do("GET", "/api/auth/oidc/auth0/start", nil)
			back, _ := f.http.Get(resp.Header.Get("Location"))
			_ = back.Body.Close()
			u, _ := url.Parse(back.Header.Get("Location"))
			return c.do("GET", "/api/auth/oidc/other/callback?"+u.RawQuery, nil)
		}
		for name, resp := range map[string]*http.Response{
			"no cookie":           h.browser().do("GET", "/api/auth/oidc/auth0/callback?code=c&state=s", nil),
			"a different state":   wrongState(h.browser()),
			"another provider id": otherProvider(h.browser()),
		} {
			t.Log(name)
			wantRedirect(t, resp, "/?signin=expired")
			// A stale callback must not clear the cookie of a newer flow in another tab.
			if c := oidcCookieOf(resp); c != nil {
				t.Fatalf("%s: the oidc cookie was touched: %+v", name, c)
			}
		}
		if n := f.calls(); n != 0 {
			t.Fatalf("%d token calls for forged callbacks", n)
		}
	})

	t.Run("a signed-in browser whose oidc cookie is gone goes back to Account", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		c := h.browser()
		_ = h.signInAs(c, "alice")
		wantRedirect(t, c.do("GET", "/api/auth/oidc/auth0/callback?code=c&state=s", nil), "/account?link_error=expired&signin=expired")
	})

	t.Run("a sign-in that outlived its cookie says so even with a leftover session cookie", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		c := h.browser()
		_ = h.signInAs(c, "alice")
		start := c.do("GET", "/api/auth/oidc/auth0/start", nil)
		h.advance(oidcCookieLife + time.Second)
		wantRedirect(t, h.viaIdP(c, f, start.Header.Get("Location")), "/?signin=expired")
	})

	t.Run("a token error's text from the provider never reaches the log", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		f.set(func() { f.tokenBody = `{"error":"invalid_grant","error_description":"SECRET-MARKER"}` })
		wantRedirect(t, h.continueWith(h.browser(), f, "auth0"), "/?signin=failed")
		logs := h.logs.String()
		if !strings.Contains(logs, "invalid_grant") || strings.Contains(logs, "SECRET-MARKER") {
			t.Fatalf("log = %s", logs)
		}
	})

	t.Run("a matching callback clears the cookie even when it fails", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		c := h.browser()
		resp := c.do("GET", "/api/auth/oidc/auth0/start", nil)
		var state string
		for _, ck := range resp.Cookies() {
			if ck.Name == oidcCookie {
				st, _ := h.s.readOIDCCookie(&http.Request{Header: http.Header{"Cookie": {ck.String()}}})
				state = st.State
			}
		}
		resp = c.do("GET", "/api/auth/oidc/auth0/callback?error=access_denied&state="+url.QueryEscape(state), nil)
		wantRedirect(t, resp, "/?signin=refused")
		if ck := oidcCookieOf(resp); ck == nil || ck.Value != "" || ck.MaxAge >= 0 {
			t.Fatalf("the oidc cookie was not cleared: %+v", ck)
		}
	})

	t.Run("an ID token with another nonce is refused", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		pw := h.browser()
		_ = h.signInAs(pw, "alice")
		wantRedirect(t, h.linkAs(pw, f, "auth0"), "/account?linked=auth0")
		f.set(func() { f.tamperNonce = true })
		c := h.browser()
		wantRedirect(t, h.continueWith(c, f, "auth0"), "/?signin=failed")
		wantSignedIn(t, c, "", false)
	})

	t.Run("bogus callbacks from other peers don't stop a linked user signing in", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		pw := h.browser()
		_ = h.signInAs(pw, "alice")
		wantRedirect(t, h.linkAs(pw, f, "auth0"), "/account?linked=auth0")

		// Signed like a real one, so each attempt reaches the token call.
		forged := h.s.sealOIDC(oidcState{Provider: "auth0", Intent: intentLogin, State: "x", Nonce: "n", Verifier: "v", Issued: h.now().Unix()})
		var last string
		for i := range 101 {
			r := httptest.NewRequest("GET", "/api/auth/oidc/auth0/callback?code=bogus&state=x", nil)
			r.RemoteAddr = "198.51.100.66:40000"
			r.AddCookie(&http.Cookie{Name: oidcCookie, Value: forged})
			w := httptest.NewRecorder()
			h.s.Handler().ServeHTTP(w, r)
			last = w.Header().Get("Location")
			if i == 99 && last != "/?signin=failed" {
				t.Fatalf("attempt %d: %q", i+1, last)
			}
		}
		if last != "/?signin=busy" {
			t.Fatalf("the sprayer's 101st attempt went to %q", last)
		}
		c := h.browser()
		wantRedirect(t, h.continueWith(c, f, "auth0"), "/")
		wantSignedIn(t, c, "alice", true)
	})
}

// signInAs signs c in with the user's password.
func (h *harness) signInAs(c *client, name string) error {
	resp := c.do("POST", "/api/auth/login", map[string]string{"username": name, "password": goodPassword})
	if resp.StatusCode != 200 {
		return &problem{Status: resp.StatusCode, Title: body(resp)}
	}
	_ = resp.Body.Close()
	return nil
}

func TestOIDCLink(t *testing.T) {
	t.Run("a wrong current password is refused and spends the strict budget", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		c := h.browser()
		_ = h.signInAs(c, "alice")
		for range 10 {
			status(t, c.do("POST", "/api/auth/oidc/auth0/link", map[string]string{"current": "not the password"}), 403)
		}
		status(t, c.do("POST", "/api/auth/oidc/auth0/link", map[string]string{"current": goodPassword}), 429)
		if h.identityRows() != 0 {
			t.Fatal("an identity was linked")
		}
	})

	t.Run("a link finished after the session ended is refused", func(t *testing.T) {
		for name, end := range map[string]func(h *harness, c *client){
			"signed out":               func(_ *harness, c *client) { status(t, c.do("POST", "/api/auth/logout", nil), 204) },
			"signed in with a new one": func(h *harness, c *client) { _ = h.signInAs(c, "alice") },
		} {
			t.Run(name, func(t *testing.T) {
				f := newFakeIdP(t)
				h := oidcHarness(t, f, nil)
				h.user("alice", "viewer")
				c := h.browser()
				_ = h.signInAs(c, "alice")
				link := c.do("POST", "/api/auth/oidc/auth0/link", map[string]string{"current": goodPassword})
				u := decode[map[string]string](t, link)["url"]
				end(h, c)
				resp := h.viaIdP(c, f, u)
				wantRedirect(t, resp, "/account?link_error=session")
				if h.identityRows() != 0 {
					t.Fatal("an identity was linked")
				}
			})
		}
	})

	t.Run("a stolen session can't link a provider by writing its own oidc cookie", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		login := h.browser().do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": goodPassword})
		var session string
		for _, c := range login.Cookies() {
			if c.Name == sessionCookie {
				session = c.Value
			}
		}
		_ = login.Body.Close()
		// The thief knows the session token, so it can bind a link intent to
		// it, but it can't sign the cookie without admin's key.
		st, _ := json.Marshal(oidcState{Provider: "auth0", Intent: intentLink, State: "x", Nonce: "n", Verifier: "v",
			Session: hex.EncodeToString(hashSecret(session)), Issued: h.now().Unix()})
		payload := base64.RawURLEncoding.EncodeToString(st)
		for name, value := range map[string]string{"unsigned": payload, "signed with another key": payload + ".c2lnbmF0dXJl"} {
			r := httptest.NewRequest("GET", "/api/auth/oidc/auth0/callback?code=c&state=x", nil)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
			r.AddCookie(&http.Cookie{Name: oidcCookie, Value: value})
			w := httptest.NewRecorder()
			h.s.Handler().ServeHTTP(w, r)
			if got := w.Header().Get("Location"); got != "/account?link_error=expired&signin=expired" {
				t.Fatalf("%s: went to %q", name, got)
			}
		}
		if n := f.calls(); n != 0 {
			t.Fatalf("%d token calls for forged link cookies", n)
		}
		var linked int
		if err := h.db.QueryRow(t.Context(), "SELECT count(*) FROM user_identities").Scan(&linked); err != nil || linked != 0 {
			t.Fatalf("identities linked: %d, %v", linked, err)
		}
	})

	t.Run("a provider account already linked elsewhere can't be linked again", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		h.user("bob", "viewer")
		a, b := h.browser(), h.browser()
		_ = h.signInAs(a, "alice")
		_ = h.signInAs(b, "bob")
		wantRedirect(t, h.linkAs(a, f, "auth0"), "/account?linked=auth0")
		wantRedirect(t, h.linkAs(b, f, "auth0"), "/account?link_error=taken")
		// A second account at the same provider for the same user is refused too.
		f.set(func() { f.sub = "sub-2" })
		wantRedirect(t, h.linkAs(a, f, "auth0"), "/account?link_error=taken")
		if h.identityRows() != 1 {
			t.Fatalf("%d identities, want 1", h.identityRows())
		}
	})

	t.Run("unlinking removes the identity and the next continue is refused", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		c := h.browser()
		_ = h.signInAs(c, "alice")
		wantRedirect(t, h.linkAs(c, f, "auth0"), "/account?linked=auth0")
		status(t, c.do("DELETE", "/api/auth/oidc/auth0", nil), 204)
		status(t, c.do("DELETE", "/api/auth/oidc/auth0", nil), 404)
		status(t, c.do("DELETE", "/api/auth/oidc/nope", nil), 404)
		if got := h.actions(); got[len(got)-1] != "auth.identity.unlink alice" {
			t.Fatalf("audit = %v", got)
		}
		fresh := h.browser()
		wantRedirect(t, h.continueWith(fresh, f, "auth0"), "/?signin=not_linked")
	})

	t.Run("an API token can't unlink its owner's provider", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "admin")
		c := h.browser()
		_ = h.signInAs(c, "alice")
		wantRedirect(t, h.linkAs(c, f, "auth0"), "/account?linked=auth0")
		api := h.client()
		api.token = c.userToken("config.read")
		status(t, api.do("DELETE", "/api/auth/oidc/auth0", nil), 403)
		if h.identityRows() != 1 {
			t.Fatalf("%d identities, want 1", h.identityRows())
		}
	})

	t.Run("changing the password ends sessions started by the provider", func(t *testing.T) {
		f := newFakeIdP(t)
		h := oidcHarness(t, f, nil)
		h.user("alice", "viewer")
		pw := h.browser()
		_ = h.signInAs(pw, "alice")
		wantRedirect(t, h.linkAs(pw, f, "auth0"), "/account?linked=auth0")
		sso := h.browser()
		wantRedirect(t, h.continueWith(sso, f, "auth0"), "/")
		wantSignedIn(t, sso, "alice", true)
		status(t, pw.do("POST", "/api/auth/password", map[string]string{"current": goodPassword, "new": "a much better passphrase"}), 204)
		wantSignedIn(t, sso, "", false)
	})
}

func TestOIDCProviderDown(t *testing.T) {
	f := newFakeIdP(t)
	f.set(func() { f.down = true })
	h := oidcHarness(t, f, nil)
	h.user("alice", "viewer")
	c := h.browser()
	if err := h.signInAs(c, "alice"); err != nil {
		t.Fatal("admin must serve with the provider down:", err)
	}
	list := decode[struct {
		Password  bool
		Providers []map[string]string
	}](t, c.do("GET", "/api/auth/providers", nil))
	if !list.Password || len(list.Providers) != 2 || list.Providers[0]["id"] != "auth0" {
		t.Fatalf("providers = %+v", list)
	}
	wantRedirect(t, c.do("GET", "/api/auth/oidc/auth0/start", nil), "/?signin=unavailable")
	status(t, c.do("POST", "/api/auth/oidc/auth0/link", map[string]string{"current": goodPassword}), http.StatusServiceUnavailable)

	f.set(func() { f.down = false })
	// Within the backoff admin doesn't ask again; after it, with no restart, it works.
	wantRedirect(t, c.do("GET", "/api/auth/oidc/auth0/start", nil), "/?signin=unavailable")
	h.advance(discoveryBackoff + time.Second)
	wantRedirect(t, h.linkAs(c, f, "auth0"), "/account?linked=auth0")
	fresh := h.browser()
	wantRedirect(t, h.continueWith(fresh, f, "auth0"), "/")
	wantSignedIn(t, fresh, "alice", true)
}

func TestOIDCDiscoveryRefused(t *testing.T) {
	for name, tweak := range map[string]func(map[string]any){
		"a token endpoint over http":    func(d map[string]any) { d["token_endpoint"] = "http://idp.example.test/token" },
		"a jwks_uri over http":          func(d map[string]any) { d["jwks_uri"] = "http://idp.example.test/jwks" },
		"a document past the 1 MiB cap": func(d map[string]any) { d["padding"] = strings.Repeat("a", maxOIDCBody) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIdP(t)
			f.set(func() { f.tweak = tweak })
			h := oidcHarness(t, f, nil)
			wantRedirect(t, h.browser().do("GET", "/api/auth/oidc/auth0/start", nil), "/?signin=unavailable")
		})
	}
}

func TestOIDCOnlySignIn(t *testing.T) {
	f := newFakeIdP(t)
	h := oidcHarness(t, f, map[string]string{"PASSWORD_SIGN_IN": "false"})
	id := h.user("alice", "viewer")
	if _, err := h.owner.Exec(t.Context(), "INSERT INTO user_identities (provider, subject, user_id) VALUES ($1, 'sub-1', $2)", f.srv.URL, id); err != nil {
		t.Fatal(err)
	}
	c := h.browser()
	resp := c.do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": goodPassword})
	status(t, resp, http.StatusNotFound)
	wantSignedIn(t, c, "", false)
	list := decode[struct{ Password bool }](t, c.do("GET", "/api/auth/providers", nil))
	if list.Password {
		t.Fatal("providers still advertises the password form")
	}
	wantRedirect(t, h.continueWith(c, f, "auth0"), "/")
	wantSignedIn(t, c, "alice", true)
	// The only provider is the only way in, so unlinking it is refused.
	status(t, c.do("DELETE", "/api/auth/oidc/auth0", nil), http.StatusConflict)
	if h.identityRows() != 1 {
		t.Fatal("the last identity was removed")
	}
}

func TestOIDCOnlyConcurrentUnlinkKeepsAWayIn(t *testing.T) {
	f := newFakeIdP(t)
	h := oidcHarness(t, f, map[string]string{"PASSWORD_SIGN_IN": "false"})
	id := h.user("alice", "viewer")
	for _, issuer := range []string{f.srv.URL, "https://other.example.test/"} {
		if _, err := h.owner.Exec(t.Context(), "INSERT INTO user_identities (provider, subject, user_id) VALUES ($1, 'sub-1', $2)", issuer, id); err != nil {
			t.Fatal(err)
		}
	}
	c := h.browser()
	wantRedirect(t, h.continueWith(c, f, "auth0"), "/")

	// Plays an unlink of "other" that is mid-flight: it holds the user row and has deleted its link, uncommitted.
	tx, err := h.owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "DELETE FROM user_identities WHERE user_id = $1 AND provider = 'https://other.example.test/'", id); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() { done <- c.do("DELETE", "/api/auth/oidc/auth0", nil).StatusCode }()
	select {
	case code := <-done:
		t.Fatalf("unlink answered %d while another unlink held the user", code)
	case <-time.After(200 * time.Millisecond):
	}
	// The 200 ms wait alone can pass before the request reaches the lock; wait until a backend is blocked on it (the runtime role sees only its own sessions, which is where the unlink runs).
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting int
		if err := h.db.QueryRow(t.Context(), "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the unlink never waited on the user row")
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != http.StatusConflict {
		t.Fatalf("unlink of the last link answered %d, want 409", code)
	}
	if h.identityRows() != 1 {
		t.Fatalf("%d identities left, want 1", h.identityRows())
	}
}

func TestLoadConfigOIDC(t *testing.T) {
	dir := t.TempDir()
	file := func(body string) string {
		p := filepath.Join(dir, strings.ReplaceAll(body[:min(len(body), 12)], "/", "_")+rand.Text())
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prov := func(kv ...string) string {
		m := map[string]string{"id": "auth0", "name": "Auth0", "issuer": "https://t.auth0.com/", "client_id": "c", "client_secret": "s"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		b, _ := json.Marshal([]map[string]string{m})
		return file(string(b))
	}
	good := prov()
	oneProvider := `[{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s"}]`
	cases := []struct {
		name string
		set  map[string]string
		msg  string // empty when the config is valid
	}{
		{"https public URL with providers", map[string]string{"ADMIN_PUBLIC_URL": "https://admin.example.com", "OIDC_PROVIDERS_FILE": good}, ""},
		{"localhost over http for the demo", map[string]string{"ADMIN_PUBLIC_URL": "http://localhost:8081", "OIDC_PROVIDERS_FILE": good}, ""},
		{"none configured", nil, ""},
		{"providers without a public URL", map[string]string{"OIDC_PROVIDERS_FILE": good}, "ADMIN_PUBLIC_URL: set it together"},
		{"public URL without providers", map[string]string{"ADMIN_PUBLIC_URL": "https://admin.example.com"}, "ADMIN_PUBLIC_URL: set it together"},
		{"public URL with a path", map[string]string{"ADMIN_PUBLIC_URL": "https://admin.example.com/admin", "OIDC_PROVIDERS_FILE": good}, "ADMIN_PUBLIC_URL: must be an https origin"},
		{"public URL over http on a real host", map[string]string{"ADMIN_PUBLIC_URL": "http://admin.example.com", "OIDC_PROVIDERS_FILE": good}, "ADMIN_PUBLIC_URL: must be an https origin"},
		{"public URL with an empty fragment", map[string]string{"ADMIN_PUBLIC_URL": "https://admin.example.com#", "OIDC_PROVIDERS_FILE": good}, "ADMIN_PUBLIC_URL: must be an https origin"},
		{"public URL with a query", map[string]string{"ADMIN_PUBLIC_URL": "https://admin.example.com?x", "OIDC_PROVIDERS_FILE": good}, "ADMIN_PUBLIC_URL: must be an https origin"},
		{"issuer with a query", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": prov("issuer", "https://idp.example.com/?region=eu")}, "no query or fragment"},
		{"issuer with an empty fragment", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": prov("issuer", "https://idp.example.com/#")}, "no query or fragment"},
		{"a second JSON value after the array", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(`[{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s"}] {}`)}, "must hold one JSON array"},
		{"whitespace after the array", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(`[{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s"}]` + "\n\n ")}, ""},
		{"a file of exactly 64 KiB", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(oneProvider + strings.Repeat(" ", 64<<10-len(oneProvider)))}, ""},
		{"a file one byte over 64 KiB", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(oneProvider + strings.Repeat(" ", 64<<10-len(oneProvider)+1))}, "is over 64 KiB"},
		{"a second value after padding to 64 KiB", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(oneProvider + strings.Repeat(" ", 64<<10-len(oneProvider)) + "{}")}, "is over 64 KiB"},
		{"http issuer", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": prov("issuer", "http://idp.example.com")}, "issuer must be an https URL"},
		{"bad id", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": prov("id", "Auth/0")}, "id must be 1 to 32"},
		{"missing client secret", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": prov("client_secret", "")}, "name, client_id and client_secret are required"},
		{"duplicate id", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(`[{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s"},{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s"}]`)}, "listed twice"},
		{"unknown field", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(`[{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s","scope":"x"}]`)}, "not a JSON array of providers"},
		{"two providers with one issuer", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(`[{"id":"a","name":"A","issuer":"https://i/","client_id":"c","client_secret":"s"},{"id":"b","name":"B","issuer":"https://i/","client_id":"c","client_secret":"s"}]`)}, "issuer https://i/ is listed twice"},
		{"empty list", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": file(`[]`)}, "must list 1 to 8"},
		{"unreadable file", map[string]string{"ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": "/nonexistent/providers.json"}, "OIDC_PROVIDERS_FILE: cannot read"},
		{"password sign-in off with no providers", map[string]string{"PASSWORD_SIGN_IN": "false"}, "PASSWORD_SIGN_IN: false would leave no way to sign in"},
		{"password sign-in off with providers", map[string]string{"PASSWORD_SIGN_IN": "false", "ADMIN_PUBLIC_URL": "https://a.example.com", "OIDC_PROVIDERS_FILE": good}, ""},
		{"password sign-in not a bool", map[string]string{"PASSWORD_SIGN_IN": "off"}, "PASSWORD_SIGN_IN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := baseEnv("postgres://app@db/admin")
			maps.Copy(e, tc.set)
			_, err := LoadConfig(env(e))
			if tc.msg == "" && err != nil || tc.msg != "" && (err == nil || !strings.Contains(err.Error(), tc.msg)) {
				t.Fatalf("err = %v, want %q", err, tc.msg)
			}
		})
	}
}
