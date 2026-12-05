package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The demo admin signs in with this client. The secret is for this throwaway
// environment only.
//
//nolint:gosec // throwaway demo credentials and a fixed localhost prefix
const (
	oidcIssuer       = "https://idp:8443"
	oidcClientID     = "edge-admin"
	oidcClientSecret = "demo-oidc-client-secret-not-a-secret"
	// oidcRedirectPrefix is the only place authorize sends a browser: the demo
	// admin's callbacks.
	oidcRedirectPrefix = "http://localhost:8081/api/auth/oidc/"
	oidcCodeLife       = 5 * time.Minute
	maxOIDCCodes       = 1000
)

// oidcMock is an OpenID Connect provider that approves every sign-in as the
// user demo, for trying admin's "Continue with" flow in make demo.
type oidcMock struct {
	signer *ecdsa.PrivateKey
	now    func() time.Time
	mu     sync.Mutex
	codes  map[string]oidcCode // bounded by maxOIDCCodes
}

type oidcCode struct {
	nonce, challenge, redirect string
	expires                    time.Time
}

func newOIDCMock(signer *ecdsa.PrivateKey) *oidcMock {
	return &oidcMock{signer: signer, now: time.Now, codes: map[string]oidcCode{}}
}

// discovery is served over TLS next to the JWKS. The authorize endpoint is on
// plain HTTP at localhost, which the host's browser can reach.
func (m *oidcMock) discovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": oidcIssuer, "authorization_endpoint": "http://localhost:8090/authorize",
		"token_endpoint": oidcIssuer + "/oidc/token", "jwks_uri": oidcIssuer + "/jwks.json",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
	})
}

func (m *oidcMock) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != oidcClientID || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || !strings.HasPrefix(q.Get("redirect_uri"), oidcRedirectPrefix) {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	code := rand.Text()
	now := m.now()
	m.mu.Lock()
	for k, c := range m.codes { // drop expired codes first, then the cap bites only on a flood
		if now.After(c.expires) {
			delete(m.codes, k)
		}
	}
	if len(m.codes) >= maxOIDCCodes {
		m.mu.Unlock()
		http.Error(w, "too many codes", http.StatusServiceUnavailable)
		return
	}
	m.codes[code] = oidcCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), expires: now.Add(oidcCodeLife)}
	m.mu.Unlock()
	to, _ := url.Parse(q.Get("redirect_uri"))
	v := url.Values{"code": {code}, "state": {q.Get("state")}}
	to.RawQuery = v.Encode()
	http.Redirect(w, r, to.String(), http.StatusFound) //nolint:gosec // the prefix check above allows only the demo admin
}

func (m *oidcMock) token(w http.ResponseWriter, r *http.Request) {
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	m.mu.Lock()
	c, ok := m.codes[r.PostFormValue("code")]
	delete(m.codes, r.PostFormValue("code")) // a code works once
	m.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if id != oidcClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(oidcClientSecret)) != 1 || !ok || m.now().After(c.expires) ||
		r.PostFormValue("redirect_uri") != c.redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": oidcIssuer, "aud": oidcClientID, "sub": "demo", "email": "demo@example.com",
		"nonce": c.nonce, "iat": m.now().Unix(), "exp": m.now().Add(time.Hour).Unix()})
	t.Header["kid"] = "k1"
	idToken, err := t.SignedString(m.signer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": rand.Text(), "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
}
