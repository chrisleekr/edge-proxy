package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A service that accepts the first probe but never answers it doesn't hang
// the smoke: the probe times out and retries until it gets 200.
func TestProbeRetriesAHungRequest(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			<-release
		}
	}))
	defer srv.Close()
	defer close(release)
	done := make(chan error, 1)
	go func() { done <- probe([]string{srv.URL}) }()
	select {
	case err := <-done:
		if err != nil || calls.Load() != 2 {
			t.Fatalf("probe: %v after %d calls", err, calls.Load())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("probe hung on an unanswered request")
	}
}

// The demo admin signs in once: authorize approves demo, the token endpoint
// returns an ID token carrying the nonce, and the code works only once, only
// with its PKCE verifier and only for the admin's callback.
func TestOIDCMockSignInRoundTrip(t *testing.T) {
	m := newOIDCMock(mustSigner(t))
	verifier := "a-verifier-of-sufficient-length-0123456789abcdefghijklmno"
	sum := sha256.Sum256([]byte(verifier))
	authorize := func(redirect string) *httptest.ResponseRecorder {
		q := url.Values{"client_id": {oidcClientID}, "redirect_uri": {redirect}, "state": {"s1"}, "nonce": {"n1"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		w := httptest.NewRecorder()
		m.authorize(w, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
		return w
	}
	if w := authorize("https://evil.example/cb"); w.Code != http.StatusBadRequest {
		t.Fatalf("foreign redirect: %d", w.Code)
	}
	w := authorize(oidcRedirectPrefix + "demo/callback")
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || loc.Query().Get("state") != "s1" || loc.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %s", w.Code, w.Header().Get("Location"))
	}
	exchange := func(code, v string) *httptest.ResponseRecorder {
		f := url.Values{"code": {code}, "code_verifier": {v}, "client_id": {oidcClientID}, "client_secret": {oidcClientSecret}, "redirect_uri": {oidcRedirectPrefix + "demo/callback"}}
		r := httptest.NewRequest("POST", "/oidc/token", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		m.token(w, r)
		return w
	}
	code := loc.Query().Get("code")
	if w := exchange(code, "wrong-verifier"); w.Code != http.StatusBadRequest {
		t.Fatalf("wrong verifier: %d", w.Code)
	}
	// The failed try spent the code.
	if w := exchange(code, verifier); w.Code != http.StatusBadRequest {
		t.Fatalf("spent code: %d", w.Code)
	}
	loc, _ = url.Parse(authorize(oidcRedirectPrefix + "demo/callback").Header().Get("Location"))
	w = exchange(loc.Query().Get("code"), verifier)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id_token"`) {
		t.Fatalf("token: %d %s", w.Code, w.Body)
	}
}

func mustSigner(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
