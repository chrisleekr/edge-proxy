package admin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/chrisleekr/edge-proxy/internal/admindb"
)

// oidcCookie holds the sign-in's secrets between the redirect to the provider
// and the callback. __Host- stops a subdomain from planting one.
const oidcCookie = "__Host-edge_oidc"

const (
	oidcCookieLife = 10 * time.Minute
	// discoveryBackoff is how long a failed discovery is not retried, so a
	// provider that is down costs one request in 30 s, not one per visit.
	discoveryBackoff = 30 * time.Second
	discoveryTimeout = 10 * time.Second
	intentLogin      = "login"
	intentLink       = "link"
	maxOIDCEmail     = 254
)

var errProviderDown = errors.New("provider discovery failed")

// providerCode is an RFC 6749 error code, which the provider controls.
var providerCode = regexp.MustCompile(`^[a-z_]{1,64}$`)

// logErr describes a provider failure without provider-controlled text: go-oidc
// embeds the discovery body in its errors and oauth2 the token response, so
// anything but the status, a well-formed error code, or a transport error
// (which holds no provider body) is reduced to category.
func logErr(err error, category string) string {
	var re *oauth2.RetrieveError
	var ue *url.Error
	switch {
	case errors.As(err, &re):
		code := ""
		if providerCode.MatchString(re.ErrorCode) {
			code = re.ErrorCode
		}
		return fmt.Sprintf("token endpoint answered %d %s", re.Response.StatusCode, code)
	// The cap error is wrapped as text by oauth2 and go-oidc, so errors.Is can't see it.
	case strings.Contains(err.Error(), errBodyTooLarge.Error()):
		return errBodyTooLarge.Error()
	case errors.As(err, &ue):
		return ue.Error()
	}
	return category
}

// oidcState is the oidc cookie's content.
type oidcState struct {
	Provider string `json:"provider"`
	Intent   string `json:"intent"`
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Session  string `json:"session,omitempty"` // hex of the session hash, link only
	Issued   int64  `json:"issued"`
}

// oidcProvider is a configured provider and its lazily discovered metadata.
type oidcProvider struct {
	cfg OIDCProvider
	mu  sync.Mutex
	p   *oidc.Provider
	// failed is when discovery last failed, zero when it has not.
	failed time.Time
}

func (s *Server) oidcRoutes() {
	s.public("GET /api/auth/providers", s.listProviders)
	s.public("GET /api/auth/oidc/{id}/start", s.oidcStart)
	s.handle("POST /api/auth/oidc/{id}/link", "", s.oidcLinkStart)
	s.public("GET /api/auth/oidc/{id}/callback", s.oidcCallback)
	s.handle("DELETE /api/auth/oidc/{id}", "", s.oidcUnlink)
}

func (s *Server) listProviders(w http.ResponseWriter, _ *http.Request) error {
	type view struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	list := []view{}
	for _, o := range s.cfg.OIDC {
		list = append(list, view{o.ID, o.Name})
	}
	return writeJSON(w, http.StatusOK, map[string]any{"password": s.cfg.PasswordSignIn, "providers": list})
}

// discover returns the provider's metadata, fetched on first use so admin
// starts and serves with the identity provider down.
func (s *Server) discover(ctx context.Context, o *oidcProvider) (*oidc.Provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.p != nil {
		return o.p, nil
	}
	if !o.failed.IsZero() && s.now().Sub(o.failed) < discoveryBackoff {
		return nil, errProviderDown
	}
	// Detached from the request: one client hanging up must not back the provider off for everyone.
	ctx, cancel := context.WithTimeout(oidc.ClientContext(context.WithoutCancel(ctx), s.oidcHTTP), discoveryTimeout)
	defer cancel()
	p, err := oidc.NewProvider(ctx, o.cfg.Issuer)
	if err != nil {
		o.failed = s.now()
		s.log.Warn("oidc discovery failed", "provider", o.cfg.ID, "err", logErr(err, "bad provider response"))
		return nil, errProviderDown
	}
	// The client secret goes to the token endpoint, and keys are fetched from jwks_uri.
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := p.Claims(&meta); err != nil || !strings.HasPrefix(p.Endpoint().TokenURL, "https://") || !strings.HasPrefix(meta.JWKS, "https://") {
		o.failed = s.now()
		s.log.Warn("oidc discovery failed", "provider", o.cfg.ID, "err", "token endpoint or jwks_uri is not https")
		return nil, errProviderDown
	}
	o.p = p
	return p, nil
}

func (s *Server) oauthConfig(o *oidcProvider, p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: o.cfg.ClientID, ClientSecret: o.cfg.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: s.cfg.PublicURL + "/api/auth/oidc/" + o.cfg.ID + "/callback",
		Scopes:      []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

// beginOIDC sets the oidc cookie and returns the provider's authorize URL.
func (s *Server) beginOIDC(w http.ResponseWriter, o *oidcProvider, p *oidc.Provider, intent string, session []byte) string {
	st := oidcState{
		Provider: o.cfg.ID, Intent: intent, State: oauth2.GenerateVerifier(), Nonce: oauth2.GenerateVerifier(),
		Verifier: oauth2.GenerateVerifier(), Issued: s.now().Unix(),
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)}
	if intent == intentLink {
		st.Session = hex.EncodeToString(session)
		// Linking proves the person controls the provider account now.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookie, Value: s.sealOIDC(st), Path: "/", MaxAge: int(oidcCookieLife / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return s.oauthConfig(o, p).AuthCodeURL(st.State, opts...)
}

// sealOIDC signs the state, so a browser can't write its own: a forged link
// intent bound to a stolen session would skip the password check.
func (s *Server) sealOIDC(st oidcState) string {
	b, _ := json.Marshal(st)
	payload := base64.RawURLEncoding.EncodeToString(b)
	return payload + "." + base64.RawURLEncoding.EncodeToString(s.oidcMAC(payload))
}

func (s *Server) oidcMAC(payload string) []byte {
	m := hmac.New(sha256.New, s.oidcKey)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

func (s *Server) readOIDCCookie(r *http.Request) (oidcState, bool) {
	var st oidcState
	c, err := r.Cookie(oidcCookie)
	if err != nil {
		return st, false
	}
	payload, sig, _ := strings.Cut(c.Value, ".")
	mac, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(mac, s.oidcMAC(payload)) {
		return st, false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(b, &st) != nil {
		return oidcState{}, false
	}
	age := s.now().Sub(time.Unix(st.Issued, 0))
	return st, age >= 0 && age < oidcCookieLife
}

func clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (s *Server) provider(r *http.Request) (*oidcProvider, error) {
	if o := s.oidc[r.PathValue("id")]; o != nil {
		return o, nil
	}
	return nil, fail(http.StatusNotFound, "no such provider")
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) error {
	o, err := s.provider(r)
	if err != nil {
		return err
	}
	p, err := s.discover(r.Context(), o)
	if err != nil {
		http.Redirect(w, r, "/?signin=unavailable", http.StatusFound)
		return nil
	}
	http.Redirect(w, r, s.beginOIDC(w, o, p, intentLogin, nil), http.StatusFound)
	return nil
}

// oidcLinkStart confirms the password, as changing it does, before sending
// the person to the provider to link it to their account.
func (s *Server) oidcLinkStart(w http.ResponseWriter, r *http.Request, p *principal) error {
	o, err := s.provider(r)
	if err != nil {
		return err
	}
	var in struct{ Current string }
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if p.session == nil {
		return fail(http.StatusForbidden, "sign in with a password to link a provider")
	}
	if res, tracked := s.changeLimit.Take(p.userID, changeAttempts, s.now().UnixMilli()); !res.Allowed || !tracked {
		return errTooMany
	}
	var hash string
	if err := s.db.QueryRow(r.Context(), "SELECT hash FROM local_credentials WHERE user_id = $1", p.userID).Scan(&hash); err != nil {
		return err
	}
	if !checkPassword(hash, in.Current) {
		return fail(http.StatusForbidden, "current password is wrong")
	}
	prov, err := s.discover(r.Context(), o)
	if err != nil {
		return fail(http.StatusServiceUnavailable, "the provider isn't answering")
	}
	return writeJSON(w, http.StatusOK, map[string]string{"url": s.beginOIDC(w, o, prov, intentLink, p.session)})
}

// oidcDone sends the person back to the page their sign-in started from, with
// the reason it did not finish.
func (s *Server) oidcDone(w http.ResponseWriter, r *http.Request, st oidcState, reason string) error {
	to := "/?signin="
	if st.Intent == intentLink {
		to = "/account?link_error="
	}
	http.Redirect(w, r, to+url.QueryEscape(reason), http.StatusFound)
	return nil
}

// oidcIdentity is what the provider vouched for.
type oidcIdentity struct{ Subject, Email string }

// exchange trades the code for an ID token and verifies it. The email is for
// display only; identity is the issuer and subject.
func (s *Server) exchange(ctx context.Context, o *oidcProvider, p *oidc.Provider, code string, st oidcState) (oidcIdentity, error) {
	ctx = oidc.ClientContext(ctx, s.oidcHTTP)
	tok, err := s.oauthConfig(o, p).Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return oidcIdentity{}, err
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := p.Verifier(&oidc.Config{ClientID: o.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return oidcIdentity{}, err
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(st.Nonce)) != 1 {
		return oidcIdentity{}, errors.New("nonce does not match")
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := id.Claims(&claims); err != nil {
		return oidcIdentity{}, err
	}
	return oidcIdentity{Subject: id.Subject, Email: strings.ToValidUTF8(claims.Email[:min(len(claims.Email), maxOIDCEmail)], "")}, nil
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) error {
	o := s.oidc[r.PathValue("id")]
	st, ok := s.readOIDCCookie(r)
	q := r.URL.Query()
	// Before any network call, so a forged or stale callback costs nothing.
	if o == nil || !ok || st.Provider != o.cfg.ID || subtle.ConstantTimeCompare([]byte(st.State), []byte(q.Get("state"))) != 1 {
		// A verified cookie names its flow. Without one, a session cookie suggests a link: Account shows
		// link_error, and signin covers a session that lapsed meanwhile, where the sign-in form shows instead.
		if _, err := r.Cookie(sessionCookie); err == nil && st.Intent == "" {
			http.Redirect(w, r, "/account?link_error=expired&signin=expired", http.StatusFound)
			return nil
		}
		return s.oidcDone(w, r, st, "expired")
	}
	// After the guard, so a stale callback from another tab leaves a newer flow's cookie alone.
	clearOIDCCookie(w)
	if q.Get("error") != "" {
		return s.oidcDone(w, r, st, "refused")
	}
	// Per peer only: a shared username key would let one sprayer lock everyone out.
	if !s.peerAllowed(s.peer(r)) {
		return s.oidcDone(w, r, st, "busy")
	}
	p, err := s.discover(r.Context(), o)
	if err != nil {
		return s.oidcDone(w, r, st, "unavailable")
	}
	id, err := s.exchange(r.Context(), o, p, q.Get("code"), st)
	if err != nil {
		s.log.Warn("oidc sign-in failed", "provider", o.cfg.ID, "err", logErr(err, "id token rejected")) // never the code or tokens
		return s.oidcDone(w, r, st, "failed")
	}
	if st.Intent == intentLink {
		return s.oidcLink(w, r, o, st, id)
	}
	var userID, name string
	err = s.db.QueryRow(r.Context(), `SELECT u.id, u.username FROM user_identities i JOIN users u ON u.id = i.user_id
		WHERE i.provider = $1 AND i.subject = $2 AND NOT u.disabled`, o.cfg.Issuer, id.Subject).Scan(&userID, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		err = s.change(r.Context(), "anonymous", func(pgx.Tx) (admindb.Event, error) {
			return admindb.Event{Action: "auth.login.failure", Target: "oidc:" + o.cfg.ID, Details: map[string]string{"peer": s.peer(r), "email": id.Email}}, nil
		})
		if err != nil {
			return err
		}
		return s.oidcDone(w, r, st, "not_linked")
	}
	if err != nil {
		return err
	}
	// The email refresh joins the sign-in's transaction so it is audited with it.
	refresh := func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "UPDATE user_identities SET email = $1 WHERE provider = $2 AND subject = $3", id.Email, o.cfg.Issuer, id.Subject)
		return err
	}
	if err := s.signIn(w, r, userID, name, map[string]string{"peer": s.peer(r), "method": o.cfg.ID, "email": id.Email}, refresh); err != nil {
		return err
	}
	http.Redirect(w, r, "/", http.StatusFound)
	return nil
}

// oidcLink finishes a link. The session that started it must still be the
// one signed in, so a link can't complete for someone else's browser.
func (s *Server) oidcLink(w http.ResponseWriter, r *http.Request, o *oidcProvider, st oidcState, id oidcIdentity) error {
	p, err := s.authenticate(r, s.db)
	if errors.Is(err, errUnauthenticated) || (err == nil && (p.session == nil || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(p.session)), []byte(st.Session)) != 1)) {
		return s.oidcDone(w, r, st, "session")
	}
	if err != nil {
		return err
	}
	err = s.change(r.Context(), p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		_, err := tx.Exec(r.Context(), "INSERT INTO user_identities (provider, subject, user_id, email, created_at) VALUES ($1, $2, $3, $4, $5)",
			o.cfg.Issuer, id.Subject, p.userID, id.Email, s.now())
		return admindb.Event{Action: "auth.identity.link", Target: p.username, Details: map[string]string{"method": o.cfg.ID, "email": id.Email}}, err
	})
	if pr, ok := errors.AsType[*problem](err); ok && pr.Status == http.StatusConflict {
		return s.oidcDone(w, r, st, "taken")
	}
	if err != nil {
		return err
	}
	http.Redirect(w, r, "/account?linked="+url.QueryEscape(o.cfg.ID), http.StatusFound)
	return nil
}

// oidcUnlink removes the signed-in user's own identity at a provider.
func (s *Server) oidcUnlink(w http.ResponseWriter, r *http.Request, p *principal) error {
	o, err := s.provider(r)
	if err != nil {
		return err
	}
	// A leaked API token must not be able to remove its owner's way to sign in.
	if p.session == nil {
		return fail(http.StatusForbidden, "sign in to unlink a provider")
	}
	err = s.change(r.Context(), p.actor, func(tx pgx.Tx) (admindb.Event, error) {
		// Serializes concurrent unlinks: under READ COMMITTED both would count two links and delete.
		if _, err := tx.Exec(r.Context(), "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", p.userID); err != nil {
			return admindb.Event{}, err
		}
		if !s.cfg.PasswordSignIn {
			// Without the password form the last linked provider is the only way in.
			issuers := make([]string, len(s.cfg.OIDC))
			for i, c := range s.cfg.OIDC {
				issuers[i] = c.Issuer
			}
			var n int
			var this bool
			if err := tx.QueryRow(r.Context(), "SELECT count(*), coalesce(bool_or(provider = $3), false) FROM user_identities WHERE user_id = $1 AND provider = ANY($2)",
				p.userID, issuers, o.cfg.Issuer).Scan(&n, &this); err != nil {
				return admindb.Event{}, err
			}
			if n == 1 && this {
				return admindb.Event{}, fail(http.StatusConflict, "it's your only way to sign in")
			}
		}
		tag, err := tx.Exec(r.Context(), "DELETE FROM user_identities WHERE user_id = $1 AND provider = $2", p.userID, o.cfg.Issuer)
		if err == nil && tag.RowsAffected() == 0 {
			err = fail(http.StatusNotFound, "not linked")
		}
		return admindb.Event{Action: "auth.identity.unlink", Target: p.username, Details: map[string]string{"method": o.cfg.ID}}, err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// identities lists the user's linked providers by their configured id,
// leaving out any that is no longer configured.
func (s *Server) identities(ctx context.Context, userID string) ([]map[string]string, error) {
	rows, err := s.db.Query(ctx, "SELECT provider, email FROM user_identities WHERE user_id = $1 ORDER BY created_at", userID)
	if err != nil {
		return nil, err
	}
	type row struct{ Provider, Email string }
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return nil, err
	}
	out := []map[string]string{}
	for _, x := range list {
		for _, o := range s.cfg.OIDC {
			if o.Issuer == x.Provider {
				out = append(out, map[string]string{"provider": o.ID, "email": x.Email})
			}
		}
	}
	return out, nil
}
