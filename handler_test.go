// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

package tsoidc_test

// Import packages
import (
	"crypto/ed25519"    // Import the crypto/ed25519 package for signing test ID tokens.
	"crypto/rand"       // Import the crypto/rand package for generating Ed25519 key pairs.
	"crypto/sha256"     // Import the crypto/sha256 package for verifying PKCE S256 challenges.
	"encoding/base64"   // Import the encoding/base64 package for JWK and PKCE encoding.
	"io"                // Import the io package for reading token request form bodies.
	"net/http"          // Import the net/http package for synthetic requests and recorders.
	"net/http/httptest" // Import the net/http/httptest package for recording handler responses.
	"net/url"           // Import the net/url package for parsing redirect and form parameters.
	"strings"           // Import the strings package for body and header assertions.
	"testing"           // Import the testing package for unit tests.
	"time"              // Import the time package for deterministic clock control.

	"github.com/thorsphere/lpsrv"  // Import the lpsrv package for baseline security header constants.
	"github.com/thorsphere/tserr"  // Import the tserr package for assertions.
	"github.com/thorsphere/tsoidc" // Import the tsoidc package under test.
)

// TestNewAuthenticator verifies configuration validation and defaults.
func TestNewAuthenticator(t *testing.T) {
	validCfg := tsoidc.Config{
		IssuerURL:     "https://id.example.test",
		ClientID:      "tscommit-web",
		ClientSecret:  "client-secret-value",
		RedirectURL:   "https://web.example.test/id/callback",
		SessionSecret: strings.Repeat("s", 32),
	}
	if _, err := tsoidc.NewAuthenticator(validCfg); err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewAuthenticator", Err: err}))
	}
	cases := []struct {
		name   string                   // The scenario name.
		mutate func(cfg *tsoidc.Config) // The invalidation applied to validCfg.
	}{
		{name: "invalid issuer", mutate: func(c *tsoidc.Config) { c.IssuerURL = "http://id.example.test" }},
		{name: "invalid redirect", mutate: func(c *tsoidc.Config) { c.RedirectURL = "http://web.example.test/id/callback" }},
		{name: "empty client ID", mutate: func(c *tsoidc.Config) { c.ClientID = "  " }},
		{name: "empty client secret", mutate: func(c *tsoidc.Config) { c.ClientSecret = " " }},
		{name: "short session secret", mutate: func(c *tsoidc.Config) { c.SessionSecret = "short" }},
		{name: "negative session TTL", mutate: func(c *tsoidc.Config) { c.SessionTTL = -time.Minute }},
		{name: "negative HTTP timeout", mutate: func(c *tsoidc.Config) { c.HTTPTimeout = -time.Second }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validCfg
			tc.mutate(&cfg)
			if _, err := tsoidc.NewAuthenticator(cfg); err == nil {
				t.Fatal(tserr.NilFailed("NewAuthenticator"))
			}
		})
	}
}

// TestOIDCFullFlow verifies login, callback (with PKCE, client credentials, and
// key rotation), session middleware, and CSRF-protected logout.
func TestOIDCFullFlow(t *testing.T) {
	const (
		issuer       = "https://id.example.test"
		clientID     = "tscommit-web"
		clientSecret = "super-client-secret"
		redirectURL  = "https://web.example.test/id/callback"
		webOrigin    = "https://web.example.test"
	)
	cfg := tsoidc.Config{
		IssuerURL:     issuer,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		RedirectURL:   redirectURL,
		SessionSecret: strings.Repeat("k", 32),
		SessionTTL:    8 * time.Hour,
	}
	now := time.Unix(1700000000, 0)
	t.Cleanup(tsoidc.SetNow(func() time.Time { return now }))
	t.Cleanup(tsoidc.SetDiscoveryNow(func() time.Time { return now }))
	// Generate an Ed25519 signing key for the fake OIDC provider.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "ed25519.GenerateKey", Err: err}))
	}
	jwksJSON := `{"keys":[{"kty":"OKP","kid":"ed-1","use":"sig","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(edPub) + `"}]}`
	discoveryJSON := `{
		"issuer": "https://id.example.test",
		"authorization_endpoint": "https://id.example.test/authorize",
		"token_endpoint": "https://id.example.test/api/oidc/token",
		"jwks_uri": "https://id.example.test/.well-known/jwks.json"
	}`
	var capturedChallenge string
	var capturedNonce string
	var idTokenToReturn string
	t.Cleanup(tsoidc.SetSendRequest(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case issuer + "/.well-known/openid-configuration":
			return jsonResponse(http.StatusOK, discoveryJSON), nil
		case issuer + "/.well-known/jwks.json":
			return jsonResponse(http.StatusOK, jwksJSON), nil
		case issuer + "/api/oidc/token":
			bodyBytes, _ := io.ReadAll(req.Body)
			form, _ := url.ParseQuery(string(bodyBytes))
			if form.Get("grant_type") != "authorization_code" || form.Get("code") != "auth-code-1" ||
				form.Get("client_id") != clientID || form.Get("client_secret") != clientSecret ||
				form.Get("redirect_uri") != redirectURL {
				t.Errorf("unexpected token exchange form parameters")
			}
			// Verify PKCE S256 verifier matches the challenge sent on login.
			sum := sha256.Sum256([]byte(form.Get("code_verifier")))
			if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != capturedChallenge {
				t.Errorf("PKCE code_verifier did not match login code_challenge")
			}
			return jsonResponse(http.StatusOK, `{"id_token":"`+idTokenToReturn+`"}`), nil
		default:
			t.Errorf("unexpected outbound URL: %s", req.URL.String())
			return jsonResponse(http.StatusNotFound, ""), nil
		}
	}))
	auth, err := tsoidc.NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewAuthenticator", Err: err}))
	}
	// Step 1: GET /auth/login redirects to the provider with PKCE and encrypted tx cookie.
	loginRec := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	auth.HandleLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("login status = %d, want %d", loginRec.Code, http.StatusFound)
	}
	if loginRec.Header().Get("Cache-Control") != "no-store" {
		t.Error("login response missing Cache-Control: no-store")
	}
	// Verify the additional baseline security headers applied via lpsrv.SetSecurityHeaders.
	if got := loginRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "X-Frame-Options", Actual: got, Want: "DENY"}))
	}
	if got := loginRec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cross-Origin-Resource-Policy", Actual: got, Want: "same-origin"}))
	}
	if got := loginRec.Header().Get("Strict-Transport-Security"); got != lpsrv.DefaultHSTS {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Strict-Transport-Security", Actual: got, Want: lpsrv.DefaultHSTS}))
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "url.Parse Location", Err: err}))
	}
	q := loc.Query()
	if q.Get("scope") != "openid" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != clientID {
		t.Errorf("unexpected authorization query parameters")
	}
	capturedChallenge = q.Get("code_challenge")
	capturedNonce = q.Get("nonce")
	state := q.Get("state")
	txCookies := loginRec.Result().Cookies()
	if len(txCookies) != 1 || txCookies[0].Name != "__Host-tsoidc_tx" {
		t.Fatalf("expected __Host-tsoidc_tx cookie, got %+v", txCookies)
	}
	// Mint a valid ID token bound to the captured nonce.
	idTokenToReturn = signJWT(t, "EdDSA", "ed-1", baseClaims(issuer, clientID, capturedNonce, now), edPriv)
	// Step 2: GET /id/callback clears tx cookie, exchanges code, and mints session cookie.
	cbRec := httptest.NewRecorder()
	cbReq := httptest.NewRequest(http.MethodGet, "/id/callback?code=auth-code-1&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(txCookies[0])
	auth.HandleCallback(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/" {
		t.Fatalf("callback status=%d location=%q, want 303 /", cbRec.Code, cbRec.Header().Get("Location"))
	}
	var sessionCookie *http.Cookie
	var clearedTx bool
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == "__Host-tsoidc_tx" && c.MaxAge == -1 {
			clearedTx = true
		}
		if c.Name == "__Host-tsoidc_session" {
			sessionCookie = c
		}
	}
	if !clearedTx || sessionCookie == nil {
		t.Fatalf("callback did not clear tx cookie (%v) or set session cookie (%v)", clearedTx, sessionCookie != nil)
	}
	// Step 3: RequireSession allows authenticated requests and invokes fallback when unauthenticated.
	protected := auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	okRec := httptest.NewRecorder()
	okReq := httptest.NewRequest(http.MethodGet, "/", nil)
	okReq.AddCookie(sessionCookie)
	protected.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Errorf("authenticated request status = %d, want 200", okRec.Code)
	}
	unauthRec := httptest.NewRecorder()
	protected.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if unauthRec.Code != http.StatusTeapot {
		t.Errorf("unauthenticated request status = %d, want 418", unauthRec.Code)
	}
	defaultFallback := auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), nil)
	defRec := httptest.NewRecorder()
	defaultFallback.ServeHTTP(defRec, httptest.NewRequest(http.MethodPost, "/commit/generate", nil))
	if defRec.Code != http.StatusUnauthorized {
		t.Errorf("default fallback status = %d, want 401", defRec.Code)
	}
	// Step 4: POST /auth/logout enforces same-origin CSRF checks and clears the session cookie.
	csrfRec := httptest.NewRecorder()
	csrfReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	csrfReq.Header.Set("Origin", "https://evil.example.test")
	auth.HandleLogout(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Errorf("cross-origin logout status = %d, want 403", csrfRec.Code)
	}
	noHdrRec := httptest.NewRecorder()
	auth.HandleLogout(noHdrRec, httptest.NewRequest(http.MethodPost, "/auth/logout", nil))
	if noHdrRec.Code != http.StatusForbidden {
		t.Errorf("headerless logout status = %d, want 403", noHdrRec.Code)
	}
	nullOriginNoFetchRec := httptest.NewRecorder()
	nullOriginNoFetchReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	nullOriginNoFetchReq.Header.Set("Origin", "null")
	auth.HandleLogout(nullOriginNoFetchRec, nullOriginNoFetchReq)
	if nullOriginNoFetchRec.Code != http.StatusForbidden {
		t.Errorf("Origin: null without Sec-Fetch-Site status = %d, want 403", nullOriginNoFetchRec.Code)
	}
	// Duplicate Origin headers must fail closed against ambiguous CSRF metadata.
	dupOriginRec := httptest.NewRecorder()
	dupOriginReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	dupOriginReq.Header.Add("Origin", webOrigin)
	dupOriginReq.Header.Add("Origin", "https://evil.example.test")
	dupOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	auth.HandleLogout(dupOriginRec, dupOriginReq)
	if dupOriginRec.Code != http.StatusForbidden {
		t.Errorf("duplicate Origin logout status = %d, want 403", dupOriginRec.Code)
	}
	// Duplicate Sec-Fetch-Site headers must fail closed against ambiguous CSRF metadata.
	dupFetchRec := httptest.NewRecorder()
	dupFetchReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	dupFetchReq.Header.Set("Origin", webOrigin)
	dupFetchReq.Header.Add("Sec-Fetch-Site", "same-origin")
	dupFetchReq.Header.Add("Sec-Fetch-Site", "cross-site")
	auth.HandleLogout(dupFetchRec, dupFetchReq)
	if dupFetchRec.Code != http.StatusForbidden {
		t.Errorf("duplicate Sec-Fetch-Site logout status = %d, want 403", dupFetchRec.Code)
	}
	firefoxLogoutRec := httptest.NewRecorder()
	firefoxLogoutReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	firefoxLogoutReq.Header.Set("Origin", "null")
	firefoxLogoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	firefoxLogoutReq.AddCookie(sessionCookie)
	auth.HandleLogout(firefoxLogoutRec, firefoxLogoutReq)
	if firefoxLogoutRec.Code != http.StatusNoContent {
		t.Errorf("Firefox same-origin Origin: null logout status = %d, want 204", firefoxLogoutRec.Code)
	}
	logoutRec := httptest.NewRecorder()
	logoutReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	logoutReq.Header.Set("Origin", webOrigin)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutReq.AddCookie(sessionCookie)
	auth.HandleLogout(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusNoContent {
		t.Errorf("same-origin logout status = %d, want 204", logoutRec.Code)
	}
	if cookies := logoutRec.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != "__Host-tsoidc_session" || cookies[0].MaxAge != -1 {
		t.Errorf("logout did not clear session cookie: %+v", cookies)
	}
}

// TestCallbackNegative verifies rejection of IdP errors, missing cookies, bad
// state, and failed token exchanges without echoing untrusted descriptions.
func TestCallbackNegative(t *testing.T) {
	cfg := tsoidc.Config{
		IssuerURL:     "https://id.example.test",
		ClientID:      "tscommit-web",
		ClientSecret:  "secret",
		RedirectURL:   "https://web.example.test/id/callback",
		SessionSecret: strings.Repeat("s", 32),
		SessionTTL:    time.Hour,
	}
	auth, err := tsoidc.NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewAuthenticator", Err: err}))
	}
	// Provider error must be rejected without reflecting error_description.
	errRec := httptest.NewRecorder()
	errReq := httptest.NewRequest(http.MethodGet, "/id/callback?error=access_denied&error_description=untrusted-xss-text", nil)
	auth.HandleCallback(errRec, errReq)
	if errRec.Code != http.StatusUnauthorized {
		t.Errorf("IdP error status = %d, want 401", errRec.Code)
	}
	if strings.Contains(errRec.Body.String(), "untrusted-xss-text") {
		t.Error("callback echoed untrusted IdP error_description")
	}
	// Missing transaction cookie must be rejected.
	noCookieRec := httptest.NewRecorder()
	auth.HandleCallback(noCookieRec, httptest.NewRequest(http.MethodGet, "/id/callback?code=c&state=s", nil))
	if noCookieRec.Code != http.StatusUnauthorized {
		t.Errorf("missing cookie status = %d, want 401", noCookieRec.Code)
	}
	// Login discovery failure returns 502 Bad Gateway.
	t.Cleanup(tsoidc.SetSendRequest(func(_ *http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusInternalServerError, ""), nil
	}))
	loginErrRec := httptest.NewRecorder()
	auth.HandleLogin(loginErrRec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if loginErrRec.Code != http.StatusBadGateway {
		t.Errorf("login discovery failure status = %d, want 502", loginErrRec.Code)
	}
	// Seed a valid transaction cookie to test state mismatch and token exchange errors.
	now := time.Unix(1700000000, 0)
	t.Cleanup(tsoidc.SetNow(func() time.Time { return now }))
	t.Cleanup(tsoidc.SetDiscoveryNow(func() time.Time { return now }))
	discoveryJSON := `{
		"issuer": "https://id.example.test",
		"authorization_endpoint": "https://id.example.test/authorize",
		"token_endpoint": "https://id.example.test/api/oidc/token",
		"jwks_uri": "https://id.example.test/.well-known/jwks.json"
	}`
	t.Cleanup(tsoidc.SetSendRequest(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == "https://id.example.test/.well-known/openid-configuration" {
			return jsonResponse(http.StatusOK, discoveryJSON), nil
		}
		return jsonResponse(http.StatusBadRequest, `{"error":"invalid_grant"}`), nil
	}))
	loginRec := httptest.NewRecorder()
	auth.HandleLogin(loginRec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	txCookie := loginRec.Result().Cookies()[0]
	loc, _ := url.Parse(loginRec.Header().Get("Location"))
	goodState := loc.Query().Get("state")
	// Mismatched state must return 401.
	badStateRec := httptest.NewRecorder()
	badStateReq := httptest.NewRequest(http.MethodGet, "/id/callback?code=c&state=wrong", nil)
	badStateReq.AddCookie(txCookie)
	auth.HandleCallback(badStateRec, badStateReq)
	if badStateRec.Code != http.StatusUnauthorized {
		t.Errorf("state mismatch status = %d, want 401", badStateRec.Code)
	}
	// Token endpoint non-200 response must return 502.
	tokErrRec := httptest.NewRecorder()
	tokErrReq := httptest.NewRequest(http.MethodGet, "/id/callback?code=c&state="+url.QueryEscape(goodState), nil)
	tokErrReq.AddCookie(txCookie)
	auth.HandleCallback(tokErrRec, tokErrReq)
	if tokErrRec.Code != http.StatusBadGateway {
		t.Errorf("token exchange error status = %d, want 502", tokErrRec.Code)
	}
}

// TestHandlerMethodEnforcement verifies that each auth handler rejects
// unsupported HTTP methods with 405 Method Not Allowed and an Allow header.
func TestHandlerMethodEnforcement(t *testing.T) {
	cfg := tsoidc.Config{
		IssuerURL:     "https://id.example.test",
		ClientID:      "tscommit-web",
		ClientSecret:  "secret",
		RedirectURL:   "https://web.example.test/id/callback",
		SessionSecret: strings.Repeat("s", 32),
		SessionTTL:    time.Hour,
	}
	auth, err := tsoidc.NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewAuthenticator", Err: err}))
	}
	cases := []struct {
		name   string                                       // The scenario name.
		invoke func(w http.ResponseWriter, r *http.Request) // The handler invocation.
		method string                                       // The unsupported HTTP method.
		target string                                       // The synthetic request target.
		allow  string                                       // The expected Allow header value.
	}{
		{name: "HandleLogin rejects POST", invoke: auth.HandleLogin, method: http.MethodPost, target: "/auth/login", allow: http.MethodGet},
		{name: "HandleCallback rejects POST", invoke: auth.HandleCallback, method: http.MethodPost, target: "/id/callback", allow: http.MethodGet},
		{name: "HandleLogout rejects GET", invoke: auth.HandleLogout, method: http.MethodGet, target: "/auth/logout", allow: http.MethodPost},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.target, nil)
			// Supply same-origin headers so only the method check can reject the request.
			req.Header.Set("Origin", "https://web.example.test")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			tc.invoke(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want 405", rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != tc.allow {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Allow", Actual: got, Want: tc.allow}))
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: got, Want: "no-store"}))
			}
			if cookies := rec.Result().Cookies(); len(cookies) != 0 {
				t.Errorf("rejected request set cookies: %+v", cookies)
			}
		})
	}
}

// TestUninitializedAuthenticator verifies that nil and zero-value Authenticator
// receivers fail closed with 500 Internal Server Error and defensive headers.
func TestUninitializedAuthenticator(t *testing.T) {
	// Exercise both nil and zero-value receivers.
	receivers := []struct {
		name string                // The scenario name.
		auth *tsoidc.Authenticator // The uninitialized authenticator under test.
	}{
		{name: "nil receiver", auth: nil},
		{name: "zero-value receiver", auth: &tsoidc.Authenticator{}},
	}
	// Run each exported handler and middleware against each receiver.
	for _, rc := range receivers {
		t.Run(rc.name, func(t *testing.T) {
			// Verify each handler fails closed with 500 and defensive headers.
			cases := []struct {
				name   string                                       // The handler name.
				invoke func(w http.ResponseWriter, r *http.Request) // The handler invocation.
				target string                                       // The synthetic request target.
				method string                                       // The synthetic HTTP method.
			}{
				{name: "HandleLogin", invoke: rc.auth.HandleLogin, target: "/auth/login", method: http.MethodGet},
				{name: "HandleCallback", invoke: rc.auth.HandleCallback, target: "/id/callback", method: http.MethodGet},
				{name: "HandleLogout", invoke: rc.auth.HandleLogout, target: "/auth/logout", method: http.MethodPost},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					rec := httptest.NewRecorder()
					tc.invoke(rec, httptest.NewRequest(tc.method, tc.target, nil))
					if rec.Code != http.StatusInternalServerError {
						t.Errorf("%s status = %d, want 500", tc.name, rec.Code)
					}
					if got := rec.Header().Get("Cache-Control"); got != "no-store" {
						t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: got, Want: "no-store"}))
					}
					if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
						t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "X-Content-Type-Options", Actual: got, Want: "nosniff"}))
					}
					if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
						t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Referrer-Policy", Actual: got, Want: "no-referrer"}))
					}
				})
			}
			// Verify RequireSession fails closed without invoking next or onUnauthenticated.
			t.Run("RequireSession", func(t *testing.T) {
				nextCalled := false
				fallbackCalled := false
				handler := rc.auth.RequireSession(
					http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						nextCalled = true
						w.WriteHeader(http.StatusOK)
					}),
					func(w http.ResponseWriter, _ *http.Request) {
						fallbackCalled = true
						w.WriteHeader(http.StatusUnauthorized)
					},
				)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
				if rec.Code != http.StatusInternalServerError {
					t.Errorf("RequireSession status = %d, want 500", rec.Code)
				}
				if nextCalled {
					t.Error("RequireSession invoked next on uninitialized authenticator")
				}
				if fallbackCalled {
					t.Error("RequireSession invoked onUnauthenticated on uninitialized authenticator")
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: got, Want: "no-store"}))
				}
			})
		})
	}
}

// TestRequireSessionNilNext verifies that RequireSession fails closed with 500
// Internal Server Error when next is a nil interface or a typed nil
// http.HandlerFunc, even for authenticated requests.
func TestRequireSessionNilNext(t *testing.T) {
	// Configure an authenticator with a known session secret.
	secret := strings.Repeat("s", 32)
	cfg := tsoidc.Config{
		IssuerURL:     "https://id.example.test",
		ClientID:      "tscommit-web",
		ClientSecret:  "secret",
		RedirectURL:   "https://web.example.test/id/callback",
		SessionSecret: secret,
		SessionTTL:    time.Hour,
	}
	// Construct the authenticator under test.
	auth, err := tsoidc.NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewAuthenticator", Err: err}))
	}
	// Mint a valid session cookie matching the authenticator's codec settings.
	codec, err := tsoidc.NewTestCookieCodec(secret, true, time.Hour)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodec", Err: err}))
	}
	sessionCookie, err := codec.EncodeSessionCookie("user-1")
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeSessionCookie", Err: err}))
	}
	// Prepare a typed nil http.HandlerFunc to verify interface-wrapped nil detection.
	var typedNilHandler http.HandlerFunc
	// Exercise both nil interface and typed nil http.HandlerFunc inputs.
	cases := []struct {
		name string       // The missing-handler scenario name.
		next http.Handler // The missing downstream handler passed to RequireSession.
	}{
		{name: "nil interface", next: nil},
		{name: "typed nil HandlerFunc", next: typedNilHandler},
	}
	// Verify every missing-handler variant fails closed with 500 and baseline security headers.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fallbackCalled := false
			handler := auth.RequireSession(tc.next, func(w http.ResponseWriter, _ *http.Request) {
				fallbackCalled = true
				w.WriteHeader(http.StatusUnauthorized)
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(sessionCookie)
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("RequireSession missing next status = %d, want 500", rec.Code)
			}
			if fallbackCalled {
				t.Error("RequireSession invoked onUnauthenticated for authenticated request with missing next")
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: got, Want: "no-store"}))
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "X-Content-Type-Options", Actual: got, Want: "nosniff"}))
			}
			if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "X-Frame-Options", Actual: got, Want: "DENY"}))
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Referrer-Policy", Actual: got, Want: "no-referrer"}))
			}
			if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cross-Origin-Resource-Policy", Actual: got, Want: "same-origin"}))
			}
			if got := rec.Header().Get("Strict-Transport-Security"); got != lpsrv.DefaultHSTS {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Strict-Transport-Security", Actual: got, Want: lpsrv.DefaultHSTS}))
			}
		})
	}
}
