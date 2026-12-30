# tsoidc

[![PkgGoDev](https://pkg.go.dev/badge/mod/github.com/thorsphere/tsoidc)](https://pkg.go.dev/mod/github.com/thorsphere/tsoidc)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/thorsphere/tsoidc)
![GitHub release (latest by date)](https://img.shields.io/github/v/release/thorsphere/tsoidc)
![GitHub Top Language](https://img.shields.io/github/languages/top/thorsphere/tsoidc)
[![CodeFactor](https://www.codefactor.io/repository/github/thorsphere/tsoidc/badge)](https://www.codefactor.io/repository/github/thorsphere/tsoidc)
![OSS Lifecycle](https://img.shields.io/osslifecycle/thorsphere/tsoidc)

---

`tsoidc` is a small, domain-agnostic OpenID Connect (OIDC) client package for
Go `net/http` services using Authorization Code Flow with PKCE (`S256`),
confidential client credentials, and stateless cookies.

---

## Features

- **Standard `net/http` integration:** Exposes `http.HandlerFunc` endpoints
  (`HandleLogin`, `HandleCallback`, `HandleLogout`) and `http.Handler`
  middleware (`RequireSession`) with no third-party routers or OIDC SDKs.
- **Authorization Code Flow with PKCE (`S256`):** Generates fresh random
  `state`, `nonce`, and code verifier values per login, exchanges codes via
  `client_secret_post`, and compares `state` and `nonce` in constant time.
- **Stateless, domain-separated cookies:** Derives separate 32-byte keys from
  `OIDC_SESSION_SECRET` using HMAC-SHA256 domain separation:
  - Login transaction cookies are encrypted with AES-256-GCM (cookie-name AAD,
    10-minute TTL) and cleared on callback before processing.
  - Session cookies store only `sub` and `exp`, signed with HMAC-SHA256 bound
    to the cookie name.
  - All cookies set `HttpOnly`, `SameSite=Lax`, and `Path=/`. Over HTTPS,
    `Secure` and the `__Host-` prefix are enabled automatically.
- **Strict discovery, JWKS, and outbound HTTP hardening:** Fetches metadata,
  JWKS, and tokens with redirects disabled, bounded response bodies (1 MiB),
  explicit timeouts, and retry backoff for transient discovery/JWKS errors.
  Caches discovery and JWKS documents in memory for 1 hour with rate-limited
  (30s) forced JWKS refreshes on unknown `kid`.
- **Strict JWS and ID token verification:** Supports `RS256`/`RS384`/`RS512`
  (RSA ≥2048 bits), `PS256`/`PS384`/`PS512`, `ES256`/`ES384`/`ES512`
  (P-256/P-384/P-521 with curve membership checks), and `EdDSA` (Ed25519).
  Rejects `alg: none`, empty `alg`, missing `kid`, and `crit` headers; binds
  `alg` strictly to key type/curve and any JWK-declared `alg`; validates
  `iss`, `sub`, `aud`, `azp` (when required or present), `nonce`, `exp`, `iat`,
  and optional `nbf` with a 60-second clock skew window.
- **CSRF, method, and header protections:** Enforces `GET` on login/callback
  and `POST` on logout (`405 Method Not Allowed` with `Allow` otherwise),
  requires same-origin metadata on logout (rejecting duplicate or mismatched
  `Origin`/`Sec-Fetch-Site` headers), emits baseline security headers via
  `lpsrv.SetSecurityHeaders` (`Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`,
  and `Strict-Transport-Security: max-age=63072000; includeSubDomains`) on auth
  responses, and fails closed on nil receivers, missing dependencies, or nil
  `next` handlers (including typed nil `http.HandlerFunc` values).
- **Redacted errors and logging:** Omits environment values, secrets, URLs,
  authorization codes, tokens, and raw response bodies from returned errors and
  `tslog` warnings.

---

## Getting started

### Requirements

- Go meeting the minimum version in [`go.mod`](go.mod) (`go 1.27.5`).
- A confidential OIDC client registered with your OpenID Provider.

### Install

```sh
go get github.com/thorsphere/tsoidc
```

### Usage

```go
package main

import (
	"log"
	"net/http"

	"github.com/thorsphere/tsoidc"
)

func main() {
	cfg, err := tsoidc.ConfigFromEnv()
	if err != nil {
		log.Fatal(err)
	}

	auth, err := tsoidc.NewAuthenticator(cfg)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", auth.HandleLogin)
	mux.HandleFunc("GET /auth/callback", auth.HandleCallback)
	mux.HandleFunc("POST /auth/logout", auth.HandleLogout)

	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("authenticated"))
	})
	mux.Handle("/", auth.RequireSession(protected, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/auth/login", http.StatusFound)
	}))

	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

Pass `nil` as `onUnauthenticated` to `RequireSession` to respond with
`401 Unauthorized` instead of redirecting.

---

## Configuration

`ConfigFromEnv` loads and validates the following environment variables (without
echoing sensitive values in errors):

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OIDC_ISSUER_URL` | Yes | — | Exact OpenID Provider issuer identifier. Must match discovery `issuer`. |
| `OIDC_CLIENT_ID` | Yes | — | Registered OIDC client identifier. |
| `OIDC_CLIENT_SECRET` | Yes | — | Confidential client credential. |
| `OIDC_REDIRECT_URL` | Yes | — | Registered callback URL. Determines HTTPS/`__Host-` cookie mode and same-origin logout checks. |
| `OIDC_SESSION_SECRET` | Yes | — | Secret material used to derive cookie keys (at least 32 bytes). |
| `OIDC_HTTP_TIMEOUT_SECONDS` | No | `30` | Timeout budget in seconds (1–300) for outbound OIDC HTTP calls (including retries for discovery/JWKS). |
| `OIDC_COOKIE_PREFIX` | No | `tsoidc` | Prefix for transaction and session cookie names (1–32 ASCII letters, digits, `_`, or `-`; must not start with `__Host-` or `__Secure-`). Produces `__Host-<prefix>_tx` / `__Host-<prefix>_session` on HTTPS and `<prefix>_tx` / `<prefix>_session` on loopback HTTP. |

**URL rules:** `OIDC_ISSUER_URL`, `OIDC_REDIRECT_URL`, and discovered
`authorization_endpoint`, `token_endpoint`, and `jwks_uri` values must be
absolute HTTPS URLs without spaces, credentials, query strings, or fragments.
Cleartext HTTP is permitted only for explicit loopback hosts (`localhost`,
`127.0.0.1`, `::1`).

Set distinct `OIDC_COOKIE_PREFIX` values when multiple services share a
hostname (for example, path-routed apps or concurrent `localhost` ports).
Changing `OIDC_COOKIE_PREFIX` invalidates existing cookies.

`Config.SessionTTL` defaults to `8 * time.Hour` and can be adjusted in code on
the `Config` struct before calling `NewAuthenticator`.

---

## Handlers

- `HandleLogin` — accepts `GET` only; starts the Authorization Code Flow with
  PKCE (`S256`), sets the encrypted transaction cookie, and redirects (`302
  Found`) to the provider's `authorization_endpoint`.
- `HandleCallback` — accepts `GET` only; clears the transaction cookie,
  verifies `state` in constant time, exchanges the authorization code, verifies
  the ID token, sets the signed session cookie, and redirects (`303 See Other`)
  to `/`.
- `HandleLogout` — accepts `POST` only; enforces same-origin checks
  (`Sec-Fetch-Site` / `Origin`, allowing `Origin: null` only with
  `Sec-Fetch-Site: same-origin`), clears the session cookie, and responds with
  `204 No Content`.
- `RequireSession` — wraps an `http.Handler` so requests must carry a valid,
  unexpired session cookie. Invokes `onUnauthenticated` when unauthenticated,
  or responds with `401 Unauthorized` if it is `nil`. Returns `500 Internal
  Server Error` if the receiver or `next` (including a typed nil
  `http.HandlerFunc`) is `nil`.

Unsupported methods on `HandleLogin`, `HandleCallback`, and `HandleLogout`
receive `405 Method Not Allowed` with an `Allow` header, so mounting these
handlers without method-qualified routes cannot expose login or logout side
effects to the wrong verb.

---

## API reference

- **`type Config struct`** — Holds OIDC client settings (`IssuerURL`,
  `ClientID`, `ClientSecret`, `RedirectURL`, `SessionSecret`, `SessionTTL`,
  `HTTPTimeout`, `CookiePrefix`). Its zero value is not usable.
- **`func ConfigFromEnv() (Config, error)`** — Loads and validates `Config` from
  the environment with default `SessionTTL` (8h), `HTTPTimeout` (30s), and
  `CookiePrefix` (`tsoidc`).
- **`type Authenticator struct`** — Coordinates OIDC login, callback, logout,
  and session validation with internal discovery and JWKS TTL caches.
- **`func NewAuthenticator(cfg Config) (*Authenticator, error)`** — Validates
  `cfg` and returns an initialized `Authenticator`.
- **`func (a *Authenticator) HandleLogin(w http.ResponseWriter, r *http.Request)`**
- **`func (a *Authenticator) HandleCallback(w http.ResponseWriter, r *http.Request)`**
- **`func (a *Authenticator) HandleLogout(w http.ResponseWriter, r *http.Request)`**
- **`func (a *Authenticator) RequireSession(next http.Handler, onUnauthenticated http.HandlerFunc) http.Handler`**

See the [Go Package Documentation](https://pkg.go.dev/github.com/thorsphere/tsoidc)
for full signatures and doc comments.

---

## Known limitations

- **Minimal claims & no subject accessor:** Requests only `scope=openid`, stores
  only `sub` and `exp` in the session cookie, and `RequireSession` does not
  attach the authenticated `sub` to the request context.
- **Fixed callback redirect:** `HandleCallback` always redirects to `/` after a
  successful login rather than restoring the original requested URL.
- **Stateless sessions only:** There is no server-side session store, token
  revocation, back-channel/front-channel logout, RP-initiated provider logout,
  or refresh-token flow. Users must re-authenticate after `SessionTTL`.
- **Single token-exchange attempt:** Discovery and JWKS fetches retry transient
  transport and 5xx errors within `HTTPTimeout`, whereas the authorization code
  exchange makes a single attempt bounded by `HTTPTimeout`.
- **Client authentication method:** Supports `client_secret_post` only (no
  `client_secret_basic` or `private_key_jwt`).
- **Signing algorithms & headers:** Symmetric algorithms (`HS*`), `alg: none`,
  tokens missing `kid`, and any `crit` header extensions are rejected.
- **No env var for `SessionTTL`:** `SessionTTL` defaults to 8 hours and must be
  changed on the `Config` struct in code.
- **Key rotation:** Rotating `OIDC_SESSION_SECRET` or `OIDC_COOKIE_PREFIX`
  immediately invalidates all existing transaction and session cookies.

---

## Documentation & Resources

- [Go Package Documentation](https://pkg.go.dev/github.com/thorsphere/tsoidc): Complete API reference
- [Open Source Insights](https://deps.dev/go/github.com%2Fthorsphere%2Ftsoidc): Dependency analysis

---

## Contributing and security

- Read the [contribution policy](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md) before contributing.
- Follow the [security policy](SECURITY.md) to report vulnerabilities privately.

---

## ⚖️ License & Commercial Usage

Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)

This project is publicly available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md) (`PolyForm-Noncommercial-1.0.0`). That license permits noncommercial purposes and certain uses by qualifying organizations. If your intended use is not permitted by the public license, contact thorsphere for a separate license.

### 💼 Commercial Licensing & Inquiries

To purchase a commercial license or discuss custom terms, please reach out directly:

- 📩 **Contact:** business at thorsphere dot com
- 💬 **Response Time:** Usually within a couple of business days.

*Please include your company name and a brief overview of your use case so I can provide the right licensing details.*
