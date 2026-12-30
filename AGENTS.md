# Engineering & AI Collaboration Guidelines

## Architecture and scope

`tsoidc` is a small, domain-agnostic OpenID Connect (OIDC) client package for
Go `net/http` services using Authorization Code Flow with PKCE (`S256`),
confidential client credentials, and stateless cookies. It is a reusable
toolkit package, not an application or framework.

| File | Responsibility |
| --- | --- |
| `config.go` | `Config` struct, `ConfigFromEnv`, and sanitized URL/timeout/secret validation. |
| `cookie.go` | Domain-separated HMAC-SHA256 key derivation, AES-256-GCM encrypted login transaction cookies, and HMAC-SHA256 signed session cookies. |
| `discovery.go` | Outbound HTTP client seam (`sendRequest`), bounded JSON fetching with retry backoff, and TTL-cached OpenID Provider discovery metadata validation. |
| `jwks.go` | JWKS fetching, parsing (RSA, ECDSA P-256/P-384/P-521, Ed25519), and TTL caching with rate-limited forced refreshes on unknown `kid`. |
| `jwt.go` | Compact JWS parsing, strict algorithm-to-key-type/curve binding (`RS*`, `PS*`, `ES*`, `EdDSA`), and OIDC ID token claim validation. |
| `handler.go` | `Authenticator`, `NewAuthenticator`, `HandleLogin`, `HandleCallback`, `HandleLogout`, and `RequireSession` middleware. |
| `export_test.go` | Test-only bridges and global seam setters (`SetSendRequest`, `SetDiscoveryNow`, `SetRetryWait`, `SetNow`, `SetRandRead`) for `tsoidc_test`. |

- Compose standard `http.Handler` and `http.HandlerFunc` values. Prefer the Go
  standard library and existing thorsphere packages (`lpsrv`, `tserr`,
  `tslog`); do not add third-party routers, OIDC SDKs, or frameworks.
- Keep domain logic, provider-specific SDKs, storage drivers, and
  application-specific environment variables in downstream services. Do not
  add local persistence or mutable cross-request global state (aside from
  package-level test seams).

## OIDC and security invariants

- **Discovery and outbound HTTP:** Fetch provider metadata, JWKS, and tokens
  with redirects disabled (`http.ErrUseLastResponse`), bounded response bodies
  (`maxResponseBytes`), and explicit context deadlines. Retry only transient
  transport errors and 5xx responses within `Config.HTTPTimeout`. Require an
  exact match between `OIDC_ISSUER_URL` and discovery `issuer`, and validate
  `authorization_endpoint`, `token_endpoint`, and `jwks_uri`.
- **URL transport rules:** Require absolute HTTPS URLs without spaces,
  credentials, query strings, or fragments, allowing cleartext HTTP only for
  explicit loopback hosts (`localhost`, `127.0.0.1`, `::1`).
- **Cookies and key separation:** Require a session secret of at least 32
  bytes. Derive separate 32-byte keys for login transaction cookies
  (AES-256-GCM with cookie-name AAD) and session cookies (HMAC-SHA256 bound to
  cookie name). Use `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` with
  the `__Host-` prefix on HTTPS deployments. Validate `OIDC_COOKIE_PREFIX`
  (1–32 ASCII letters, digits, `_`, or `-`; reject `__Host-` / `__Secure-`
  prefixes case-insensitively) and default to `tsoidc`.
- **PKCE, CSRF, and replay protection:** Always generate fresh random `state`,
  `nonce`, and PKCE `S256` verifier values per login. Always clear the
  transaction cookie on callback before processing. Compare `state` and
  `nonce` in constant time (`crypto/subtle`). Enforce HTTP method guards (`GET`
  only for `HandleLogin` / `HandleCallback`, `POST` only for `HandleLogout`;
  return `405 Method Not Allowed` with `Allow` otherwise). Enforce same-origin
  checks (`Sec-Fetch-Site` / `Origin`, allowing `Origin: null` only with
  `Sec-Fetch-Site: same-origin`, anchored to the configured redirect origin via
  `lpsrv.IsSameOriginRequest`) on `HandleLogout` and emit baseline security
  headers via `lpsrv.SetSecurityHeaders` (`Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`,
  and `Strict-Transport-Security`) on auth responses. Fail closed on nil
  receivers, missing dependencies, or missing `next` handlers (including typed
  nil `http.HandlerFunc` values via `lpsrv.IsMissingHandler`).
- **JWT and JWK verification:** Reject `alg: none`, empty `alg`, missing
  `kid`, and any `crit` header extensions (including `null`). Enforce minimum
  RSA modulus length (2048 bits), valid odd RSA exponents, curve membership
  for EC points, and strict binding between JWS `alg` and key type/curve (plus
  any JWK-declared `alg`). Validate `iss`, `sub`, `aud`, `azp` (when required
  or present), `nonce`, `exp`, `iat`, and optional `nbf` with bounded clock
  skew (`jwtClockSkew`).
- **Secret and error redaction:** Never include environment values, secrets,
  URLs, authorization codes, tokens, or raw response bodies in returned errors
  or `tslog` warnings.

## Quality and coding style

- **Errors:** Check every returned error and do not panic. Use the appropriate
  `tserr` constructor and wrap errors with context where appropriate.
- **Formatting and logging:** Format Go code with `gofmt`. Use `tslog` for
  structured JSON logging to stdout compatible with Google Cloud Logging.
- **File header:** Start every `.go` file with the thorsphere copyright notice
  and `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`. Follow the
  header in existing source files (such as [`config.go`](config.go)),
  including its reference to [`LICENSE.md`](LICENSE.md).
- **Imports:** Precede the import block with `// Import packages` and annotate
  every import inline, e.g. `"strings" // Import the strings package for string manipulation.`
- **Comments:** Doc comment on every declaration, functions (exported
  and unexported), types, and package-level vars/consts. Narrate defensive
  steps inline: `// If the token is blank, return an error.`,
  `// Return no error to indicate success.`
- **Atomic lines:** Comment every code line that carries behavior of its
  own (a call, assignment, branch, or return). Scaffolding lines (braces,
  bare closures) may go without; const-block members each carry their own
  trailing comment.
- **Structs:** Doc comment above every struct declaration, and a purpose
  comment appended to every field line, e.g.
  `ReadTimeout time.Duration // The maximum duration for reading the entire request body.`
- **Consts, vars, and types:** Doc comments open with a complete sentence
  naming the symbol. A type's doc comment states what each instance
  represents or provides; document the zero value's meaning when it is
  not obvious. Grouped consts or vars carry one doc comment for the
  group plus a short end-of-line comment per member; ungrouped
  declarations carry a full doc comment. Typed constants may lean on the
  type's doc comment instead of a group comment. Vars follow the const
  conventions.
- **Function doc comments:** Begin with the function name and state the
  contract, not the implementation: what the function returns, or — for
  functions called for side effects — what it does. Refer to named
  parameters and results directly by name, without backquotes. Name
  results in the signature only when the comment must distinguish
  multiple results; otherwise omit them. Use idiomatic openers:
  "returns" for value-plus-error functions, "reports whether" for
  booleans. A comment that merely restates the function name or narrates
  implementation steps does not satisfy this rule — narration belongs on
  the atomic lines inside the body.
- **Tests:** Add table-driven unit tests for every new feature or package
  function in the external test package `tsoidc_test`. Use `tserr.NilFailed`,
  `tserr.NilExpected`, and `tserr.Empty` as appropriate for error assertions;
  use `tserr.EqualStr` for string mismatches and `t.Errorf` for composite values.
  Bridge unexported functions and seams via `export_test.go`. Unit tests must
  not open real network sockets, depend on external binaries, or call remote
  services.
  Use the package-level test seams (`sendRequest`, `discoveryNow`, `retryWait`,
  `now`, `randRead`) through the `Set<Name>` helpers in `export_test.go` and
  register their restore functions with `t.Cleanup`. Tests that mutate a global
  seam or call `t.Setenv` must not use `t.Parallel()`.

## Validation

Use a Go toolchain that meets the minimum in [`go.mod`](go.mod). For Go changes,
run the relevant checks:

- Build: `go build ./...`
- Test and measure coverage against the >85% target: `go test -cover ./...`
- Vet: `go vet ./...`
- Format: `gofmt -l .` (must produce no output)

## Changes, commits, and review

- Preserve exported signatures and observable behavior by default. In reviews,
  recommend a breaking change only when the benefit justifies the migration
  cost. Label it clearly, explain why, and give consumers migration steps.
- Update affected definitions, tests, fixtures, Go documentation, and
  [`README.md`](README.md) together when behavior or public API changes.
- Commits in this repository follow strict Conventional Commits:
  `<type>(<scope>)[!]: <imperative description>` with a header ≤72 characters,
  a mandatory parenthesized scope, a description of at least 3 characters,
  a body wrapped at 72 characters explaining what changed and why, and a
  `BREAKING CHANGE:` footer when consumers must adapt.
- When a format or contract is defined in multiple places, update all of them
  in the same commit.
- AI-generated code requires human review, hardening, and an optimization pass
  before submission. This is the internal review process; external feedback
  and contributions are governed by [`CONTRIBUTING.md`](CONTRIBUTING.md).
