// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

// config.go defines the OIDC client configuration struct, loads required
// environment variables, and validates issuer and redirect URLs along with
// session secret length requirements without exposing sensitive values in errors.

package tsoidc

// Import packages
import (
	"net/url" // Import the net/url package for parsing OIDC URLs.
	"os"      // Import the os package for optional environment settings.
	"strconv" // Import the strconv package for validating explicit ports and timeouts.
	"strings" // Import the strings package for checking URL components.
	"time"    // Import the time package for session and HTTP timeouts.

	"github.com/thorsphere/lpsrv" // Import the lpsrv package for required environment values.
	"github.com/thorsphere/tserr" // Import the tserr package for sanitized configuration errors.
)

// These constants define the environment variable names and configuration defaults.
const (
	issuerURLEnv          = "OIDC_ISSUER_URL"           // The OpenID Provider issuer identifier.
	clientIDEnv           = "OIDC_CLIENT_ID"            // The registered client identifier.
	clientSecretEnv       = "OIDC_CLIENT_SECRET"        // The confidential client credential.
	redirectURLEnv        = "OIDC_REDIRECT_URL"         // The registered callback URL.
	sessionSecretEnv      = "OIDC_SESSION_SECRET"       // The secret used to derive cookie keys.
	httpTimeoutEnv        = "OIDC_HTTP_TIMEOUT_SECONDS" // The optional total OIDC HTTP timeout budget in seconds.
	cookiePrefixEnv       = "OIDC_COOKIE_PREFIX"        // The optional prefix for login transaction and session cookie names.
	minSessionSecretBytes = 32                          // The minimum length of the session secret in bytes.
	defaultSessionTTL     = 8 * time.Hour               // The default lifetime of an authenticated session.
	defaultHTTPTimeout    = 30 * time.Second            // The default total timeout budget (including retries) for outbound OIDC HTTP calls.
	defaultCookiePrefix   = "tsoidc"                    // The default prefix for login transaction and session cookie names.
	maxCookiePrefixLen    = 32                          // The maximum length of a configured cookie name prefix.
	minHTTPTimeoutSeconds = 1                           // The minimum allowed timeout budget in seconds.
	maxHTTPTimeoutSeconds = 300                         // The maximum allowed timeout budget in seconds.
)

// Config holds the settings for one confidential OIDC client. Its zero value is not usable.
type Config struct {
	IssuerURL     string        // The exact issuer identifier advertised by the provider.
	ClientID      string        // The registered client identifier.
	ClientSecret  string        // The confidential client credential.
	RedirectURL   string        // The exact callback URL registered with the provider.
	SessionSecret string        // The secret material used to derive cookie protection keys.
	SessionTTL    time.Duration // The lifetime of an authenticated session.
	HTTPTimeout   time.Duration // The total timeout budget (including automatic retries) for outbound OIDC HTTP calls; zero uses defaultHTTPTimeout.
	CookiePrefix  string        // The prefix for login transaction and session cookie names; empty uses defaultCookiePrefix.
}

// ConfigFromEnv returns validated OIDC settings with an eight-hour session lifetime,
// a total HTTP timeout budget defaulting to 30 seconds unless OIDC_HTTP_TIMEOUT_SECONDS is set,
// and a cookie name prefix defaulting to "tsoidc" unless OIDC_COOKIE_PREFIX is set.
// On failure it returns a zero Config and an error that does not include environment values.
func ConfigFromEnv() (Config, error) {
	// Initialize defaults for environment-based configuration.
	cfg := Config{SessionTTL: defaultSessionTTL, HTTPTimeout: defaultHTTPTimeout, CookiePrefix: defaultCookiePrefix}
	// Associate each required environment variable with its destination field.
	fields := []struct {
		name string  // The environment variable name.
		dest *string // The configuration field to populate.
	}{
		{issuerURLEnv, &cfg.IssuerURL},
		{clientIDEnv, &cfg.ClientID},
		{clientSecretEnv, &cfg.ClientSecret},
		{redirectURLEnv, &cfg.RedirectURL},
		{sessionSecretEnv, &cfg.SessionSecret},
	}
	// Load all required environment values without trimming credentials or identifiers.
	for _, field := range fields {
		// Read the value and reject unset or whitespace-only settings.
		value, err := lpsrv.RequireEnv(field.name)
		// Stop at the first missing value.
		if err != nil {
			// Return only the variable name in the missing-setting diagnostic.
			return Config{}, err
		}
		// Preserve the configured value exactly.
		*field.dest = value
	}
	// Validate the issuer URL without changing its exact identifier.
	if err := validateURL(issuerURLEnv, cfg.IssuerURL); err != nil {
		// Reject invalid issuer URLs before returning configuration.
		return Config{}, err
	}
	// Validate the callback URL without changing its registered value.
	if err := validateURL(redirectURLEnv, cfg.RedirectURL); err != nil {
		// Reject invalid callback URLs before returning configuration.
		return Config{}, err
	}
	// Check the secret length in bytes rather than characters.
	if len(cfg.SessionSecret) < minSessionSecretBytes {
		// Report the minimum without exposing the supplied secret.
		return Config{}, tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: sessionSecretEnv, Detail: "must contain at least 32 bytes"})
	}
	// Parse the optional per-attempt OIDC HTTP timeout in seconds.
	if rawTimeout := strings.TrimSpace(os.Getenv(httpTimeoutEnv)); rawTimeout != "" {
		// Parse the configured timeout as a base-10 integer number of seconds.
		seconds, err := strconv.Atoi(rawTimeout)
		// Require a positive, bounded integer without echoing the raw value.
		if err != nil || seconds < minHTTPTimeoutSeconds || seconds > maxHTTPTimeoutSeconds {
			// Report the valid range without exposing the supplied value.
			return Config{}, tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: httpTimeoutEnv, Detail: "must be an integer between 1 and 300 seconds"})
		}
		// Convert the validated seconds into a duration.
		cfg.HTTPTimeout = time.Duration(seconds) * time.Second
	}
	// Read the optional cookie name prefix without modifying non-empty values.
	if rawPrefix := strings.TrimSpace(os.Getenv(cookiePrefixEnv)); rawPrefix != "" {
		// Validate the configured prefix as a safe cookie name component.
		if err := validateCookiePrefix(rawPrefix); err != nil {
			// Reject invalid cookie prefixes without exposing the supplied value.
			return Config{}, err
		}
		// Apply the validated cookie prefix.
		cfg.CookiePrefix = rawPrefix
	}
	// Return the complete validated settings.
	return cfg, nil
}

// validateCookiePrefix returns an error naming OIDC_COOKIE_PREFIX, but not prefix,
// if prefix is empty, exceeds maxCookiePrefixLen, starts with a reserved cookie
// prefix, or contains characters outside ASCII letters, digits, underscores, and hyphens.
func validateCookiePrefix(prefix string) error {
	// Reject empty or overlong cookie prefixes.
	if len(prefix) == 0 || len(prefix) > maxCookiePrefixLen {
		// Report the length constraint without exposing the supplied value.
		return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: cookiePrefixEnv, Detail: "must be between 1 and 32 ASCII characters"})
	}
	// Compare case-insensitively to prevent colliding with reserved browser prefixes.
	lower := strings.ToLower(prefix)
	// Reject leading __host- or __secure- because this package manages __Host- automatically.
	if strings.HasPrefix(lower, "__host-") || strings.HasPrefix(lower, "__secure-") {
		// Report the reserved prefix constraint without exposing the supplied value.
		return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: cookiePrefixEnv, Detail: "must not start with __Host- or __Secure-"})
	}
	// Restrict the prefix to safe RFC 6265 token characters.
	for i := 0; i < len(prefix); i++ {
		// Inspect each byte directly to require pure ASCII.
		b := prefix[i]
		// Allow ASCII letters, digits, underscores, and hyphens only.
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		// Reject any character outside the allowed set.
		if !isAlpha && !isDigit && b != '_' && b != '-' {
			// Report the character constraint without exposing the supplied value.
			return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: cookiePrefixEnv, Detail: "must contain only ASCII letters, digits, underscores, and hyphens"})
		}
	}
	// Indicate that the cookie prefix meets the configuration contract.
	return nil
}

// validateURL returns an error naming field, but not rawURL, if rawURL is not
// an absolute HTTPS URL or an HTTP URL on an explicit loopback host. Paths are allowed.
func validateURL(field, rawURL string) error {
	// Parse the URL without including parser diagnostics in returned errors.
	u, err := url.Parse(rawURL)
	// Reject relative or opaque URLs, credentials, and even empty query or fragment delimiters.
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.ContainsAny(rawURL, "# ") {
		// Describe the URL contract without revealing the supplied value.
		return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: field, Detail: "must be an absolute URL without spaces, credentials, query, or fragment"})
	}
	// Check any explicit port, including an empty one after a colon.
	if port := u.Port(); port != "" || strings.HasSuffix(u.Host, ":") {
		// Parse the port as a decimal TCP port number.
		n, err := strconv.Atoi(port)
		// Require the port to be in the valid TCP range.
		if err != nil || n < 1 || n > 65535 {
			// Report the port constraint without exposing the URL.
			return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: field, Detail: "must use a valid TCP port between 1 and 65535"})
		}
	}
	// Compare hostnames case-insensitively for the local development exception.
	host := strings.ToLower(u.Hostname())
	// Match the web upstream's explicit loopback hosts for cleartext HTTP.
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")) {
		// Reject any other transport without exposing the URL.
		return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: field, Detail: "must use HTTPS except for local loopback development"})
	}
	// Indicate that the URL meets the configuration contract.
	return nil
}
