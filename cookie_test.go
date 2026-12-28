// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

package tsoidc_test

// Import packages
import (
	"bytes"    // Import the bytes package for deterministic nonce fills.
	"errors"   // Import the errors package for simulating RNG failures.
	"net/http" // Import the net/http package for request cookie testing.
	"strings"  // Import the strings package for secret construction and tampering.
	"testing"  // Import the testing package for unit tests.
	"time"     // Import the time package for deterministic expiration checks.

	"github.com/thorsphere/tserr"  // Import the tserr package for assertions.
	"github.com/thorsphere/tsoidc" // Import the tsoidc package under test.
)

// TestCookieCodecValidation verifies key separation, secret length checks, and TTL checks.
func TestCookieCodecValidation(t *testing.T) {
	// Reject secrets shorter than 32 bytes.
	if _, err := tsoidc.NewTestCookieCodec(strings.Repeat("a", 31), true, 8*time.Hour); err == nil {
		t.Fatal(tserr.NilFailed("NewTestCookieCodec short secret"))
	}
	// Reject non-positive session TTL.
	if _, err := tsoidc.NewTestCookieCodec(strings.Repeat("a", 32), true, 0); err == nil {
		t.Fatal(tserr.NilFailed("NewTestCookieCodec zero TTL"))
	}
	// Construct a valid codec and verify derived keys are distinct.
	codec, err := tsoidc.NewTestCookieCodec(strings.Repeat("k", 32), true, 8*time.Hour)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodec", Err: err}))
	}
	if !codec.KeysDistinct() {
		t.Error("derived transaction and session keys must be distinct")
	}
	// Reject invalid custom cookie prefix.
	if _, err := tsoidc.NewTestCookieCodecWithPrefix(strings.Repeat("k", 32), true, 8*time.Hour, "__Host-bad"); err == nil {
		t.Fatal(tserr.NilFailed("NewTestCookieCodecWithPrefix reserved prefix"))
	}
	// Verify custom prefix is applied to cookie names and isolates cookies across prefixes.
	prefixedA, err := tsoidc.NewTestCookieCodecWithPrefix(strings.Repeat("k", 32), true, 8*time.Hour, "app_a")
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodecWithPrefix app_a", Err: err}))
	}
	prefixedB, err := tsoidc.NewTestCookieCodecWithPrefix(strings.Repeat("k", 32), false, 8*time.Hour, "app_b")
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodecWithPrefix app_b", Err: err}))
	}
	txA, err := prefixedA.EncodeTxCookie(tsoidc.TestTxPayload{State: "s", Nonce: "n", CodeVerifier: "v"})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeTxCookie app_a", Err: err}))
	}
	if txA.Name != "__Host-app_a_tx" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "txA.Name", Actual: txA.Name, Want: "__Host-app_a_tx"}))
	}
	sessA, err := prefixedA.EncodeSessionCookie("user-1")
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeSessionCookie app_a", Err: err}))
	}
	if sessA.Name != "__Host-app_a_session" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "sessA.Name", Actual: sessA.Name, Want: "__Host-app_a_session"}))
	}
	txB, err := prefixedB.EncodeTxCookie(tsoidc.TestTxPayload{State: "s", Nonce: "n", CodeVerifier: "v"})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeTxCookie app_b", Err: err}))
	}
	if txB.Name != "app_b_tx" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "txB.Name", Actual: txB.Name, Want: "app_b_tx"}))
	}
	sessB, err := prefixedB.EncodeSessionCookie("user-1")
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeSessionCookie app_b", Err: err}))
	}
	if sessB.Name != "app_b_session" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "sessB.Name", Actual: sessB.Name, Want: "app_b_session"}))
	}
	// Confirm a session cookie minted for app_a is rejected under app_b even with the same secret.
	crossReq, _ := http.NewRequest(http.MethodGet, "/", nil)
	crossReq.AddCookie(&http.Cookie{Name: "app_b_session", Value: sessA.Value})
	if _, err := prefixedB.DecodeSessionCookie(crossReq); err == nil {
		t.Fatal(tserr.NilFailed("DecodeSessionCookie cross-prefix"))
	}
}

// TestTxCookie verifies AES-256-GCM encryption, attributes, clearing, tampering,
// RNG failure, and expiry for both HTTPS and loopback HTTP.
func TestTxCookie(t *testing.T) {
	secret := strings.Repeat("s", 32)
	current := time.Unix(1700000000, 0)
	t.Cleanup(tsoidc.SetNow(func() time.Time { return current }))
	t.Cleanup(tsoidc.SetRandRead(func(b []byte) (int, error) {
		copy(b, bytes.Repeat([]byte{0x42}, len(b)))
		return len(b), nil
	}))
	cases := []struct {
		name     string // The scenario name.
		secure   bool   // Whether HTTPS attributes should be used.
		wantName string // The expected cookie name.
	}{
		{name: "HTTPS uses __Host- prefix", secure: true, wantName: "__Host-tsoidc_tx"},
		{name: "loopback HTTP omits __Host- prefix", secure: false, wantName: "tsoidc_tx"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			codec, err := tsoidc.NewTestCookieCodec(secret, tc.secure, 8*time.Hour)
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodec", Err: err}))
			}
			in := tsoidc.TestTxPayload{
				State:        "state-abc",
				Nonce:        "nonce-xyz",
				CodeVerifier: "verifier-secret-value",
			}
			cookie, err := codec.EncodeTxCookie(in)
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeTxCookie", Err: err}))
			}
			if cookie.Name != tc.wantName {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "cookie.Name", Actual: cookie.Name, Want: tc.wantName}))
			}
			if !cookie.HttpOnly || cookie.Secure != tc.secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
				t.Errorf("unexpected tx cookie attributes: HttpOnly=%v Secure=%v SameSite=%v Path=%q", cookie.HttpOnly, cookie.Secure, cookie.SameSite, cookie.Path)
			}
			if cookie.MaxAge != 600 {
				t.Errorf("cookie.MaxAge = %d, want 600", cookie.MaxAge)
			}
			// Verify the PKCE verifier is encrypted and not present in cleartext.
			if strings.Contains(cookie.Value, in.CodeVerifier) {
				t.Error("transaction cookie leaked PKCE code_verifier in cleartext")
			}
			// Decode the cookie from a synthetic request.
			req, _ := http.NewRequest(http.MethodGet, "/id/callback", nil)
			req.AddCookie(cookie)
			got, err := codec.DecodeTxCookie(req)
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "DecodeTxCookie", Err: err}))
			}
			if got.State != in.State || got.Nonce != in.Nonce || got.CodeVerifier != in.CodeVerifier {
				t.Errorf("decoded tx payload mismatch")
			}
			// Tamper with the cookie value and confirm rejection.
			tamperedReq, _ := http.NewRequest(http.MethodGet, "/id/callback", nil)
			tampered := *cookie
			tampered.Value = cookie.Value[:len(cookie.Value)-1] + "X"
			if tampered.Value == cookie.Value {
				tampered.Value = cookie.Value[:len(cookie.Value)-1] + "Y"
			}
			tamperedReq.AddCookie(&tampered)
			if _, err := codec.DecodeTxCookie(tamperedReq); err == nil {
				t.Fatal(tserr.NilFailed("DecodeTxCookie tampered"))
			}
			// Confirm cross-mode (HTTPS vs HTTP name AAD) rejection.
			otherCodec, _ := tsoidc.NewTestCookieCodec(secret, !tc.secure, 8*time.Hour)
			if _, err := otherCodec.DecodeTxCookie(req); err == nil {
				t.Fatal(tserr.NilFailed("DecodeTxCookie wrong mode"))
			}
			// Verify clear cookie expires the transaction cookie.
			cleared := codec.ClearTxCookie()
			if cleared.Name != tc.wantName || cleared.MaxAge != -1 || cleared.Value != "" {
				t.Errorf("unexpected cleared tx cookie: %+v", cleared)
			}
		})
	}
	// Verify incomplete payload, RNG failure, missing cookie, and expiration.
	codec, err := tsoidc.NewTestCookieCodec(secret, true, 8*time.Hour)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodec", Err: err}))
	}
	if _, err := codec.EncodeTxCookie(tsoidc.TestTxPayload{}); err == nil {
		t.Fatal(tserr.NilFailed("EncodeTxCookie empty payload"))
	}
	cookie, err := codec.EncodeTxCookie(tsoidc.TestTxPayload{State: "s", Nonce: "n", CodeVerifier: "v"})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeTxCookie", Err: err}))
	}
	emptyReq, _ := http.NewRequest(http.MethodGet, "/id/callback", nil)
	if _, err := codec.DecodeTxCookie(emptyReq); err == nil {
		t.Fatal(tserr.NilFailed("DecodeTxCookie missing cookie"))
	}
	current = current.Add(11 * time.Minute)
	expReq, _ := http.NewRequest(http.MethodGet, "/id/callback", nil)
	expReq.AddCookie(cookie)
	if _, err := codec.DecodeTxCookie(expReq); err == nil {
		t.Fatal(tserr.NilFailed("DecodeTxCookie expired"))
	}
	// Simulate RNG failure.
	t.Cleanup(tsoidc.SetRandRead(func(_ []byte) (int, error) {
		return 0, errors.New("rng unavailable")
	}))
	if _, err := codec.EncodeTxCookie(tsoidc.TestTxPayload{State: "s", Nonce: "n", CodeVerifier: "v"}); err == nil {
		t.Fatal(tserr.NilFailed("EncodeTxCookie RNG error"))
	}
}

// TestSessionCookie verifies HMAC-SHA256 signing, attributes, tampering, wrong
// key rejection, expiry, and clearing for both HTTPS and loopback HTTP.
func TestSessionCookie(t *testing.T) {
	secret := strings.Repeat("m", 32)
	current := time.Unix(1700000000, 0)
	t.Cleanup(tsoidc.SetNow(func() time.Time { return current }))
	cases := []struct {
		name     string // The scenario name.
		secure   bool   // Whether HTTPS attributes should be used.
		wantName string // The expected cookie name.
	}{
		{name: "HTTPS uses __Host- prefix", secure: true, wantName: "__Host-tsoidc_session"},
		{name: "loopback HTTP omits __Host- prefix", secure: false, wantName: "tsoidc_session"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			codec, err := tsoidc.NewTestCookieCodec(secret, tc.secure, 8*time.Hour)
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodec", Err: err}))
			}
			cookie, err := codec.EncodeSessionCookie("user-42")
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeSessionCookie", Err: err}))
			}
			if cookie.Name != tc.wantName {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "cookie.Name", Actual: cookie.Name, Want: tc.wantName}))
			}
			if !cookie.HttpOnly || cookie.Secure != tc.secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
				t.Errorf("unexpected session cookie attributes: HttpOnly=%v Secure=%v SameSite=%v Path=%q", cookie.HttpOnly, cookie.Secure, cookie.SameSite, cookie.Path)
			}
			if cookie.MaxAge != int((8*time.Hour)/time.Second) {
				t.Errorf("cookie.MaxAge = %d, want %d", cookie.MaxAge, int((8*time.Hour)/time.Second))
			}
			req, _ := http.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(cookie)
			sub, err := codec.DecodeSessionCookie(req)
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "DecodeSessionCookie", Err: err}))
			}
			if sub != "user-42" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "sub", Actual: sub, Want: "user-42"}))
			}
			// Tamper with payload and confirm HMAC verification rejects it.
			parts := strings.Split(cookie.Value, ".")
			tamperedReq, _ := http.NewRequest(http.MethodGet, "/", nil)
			tampered := *cookie
			tampered.Value = parts[0] + "x." + parts[1]
			tamperedReq.AddCookie(&tampered)
			if _, err := codec.DecodeSessionCookie(tamperedReq); err == nil {
				t.Fatal(tserr.NilFailed("DecodeSessionCookie tampered"))
			}
			// Verify wrong secret fails verification.
			otherCodec, _ := tsoidc.NewTestCookieCodec(strings.Repeat("z", 32), tc.secure, 8*time.Hour)
			if _, err := otherCodec.DecodeSessionCookie(req); err == nil {
				t.Fatal(tserr.NilFailed("DecodeSessionCookie wrong secret"))
			}
			// Verify clear cookie expires the session cookie.
			cleared := codec.ClearSessionCookie()
			if cleared.Name != tc.wantName || cleared.MaxAge != -1 || cleared.Value != "" {
				t.Errorf("unexpected cleared session cookie: %+v", cleared)
			}
		})
	}
	// Verify empty subject, missing cookie, malformed format, and expiration.
	codec, err := tsoidc.NewTestCookieCodec(secret, true, 8*time.Hour)
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewTestCookieCodec", Err: err}))
	}
	if _, err := codec.EncodeSessionCookie(""); err == nil {
		t.Fatal(tserr.NilFailed("EncodeSessionCookie empty subject"))
	}
	cookie, err := codec.EncodeSessionCookie("user-42")
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "EncodeSessionCookie", Err: err}))
	}
	emptyReq, _ := http.NewRequest(http.MethodGet, "/", nil)
	if _, err := codec.DecodeSessionCookie(emptyReq); err == nil {
		t.Fatal(tserr.NilFailed("DecodeSessionCookie missing cookie"))
	}
	badFormatReq, _ := http.NewRequest(http.MethodGet, "/", nil)
	badFormatReq.AddCookie(&http.Cookie{Name: "__Host-tsoidc_session", Value: "a.b.c"})
	if _, err := codec.DecodeSessionCookie(badFormatReq); err == nil {
		t.Fatal(tserr.NilFailed("DecodeSessionCookie malformed"))
	}
	current = current.Add(8*time.Hour + time.Second)
	expReq, _ := http.NewRequest(http.MethodGet, "/", nil)
	expReq.AddCookie(cookie)
	if _, err := codec.DecodeSessionCookie(expReq); err == nil {
		t.Fatal(tserr.NilFailed("DecodeSessionCookie expired"))
	}
}
