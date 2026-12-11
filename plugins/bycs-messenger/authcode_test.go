package bycsmessenger

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPKCEChallengeRFC7636(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := pkceChallenge(verifier); got != want {
		t.Fatalf("challenge=%q, want %q", got, want)
	}
}

func TestParseAuthCodeRedirect(t *testing.T) {
	code, state, oauthErr, desc, err := parseAuthCodeRedirect(
		"http://127.0.0.1:53682/callback?code=abc&state=xyz", "")
	if err != nil || code != "abc" || state != "xyz" || oauthErr != "" || desc != "" {
		t.Fatalf("unexpected: code=%q state=%q err=%q desc=%q err=%v", code, state, oauthErr, desc, err)
	}
	code, state, oauthErr, desc, err = parseAuthCodeRedirect(
		"http://127.0.0.1:53682/callback?error=access_denied&error_description=nope", "")
	if err != nil || code != "" || oauthErr != "access_denied" || desc != "nope" {
		t.Fatalf("unexpected error redirect: code=%q oauthErr=%q desc=%q err=%v", code, oauthErr, desc, err)
	}
	code, state, _, _, err = parseAuthCodeRedirect("abc", "state-1")
	if err != nil || code != "abc" || state != "state-1" {
		t.Fatalf("unexpected code-only: code=%q state=%q err=%v", code, state, err)
	}
	if _, _, _, _, err := parseAuthCodeRedirect("http://127.0.0.1/callback?state=x", ""); err == nil {
		t.Fatal("redirect without code should fail")
	}
}

func TestAuthBrowserReturnsExistingSession(t *testing.T) {
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	p := New(nil)
	if _, err := p.updateSession(context.Background(), "42", func(s *storedSession) error {
		s.UserID = "@u:messenger.bycs.de"
		s.DeviceID = "SCDEV"
		s.AccessToken = "at"
		s.RefreshToken = "rt"
		s.ExpiresAt = time.Now().Add(time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	out, err := p.authBrowser(tenantCtx("42"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := out.(map[string]any); !ok || m["authenticated"] != true {
		t.Fatalf("unexpected: %v", out)
	}
}

func TestAuthBrowserStartsPKCELogin(t *testing.T) {
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                        base + "/",
				"authorization_endpoint":        base + "/authorize",
				"token_endpoint":                base + "/oauth2/token",
				"registration_endpoint":         base + "/oauth2/registration",
				"device_authorization_endpoint": base + "/oauth2/device",
			})
		case "/oauth2/registration":
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "cid-authcode"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	base = srv.URL
	t.Setenv("MAS_BASE_URL", base)
	p := New(srv.Client())
	out, err := p.authBrowser(tenantCtx("42"), map[string]string{"redirect_uri": "http://127.0.0.1:53682/callback"})
	if err != nil {
		t.Fatal(err)
	}
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("unexpected type: %T", out)
	}
	authURL, _ := m["authorization_url"].(string)
	if !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "client_id=cid-authcode") {
		t.Fatalf("authorization_url unvollständig: %s", authURL)
	}
	s, err := p.readSession("42")
	if err != nil {
		t.Fatal(err)
	}
	if s.Pending == nil || s.Pending.Mode != "authcode" || s.Pending.CodeVerifier == "" || s.Pending.State == "" {
		t.Fatalf("pending authcode fehlt: %+v", s.Pending)
	}
	if s.ClientID != "cid-authcode" {
		t.Fatalf("client_id=%q", s.ClientID)
	}
}
