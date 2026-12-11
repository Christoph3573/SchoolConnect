package bycsmessenger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"schoolconnect/internal/core/tenant"
)

// fakeMAS rotiert Refresh-Tokens wie MAS und widerruft bei Reuse eines schon
// rotierten Tokens die komplette Grant-Familie (invalid_grant).
type fakeMAS struct {
	mu       sync.Mutex
	current  string
	used     map[string]bool
	revoked  bool
	refresh  int
	reuseHit int
	delay    time.Duration
}

func (m *fakeMAS) handler(base *string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                        *base + "/",
				"token_endpoint":                *base + "/oauth2/token",
				"device_authorization_endpoint": *base + "/oauth2/device",
				"registration_endpoint":         *base + "/oauth2/registration",
			})
		case "/oauth2/token":
			_ = r.ParseForm()
			time.Sleep(m.delay) // Fenster für Races vergrößern
			m.mu.Lock()
			defer m.mu.Unlock()
			rt := r.Form.Get("refresh_token")
			if m.revoked || rt != m.current {
				if m.used[rt] {
					m.reuseHit++
					m.revoked = true
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"The provided access grant is invalid, expired, or revoked"}`))
				return
			}
			m.used[rt] = true
			m.refresh++
			m.current = fmt.Sprintf("rt-%d", m.refresh)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  fmt.Sprintf("at-%d", m.refresh),
				"refresh_token": m.current,
				"expires_in":    180,
				"token_type":    "Bearer",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func setupExpiredSession(t *testing.T, mas *fakeMAS) (string, func() *Plugin) {
	t.Helper()
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	var base string
	srv := httptest.NewServer(mas.handler(&base))
	t.Cleanup(srv.Close)
	base = srv.URL
	p := New(srv.Client())
	if _, err := p.updateSession(context.Background(), "42", func(s *storedSession) error {
		s.MasBase = base
		s.ClientID = "cid"
		s.UserID = "@u:messenger.bycs.de"
		s.DeviceID = "SCDEV"
		s.AccessToken = "at-0"
		s.RefreshToken = "rt-0"
		s.ExpiresAt = time.Now().Add(-time.Minute) // abgelaufen → Refresh nötig
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Jeder Aufruf simuliert einen eigenen Prozess: eigene Plugin-Instanz,
	// eigener tokenManager, gleiche Dateien.
	return base, func() *Plugin { return New(srv.Client()) }
}

func TestConcurrentRefreshUsesRefreshTokenOnce(t *testing.T) {
	mas := &fakeMAS{current: "rt-0", used: map[string]bool{}, delay: 50 * time.Millisecond}
	_, newProcess := setupExpiredSession(t, mas)

	const n = 6
	var wg sync.WaitGroup
	toks := make([]string, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := newProcess()
			s, _ := p.readSession("42")
			tm := &tokenManager{p: p, tenant: "42", access: s.AccessToken, expiry: s.ExpiresAt}
			toks[i], errs[i] = tm.Token(context.Background(), "")
		}()
	}
	wg.Wait()

	for i := range n {
		if errs[i] != nil {
			t.Fatalf("prozess %d: %v", i, errs[i])
		}
		if toks[i] != "at-1" {
			t.Fatalf("prozess %d: token %q, erwartet at-1", i, toks[i])
		}
	}
	if mas.refresh != 1 || mas.reuseHit != 0 || mas.revoked {
		t.Fatalf("refreshes=%d reuse=%d revoked=%v (erwartet 1/0/false)", mas.refresh, mas.reuseHit, mas.revoked)
	}
	s, _ := New(nil).readSession("42")
	if s.AccessToken != "at-1" || s.RefreshToken != "rt-1" {
		t.Fatalf("session.json nicht aktualisiert: %+v", s)
	}
}

func TestRevokedGrantClearsSession(t *testing.T) {
	mas := &fakeMAS{current: "rt-other", used: map[string]bool{"rt-0": true}}
	_, newProcess := setupExpiredSession(t, mas)

	p := newProcess()
	tm := &tokenManager{p: p, tenant: "42", access: "at-0", expiry: time.Now().Add(-time.Minute)}
	_, err := tm.Token(context.Background(), "")
	if !errors.Is(err, errSessionRevoked) || !isAuthFailure(err) {
		t.Fatalf("erwartet errSessionRevoked, bekommen %v", err)
	}
	s, _ := p.readSession("42")
	if s.AccessToken != "" || s.RefreshToken != "" {
		t.Fatalf("tokens nicht verworfen: %+v", s)
	}
	if out, _ := p.status(tenantCtx("42"), nil); out.(map[string]any)["authenticated"] != false {
		t.Fatalf("status meldet weiter authenticated: %v", out)
	}
}

func TestAuthTransportRetriesOnceOn401(t *testing.T) {
	mas := &fakeMAS{current: "rt-0", used: map[string]bool{}}
	_, newProcess := setupExpiredSession(t, mas)
	p := newProcess()
	// Gültig aussehender, aber serverseitig abgelehnter Token.
	tm := &tokenManager{p: p, tenant: "42", access: "at-stale", expiry: time.Now().Add(time.Hour)}
	if _, err := p.updateSession(context.Background(), "42", func(s *storedSession) error {
		s.AccessToken, s.ExpiresAt = "at-stale", time.Now().Add(time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var seen []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer at-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer hs.Close()
	c := &http.Client{Transport: &authTransport{base: http.DefaultTransport, tm: tm}}
	req, _ := http.NewRequest(http.MethodGet, hs.URL+"/_matrix/client/v3/account/whoami", nil)
	req.Header.Set("Authorization", "Bearer egal")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || len(seen) != 2 || seen[0] != "Bearer at-stale" || mas.refresh != 1 {
		t.Fatalf("status=%d seen=%v refreshes=%d", resp.StatusCode, seen, mas.refresh)
	}
}

func tenantCtx(t string) context.Context { return tenant.WithTenant(context.Background(), t) }

func TestAuthReusesPendingDeviceLogin(t *testing.T) {
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	p := New(nil)
	pending := &pendingAuth{
		DeviceCode:              "dc",
		UserCode:                "ABCD-EFGH",
		VerificationURI:         "https://mas.example/device",
		VerificationURIComplete: "https://mas.example/link?code=dc",
		ExpiresAt:               time.Now().Add(5 * time.Minute),
		Interval:                5,
	}
	if _, err := p.updateSession(context.Background(), "42", func(s *storedSession) error {
		s.Pending = pending
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	out, err := p.auth(tenantCtx("42"), nil)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("unerwartete Antwort: %T", out)
	}
	if m["user_code"] != "ABCD-EFGH" || m["verification_uri_complete"] != "https://mas.example/link?code=dc" {
		t.Fatalf("pending login wurde nicht wiederverwendet: %v", m)
	}
}

func TestLoginPendingErrorContainsLink(t *testing.T) {
	err := loginPendingError(map[string]any{
		"verification_uri_complete": "https://mas.example/link?code=dc",
		"user_code":                 "ABCD-EFGH",
	})
	if !isUnauthorized(err) || !strings.Contains(err.Error(), "https://mas.example/link?code=dc") {
		t.Fatalf("unerwarteter Fehler: %v", err)
	}
}
