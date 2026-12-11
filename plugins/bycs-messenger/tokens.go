package bycsmessenger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	coreerrors "schoolconnect/internal/core/errors"
)

// Token-Lebenszyklus mit MAS:
//
// MAS gibt Access-Tokens mit ~3 min TTL aus und rotiert den Refresh-Token bei
// jedem Refresh. Wird ein schon rotierter Refresh-Token erneut benutzt, wertet
// MAS das als Reuse und widerruft die ganze Grant-Familie (invalid_grant).
// Jeder CLI-Aufruf ist ein eigener Prozess, parallel kann ein MCP-/REST-Server
// laufen. Deshalb gilt:
//
//   - mautrix refresht nie selbst (bekommt keinen Refresh-Token).
//   - Alle Matrix-Requests holen den Token über authTransport → tokenManager.
//   - Refresh nur unter flock(<tenant>/session.lock) und nach erneutem Lesen
//     von session.json: Hat ein anderer Prozess schon refresht, wird dessen
//     Token übernommen (kein zweiter Refresh mit dem alten Refresh-Token).
//   - Jede Änderung an session.json ist Read-Modify-Write unter derselben Sperre.

const (
	tokenRefreshMargin = 60 * time.Second
	lockTimeout        = 30 * time.Second
)

var (
	// errSessionRevoked: Refresh-Token ungültig, abgelaufen oder widerrufen.
	errSessionRevoked = errors.New("session widerrufen oder abgelaufen (invalid_grant)")
	errLockTimeout    = errors.New("session-sperre: zeitüberschreitung")
)

func (p *Plugin) lockPath(t string) string { return filepath.Join(p.tenantDir(t), "session.lock") }

// tenantLock liefert die prozesslokale Sperre eines Tenants (flock sperrt
// zwischen Prozessen, nicht zuverlässig zwischen Goroutinen eines Prozesses).
func (p *Plugin) tenantLock(t string) *sync.Mutex {
	p.lockMu.Lock()
	defer p.lockMu.Unlock()
	if p.locks == nil {
		p.locks = map[string]*sync.Mutex{}
	}
	m, ok := p.locks[t]
	if !ok {
		m = &sync.Mutex{}
		p.locks[t] = m
	}
	return m
}

// withSessionLock führt fn exklusiv für den Tenant aus (prozessübergreifend).
func (p *Plugin) withSessionLock(ctx context.Context, t string, fn func() error) error {
	m := p.tenantLock(t)
	m.Lock()
	defer m.Unlock()
	if err := ensureDir(p.tenantDir(t)); err != nil {
		return err
	}
	unlock, err := lockFile(ctx, p.lockPath(t))
	if err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "session-sperre fehlgeschlagen", err)
	}
	defer unlock()
	return fn()
}

// updateSession liest session.json unter Sperre frisch, wendet fn an und
// schreibt das Ergebnis zurück.
func (p *Plugin) updateSession(ctx context.Context, t string, fn func(*storedSession) error) (storedSession, error) {
	var out storedSession
	err := p.withSessionLock(ctx, t, func() error {
		s, err := p.readSession(t)
		if err != nil {
			return err
		}
		if err := fn(&s); err != nil {
			return err
		}
		if err := p.writeSessionFile(t, s); err != nil {
			return err
		}
		out = s
		return nil
	})
	return out, err
}

// clearTokens verwirft Tokens und tokengebundenen Zustand.
func clearTokens(s *storedSession) {
	s.AccessToken, s.RefreshToken, s.ExpiresAt = "", "", time.Time{}
	s.Verified, s.BackupVersion = false, ""
}

// tokenManager hält den aktuellen Access-Token eines Tenants im Prozess.
type tokenManager struct {
	p      *Plugin
	tenant string

	mu     sync.Mutex
	access string
	expiry time.Time
}

func (tm *tokenManager) valid(margin time.Duration) bool {
	return tm.access != "" && (tm.expiry.IsZero() || time.Until(tm.expiry) > margin)
}

// Token liefert einen gültigen Access-Token. reject markiert einen Token, den
// der Homeserver gerade abgelehnt hat (wird dann nicht wieder übernommen).
func (tm *tokenManager) Token(ctx context.Context, reject string) (string, error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.access != reject && tm.valid(tokenRefreshMargin) {
		return tm.access, nil
	}
	err := tm.p.withSessionLock(ctx, tm.tenant, func() error {
		s, err := tm.p.readSession(tm.tenant)
		if err != nil {
			return err
		}
		if s.AccessToken == "" {
			return errSessionRevoked // abgemeldet oder von anderem Prozess verworfen
		}
		fresh := s.ExpiresAt.IsZero() || time.Until(s.ExpiresAt) > tokenRefreshMargin
		if s.AccessToken != reject && fresh {
			tm.access, tm.expiry = s.AccessToken, s.ExpiresAt
			return nil
		}
		if s.RefreshToken == "" {
			clearTokens(&s)
			_ = tm.p.writeSessionFile(tm.tenant, s)
			return errSessionRevoked
		}
		tok, err := tm.p.refreshGrant(ctx, s)
		if err != nil {
			if errors.Is(err, errSessionRevoked) {
				clearTokens(&s)
				_ = tm.p.writeSessionFile(tm.tenant, s)
			}
			return err
		}
		s.AccessToken = tok.AccessToken
		if tok.RefreshToken != "" {
			s.RefreshToken = tok.RefreshToken
		}
		s.ExpiresAt = tokenExpiry(tok.ExpiresIn)
		if err := tm.p.writeSessionFile(tm.tenant, s); err != nil {
			// Ohne gespeicherten Refresh-Token wäre die Session beim nächsten
			// Prozess verloren; Fehler deutlich melden.
			return fmt.Errorf("neuen token speichern: %w", err)
		}
		tm.access, tm.expiry = s.AccessToken, s.ExpiresAt
		return nil
	})
	if err != nil {
		return "", err
	}
	return tm.access, nil
}

// refreshGrant tauscht den Refresh-Token bei MAS (grant_type=refresh_token).
// Muss unter withSessionLock laufen.
func (p *Plugin) refreshGrant(ctx context.Context, s storedSession) (*masToken, error) {
	masBase := s.MasBase
	if masBase == "" {
		masBase = p.masBase()
	}
	meta, clientID := p.oauthMetadata(ctx, masBase, s.ClientID)
	if meta == nil || meta.TokenEndpoint == "" || clientID == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID, "MAS-token-endpoint oder client_id unbekannt")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", s.RefreshToken)
	form.Set("client_id", clientID)
	raw, status, err := p.postForm(ctx, meta.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, oauthError(status, raw)
	}
	var tok masToken
	if err := json.Unmarshal(raw, &tok); err != nil || tok.AccessToken == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID, "refresh-antwort ohne access_token")
	}
	return &tok, nil
}

// authTransport setzt auf jeden authentifizierten Matrix-Request den aktuellen
// Token und versucht bei 401 genau einmal mit frischem Token.
type authTransport struct {
	base http.RoundTripper
	tm   *tokenManager
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") == "" {
		return t.base.RoundTrip(req)
	}
	tok, err := t.tm.Token(req.Context(), "")
	if err != nil {
		return nil, err
	}
	resp, err := t.base.RoundTrip(withBearer(req, tok))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	if req.Body != nil && req.GetBody == nil {
		return resp, nil // Body nicht wiederholbar
	}
	_ = resp.Body.Close()
	tok2, err := t.tm.Token(req.Context(), tok)
	if err != nil {
		return nil, err
	}
	retry := withBearer(req, tok2)
	if req.GetBody != nil {
		body, berr := req.GetBody()
		if berr != nil {
			return nil, berr
		}
		retry.Body = body
	}
	return t.base.RoundTrip(retry)
}

func withBearer(req *http.Request, tok string) *http.Request {
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func isRevoked(err error) bool {
	return err != nil && (errors.Is(err, errSessionRevoked) || strings.Contains(err.Error(), "invalid_grant"))
}
