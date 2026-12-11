package bycsmessenger

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	coreerrors "schoolconnect/internal/core/errors"
)

const (
	defaultAuthCodeRedirect = "http://127.0.0.1:53682/callback"
	defaultAuthCodeScope    = "openid email urn:matrix:org.matrix.msc2967.client:api:*"
	authCodePendingTTL      = 10 * time.Minute
)

// authCodeClient ist die gecachte OAuth-Client-Registrierung für
// Authorization Code + PKCE (eigene Datei, damit der Device-Code-Client
// unverändert bleibt).
type authCodeClient struct {
	MasBase               string `json:"mas_base"`
	ClientID              string `json:"client_id"`
	RedirectURI           string `json:"redirect_uri"`
	Issuer                string `json:"issuer,omitempty"`
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	RevocationEndpoint    string `json:"revocation_endpoint,omitempty"`
}

func (p *Plugin) authCodeClientPath() string {
	return filepath.Join(p.pluginDir(), "mas-client-authcode.json")
}

func (p *Plugin) loadAuthCodeClient(base, redirectURI string) (*authCodeClient, error) {
	raw, err := os.ReadFile(p.authCodeClientPath())
	if err != nil {
		return nil, err
	}
	var c authCodeClient
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.ClientID == "" || c.MasBase != base || c.RedirectURI != redirectURI {
		return nil, os.ErrNotExist
	}
	return &c, nil
}

func (p *Plugin) saveAuthCodeClient(c *authCodeClient) error {
	if c == nil {
		return nil
	}
	if err := os.MkdirAll(p.pluginDir(), 0o700); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "konfigurationsordner anlegen fehlgeschlagen", err)
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "client-registrierung serialisieren fehlgeschlagen", err)
	}
	if err := os.WriteFile(p.authCodeClientPath(), raw, 0o600); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "client-registrierung speichern fehlgeschlagen", err)
	}
	return nil
}

// registerAuthCodeClient registriert einmalig einen Native-Client mit
// Loopback-Redirect. MAS erlaubt das (live geprüft).
func (p *Plugin) registerAuthCodeClient(ctx context.Context, base string, disc *masDiscovery, redirectURI string) (*authCodeClient, error) {
	p.regMu.Lock()
	defer p.regMu.Unlock()

	if c, err := p.loadAuthCodeClient(base, redirectURI); err == nil && c.ClientID != "" && c.TokenEndpoint != "" {
		return c, nil
	}
	if disc.RegistrationEndpoint == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID, "MAS-registration-endpoint fehlt")
	}
	body := map[string]any{
		"client_name":                "SchoolConnect",
		"client_uri":                 "https://github.com/Christoph3573/SchoolConnect",
		"application_type":           "native",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method": "none",
		"redirect_uris":              []string{redirectURI},
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.RegistrationEndpoint, strings.NewReader(string(raw)))
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "request bauen fehlgeschlagen", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SchoolConnect/1.0")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-registrierung nicht erreichbar", err)
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-antwort lesen fehlgeschlagen", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			fmt.Sprintf("client-registrierung (auth code) fehlgeschlagen: HTTP %d %s", resp.StatusCode, truncateBody(rawResp)))
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil || out.ClientID == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"client-registrierung (auth code) lieferte keine client_id")
	}
	c := &authCodeClient{
		MasBase:               base,
		ClientID:              out.ClientID,
		RedirectURI:           redirectURI,
		Issuer:                disc.Issuer,
		AuthorizationEndpoint: disc.AuthorizationEndpoint,
		TokenEndpoint:         disc.TokenEndpoint,
		RevocationEndpoint:    disc.RevocationEndpoint,
	}
	if err := p.saveAuthCodeClient(c); err != nil {
		return nil, err
	}
	return c, nil
}

func (p *Plugin) authCodeScope(deviceID string) string {
	base := envOr("BYCS_MESSENGER_AUTHCODE_SCOPE", defaultAuthCodeScope)
	base = strings.TrimSpace(base)
	if base == "" {
		base = defaultAuthCodeScope
	}
	return base + " urn:matrix:org.matrix.msc2967.client:device:" + deviceID
}

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// authBrowser startet Authorization Code + PKCE und liefert die URL. Der
// Abschluss erfolgt mit auth-browser-complete (Redirect-URL aus dem Browser).
func (p *Plugin) authBrowser(ctx context.Context, args map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	force, _ := strconv.ParseBool(strings.TrimSpace(args["force"]))
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	if !force && s.AccessToken != "" && s.UserID != "" && s.DeviceID != "" {
		return map[string]any{
			"authenticated": true,
			"user_id":       s.UserID,
			"device_id":     s.DeviceID,
			"hint":          "bereits angemeldet; force=true für einen neuen Login",
		}, nil
	}

	redirectURI := strings.TrimSpace(firstNonEmpty(args["redirect_uri"], args["redirect"]))
	if redirectURI == "" {
		redirectURI = defaultAuthCodeRedirect
	}
	if u, uerr := url.Parse(redirectURI); uerr != nil || u.Scheme == "" || u.Host == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			"redirect_uri muss eine absolute URL sein, z.B. "+defaultAuthCodeRedirect)
	}

	masBase := p.masBase()
	disc, err := p.discover(ctx, masBase)
	if err != nil {
		return nil, err
	}
	if disc.AuthorizationEndpoint == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"MAS-discovery ohne authorization_endpoint")
	}
	client, err := p.registerAuthCodeClient(ctx, masBase, disc, redirectURI)
	if err != nil {
		return nil, err
	}
	deviceID, err := newDeviceID()
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "device-id erzeugen fehlgeschlagen", err)
	}
	verifier, err := randomURLToken(48)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "pkce-verifier erzeugen fehlgeschlagen", err)
	}
	state, err := randomURLToken(24)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "state erzeugen fehlgeschlagen", err)
	}
	scope := p.authCodeScope(deviceID)
	q := url.Values{}
	q.Set("client_id", client.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", scope)
	q.Set("code_challenge", pkceChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	authURL := strings.TrimRight(disc.AuthorizationEndpoint, "?") + "?" + q.Encode()

	pending := &pendingAuth{
		Mode:             "authcode",
		CodeVerifier:     verifier,
		State:            state,
		RedirectURI:      redirectURI,
		AuthorizationURL: authURL,
		ExpiresAt:        time.Now().Add(authCodePendingTTL),
		Scope:            scope,
		DeviceID:         deviceID,
	}
	if _, err := p.updateSession(ctx, t, func(cur *storedSession) error {
		cur.Pending = pending
		cur.Homeserver = p.homeserver()
		cur.MasBase = masBase
		cur.ClientID = client.ClientID
		return nil
	}); err != nil {
		return nil, err
	}
	out := map[string]any{
		"mode":              "authcode",
		"authorization_url": authURL,
		"state":             state,
		"redirect_uri":      redirectURI,
		"expires_at":        pending.ExpiresAt.Format(timeFormat),
		"hint":              "URL im Browser öffnen, ByCS-Login bestätigen, dann die komplette Redirect-URL (auch wenn die Seite nicht lädt) an auth-browser-complete übergeben.",
	}
	wait, _ := strconv.ParseBool(strings.TrimSpace(args["wait"]))
	if !wait {
		return out, nil
	}
	// Lokaler Loopback-Listener: Browser-Callback wird direkt eingefangen und
	// der Code im selben Prozess getauscht. Nur für CLI auf demselben Rechner.
	fmt.Fprintf(os.Stderr, "Login-URL: %s\n", authURL)
	if open, _ := strconv.ParseBool(strings.TrimSpace(args["open_browser"])); open || strings.TrimSpace(args["open_browser"]) == "" {
		_ = openBrowser(authURL)
	}
	callbackURL, werr := waitForLoopbackCallback(ctx, redirectURI, pending.ExpiresAt)
	if werr != nil {
		return nil, werr
	}
	return p.authBrowserComplete(ctx, map[string]string{"redirect_url": callbackURL})
}

// waitForLoopbackCallback startet einen HTTP-Listener auf der Redirect-URI und
// wartet bis zum Timeout auf ?code=&state=.
func waitForLoopbackCallback(ctx context.Context, redirectURI string, expiresAt time.Time) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.Port() == "" {
		return "", coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			"wait=true benötigt eine http-Loopback-Redirect-URI mit Port, z.B. "+defaultAuthCodeRedirect)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return "", coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			"wait=true funktioniert nur mit einer Loopback-Redirect-URI (127.0.0.1/localhost)")
	}
	ln, err := net.Listen("tcp", u.Host)
	if err != nil {
		return "", coreerrors.Wrap(coreerrors.CodeInternal, pluginID,
			"loopback-listener auf "+u.Host+" fehlgeschlagen (Port belegt?)", err)
	}
	defer ln.Close()
	result := make(chan string, 1)
	path := u.Path
	if path == "" {
		path = "/callback"
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		full := redirectURI
		if r.URL.RawQuery != "" {
			full += "?" + r.URL.RawQuery
		}
		select {
		case result <- full:
		default:
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><meta charset=utf-8><title>SchoolConnect</title><p>Login abgeschlossen. Du kannst dieses Fenster schließen.</p>"))
	})}
	go func() { _ = srv.Serve(ln) }()
	wait := time.Until(expiresAt)
	if wait <= 0 {
		wait = time.Minute
	}
	select {
	case full := <-result:
		_ = srv.Close()
		return full, nil
	case <-time.After(wait):
		_ = srv.Close()
		return "", coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"callback nicht erhalten (timeout); auth-browser erneut starten")
	case <-ctx.Done():
		_ = srv.Close()
		return "", ctx.Err()
	}
}

// openBrowser versucht, die Login-URL im Standardbrowser zu öffnen.
func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}

// parseAuthCodeRedirect liest code/state aus der Redirect-URL oder akzeptiert
// einen reinen code (dann muss state separat übergeben werden).
func parseAuthCodeRedirect(input, stateArg string) (code, state, oauthErr, oauthDesc string, err error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", "", "", "", errors.New("redirect_url oder code fehlt")
	}
	if !strings.Contains(input, "://") && !strings.Contains(input, "?") {
		return input, strings.TrimSpace(stateArg), "", "", nil
	}
	u, err := url.Parse(input)
	if err != nil {
		return "", "", "", "", fmt.Errorf("redirect_url unverständlich: %w", err)
	}
	q := u.Query()
	code = q.Get("code")
	state = q.Get("state")
	oauthErr = q.Get("error")
	oauthDesc = q.Get("error_description")
	if code == "" && oauthErr == "" {
		return "", "", "", "", errors.New("redirect_url enthält keinen code")
	}
	if state == "" {
		state = strings.TrimSpace(stateArg)
	}
	return code, state, oauthErr, oauthDesc, nil
}

// authBrowserComplete tauscht den Authorization Code gegen Tokens.
func (p *Plugin) authBrowserComplete(ctx context.Context, args map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	if s.Pending == nil || s.Pending.Mode != "authcode" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			"kein laufender auth-code-login (zuerst bycs-messenger.auth-browser aufrufen)")
	}
	if time.Now().After(s.Pending.ExpiresAt) {
		_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { cur.Pending = nil; return nil })
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"auth-code-login abgelaufen (bycs-messenger.auth-browser erneut aufrufen)")
	}
	input := firstNonEmpty(args["redirect_url"], args["url"], args["callback"], args["code"])
	code, state, oauthErr, oauthDesc, err := parseAuthCodeRedirect(input, args["state"])
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, err.Error())
	}
	if oauthErr != "" {
		_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { cur.Pending = nil; return nil })
		if oauthDesc != "" {
			return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
				"login abgelehnt: "+oauthErr+": "+oauthDesc)
		}
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID, "login abgelehnt: "+oauthErr)
	}
	if state == "" || state != s.Pending.State {
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"state passt nicht zum laufenden login (redirect_url unvollständig?)")
	}

	masBase := s.MasBase
	if masBase == "" {
		masBase = p.masBase()
	}
	disc, err := p.discoveryFor(ctx, masBase)
	if err != nil {
		return nil, err
	}
	if disc.TokenEndpoint == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID, "MAS-token-endpoint unbekannt")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.Pending.RedirectURI)
	form.Set("client_id", s.ClientID)
	form.Set("code_verifier", s.Pending.CodeVerifier)
	raw, status, err := p.postForm(ctx, disc.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		oerr := oauthError(status, raw)
		if errors.Is(oerr, errSessionRevoked) {
			_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { cur.Pending = nil; return nil })
			return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
				"authorization code ungültig oder abgelaufen (auth-browser erneut starten): "+truncateBody(raw))
		}
		return nil, oerr
	}
	var tok masToken
	if err := json.Unmarshal(raw, &tok); err != nil || tok.AccessToken == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID, "token-antwort ohne access_token")
	}

	homeserver := p.homeserver()
	if s.Homeserver != "" {
		homeserver = s.Homeserver
	}
	if old := p.getSession(t); old != nil {
		old.mu.Lock()
		old.close()
		old.mu.Unlock()
		p.dropSession(t)
	}
	if s, err = p.updateSession(ctx, t, func(cur *storedSession) error {
		cur.AccessToken = tok.AccessToken
		cur.RefreshToken = tok.RefreshToken
		cur.ExpiresAt = tokenExpiry(tok.ExpiresIn)
		cur.UserID = ""
		cur.DeviceID = s.Pending.DeviceID
		cur.Homeserver = homeserver
		cur.MasBase = masBase
		cur.Pending = nil
		cur.Verified = false
		cur.BackupVersion = ""
		return nil
	}); err != nil {
		return nil, err
	}
	userID, deviceID, err := p.whoami(ctx, homeserver, tok.AccessToken)
	if err != nil {
		return nil, err
	}
	if deviceID == "" {
		deviceID = s.DeviceID
	}
	if deviceID == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"MAS lieferte keine device_id (device-scope im Login fehlt?)")
	}
	if s, err = p.updateSession(ctx, t, func(cur *storedSession) error {
		cur.UserID = userID
		cur.DeviceID = deviceID
		return nil
	}); err != nil {
		return nil, err
	}
	_, _ = p.ensureSession(ctx)
	return map[string]any{
		"authenticated": true,
		"user_id":       userID,
		"device_id":     deviceID,
	}, nil
}
