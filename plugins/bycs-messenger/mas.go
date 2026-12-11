package bycsmessenger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	coreerrors "schoolconnect/internal/core/errors"
)

// OAuth-Flow-Fehler, die kein echtes Versagen sind.
var (
	errInvalidScope = errors.New("invalid_scope")
	errPending      = errors.New("authorization_pending")
	errSlowDown     = errors.New("slow_down")
	errExpired      = errors.New("expired_token")
	errAccessDenied = errors.New("access_denied")
)

// masDiscovery ist die relevante Teilmenge von
// {MAS}/.well-known/openid-configuration.
type masDiscovery struct {
	Issuer                      string   `json:"issuer"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	RegistrationEndpoint        string   `json:"registration_endpoint"`
	RevocationEndpoint          string   `json:"revocation_endpoint"`
	ScopesSupported             []string `json:"scopes_supported"`
}

// masClientRegistration ist die gecachte OAuth-Client-Registrierung
// (mas-client.json). Die Endpunkte werden mitgespeichert, damit der
// Token-Refresh ohne erneute Discovery auskommt.
type masClientRegistration struct {
	MasBase                     string `json:"mas_base"`
	ClientID                    string `json:"client_id"`
	ClientSecret                string `json:"client_secret,omitempty"`
	Issuer                      string `json:"issuer,omitempty"`
	RegistrationEndpoint        string `json:"registration_endpoint,omitempty"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"`
	TokenEndpoint               string `json:"token_endpoint,omitempty"`
	RevocationEndpoint          string `json:"revocation_endpoint,omitempty"`
}

// masDeviceAuth ist die Antwort des Device-Authorization-Endpunkts.
type masDeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// masToken ist die Antwort des Token-Endpunkts.
type masToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

// --- Env ---

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func (p *Plugin) homeserver() string {
	return strings.TrimRight(envOr("MATRIX_HOMESERVER", defaultHomeserver), "/")
}

func (p *Plugin) masBase() string {
	return strings.TrimRight(envOr("MAS_BASE_URL", defaultMASBase), "/")
}

func (p *Plugin) scope() string {
	return envOr("BYCS_MESSENGER_SCOPE", defaultScope)
}

// --- Discovery + Client-Registrierung ---

// discoveryFor nutzt die gecachte Client-Registrierung (inkl. Endpunkte),
// damit wiederholte auth-poll-Calls keine Discovery-Roundtrips brauchen.
func (p *Plugin) discoveryFor(ctx context.Context, base string) (*masDiscovery, error) {
	if reg, err := p.loadRegistration(base); err == nil && reg != nil &&
		reg.TokenEndpoint != "" && reg.DeviceAuthorizationEndpoint != "" && reg.RegistrationEndpoint != "" {
		return &masDiscovery{
			Issuer:                      reg.Issuer,
			TokenEndpoint:               reg.TokenEndpoint,
			DeviceAuthorizationEndpoint: reg.DeviceAuthorizationEndpoint,
			RegistrationEndpoint:        reg.RegistrationEndpoint,
			RevocationEndpoint:          reg.RevocationEndpoint,
		}, nil
	}
	return p.discover(ctx, base)
}

func (p *Plugin) discover(ctx context.Context, base string) (*masDiscovery, error) {
	u := strings.TrimRight(base, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "request bauen fehlgeschlagen", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SchoolConnect/1.0")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS nicht erreichbar: "+netErrorDetail(err), err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-antwort lesen fehlgeschlagen", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			fmt.Sprintf("MAS-Discovery antwortet mit HTTP %d", resp.StatusCode))
	}
	var disc masDiscovery
	if err := json.Unmarshal(raw, &disc); err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-Discovery unverständlich", err)
	}
	if disc.TokenEndpoint == "" || disc.DeviceAuthorizationEndpoint == "" || disc.RegistrationEndpoint == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"MAS-Discovery unvollständig (token/device/registration endpoint fehlt)")
	}
	return &disc, nil
}

// registration liefert die gecachte Client-Registrierung oder registriert
// den Client einmalig. Gotchas (live geprüft): client_uri ist Pflicht,
// redirect_uris muss leer bleiben.
func (p *Plugin) registration(ctx context.Context, base string, disc *masDiscovery) (*masClientRegistration, error) {
	p.regMu.Lock()
	defer p.regMu.Unlock()

	if p.reg != nil && p.reg.MasBase == base && p.reg.ClientID != "" {
		p.fillRegistrationEndpoints(p.reg, disc)
		return p.reg, nil
	}
	if reg, err := p.loadRegistration(base); err == nil && reg != nil {
		p.fillRegistrationEndpoints(reg, disc)
		_ = p.saveRegistration(reg)
		p.reg = reg
		return reg, nil
	}

	body := map[string]any{
		"client_name":                "SchoolConnect",
		"client_uri":                 "https://github.com/Christoph3573/SchoolConnect",
		"application_type":           "native",
		"grant_types":                []string{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
		"token_endpoint_auth_method": "none",
		"redirect_uris":              []string{},
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.RegistrationEndpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "request bauen fehlgeschlagen", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SchoolConnect/1.0")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-Registrierung nicht erreichbar", err)
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-antwort lesen fehlgeschlagen", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			fmt.Sprintf("client-registrierung fehlgeschlagen: HTTP %d %s", resp.StatusCode, truncateBody(rawResp)))
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil || out.ClientID == "" {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"client-registrierung lieferte keine client_id")
	}
	reg := &masClientRegistration{
		MasBase:      base,
		ClientID:     out.ClientID,
		ClientSecret: out.ClientSecret,
	}
	p.fillRegistrationEndpoints(reg, disc)
	if err := p.saveRegistration(reg); err != nil {
		return nil, err
	}
	p.reg = reg
	return reg, nil
}

func (p *Plugin) fillRegistrationEndpoints(reg *masClientRegistration, disc *masDiscovery) {
	if reg.Issuer == "" {
		reg.Issuer = disc.Issuer
	}
	if reg.RegistrationEndpoint == "" {
		reg.RegistrationEndpoint = disc.RegistrationEndpoint
	}
	if reg.DeviceAuthorizationEndpoint == "" {
		reg.DeviceAuthorizationEndpoint = disc.DeviceAuthorizationEndpoint
	}
	if reg.TokenEndpoint == "" {
		reg.TokenEndpoint = disc.TokenEndpoint
	}
	if reg.RevocationEndpoint == "" {
		reg.RevocationEndpoint = disc.RevocationEndpoint
	}
}

func (p *Plugin) registrationPath() string {
	return filepath.Join(p.pluginDir(), "mas-client.json")
}

func (p *Plugin) loadRegistration(base string) (*masClientRegistration, error) {
	raw, err := os.ReadFile(p.registrationPath())
	if err != nil {
		return nil, err
	}
	var reg masClientRegistration
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, err
	}
	if reg.ClientID == "" {
		return nil, os.ErrNotExist
	}
	if base != "" && reg.MasBase != "" && reg.MasBase != base {
		return nil, nil
	}
	return &reg, nil
}

func (p *Plugin) saveRegistration(reg *masClientRegistration) error {
	if reg == nil {
		return nil
	}
	if err := os.MkdirAll(p.pluginDir(), 0o700); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "konfigurationsordner anlegen fehlgeschlagen", err)
	}
	raw, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "registrierung serialisieren fehlgeschlagen", err)
	}
	if err := os.WriteFile(p.registrationPath(), raw, 0o600); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "registrierung speichern fehlgeschlagen", err)
	}
	return nil
}

// --- Device-Code-Flow ---

func (p *Plugin) deviceAuthorize(ctx context.Context, disc *masDiscovery, clientID, scope string) (*masDeviceAuth, error) {
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", scope)
	raw, status, err := p.postForm(ctx, disc.DeviceAuthorizationEndpoint, form)
	if err != nil {
		return nil, err
	}
	if status >= 200 && status < 300 {
		var dev masDeviceAuth
		if err := json.Unmarshal(raw, &dev); err != nil {
			return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "device-antwort unverständlich", err)
		}
		if dev.DeviceCode == "" || dev.UserCode == "" {
			return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
				"device-antwort unvollständig (device_code/user_code fehlt)")
		}
		if dev.VerificationURIComplete == "" {
			dev.VerificationURIComplete = dev.VerificationURI
		}
		return &dev, nil
	}
	return nil, oauthError(status, raw)
}

func (p *Plugin) pollDevice(ctx context.Context, disc *masDiscovery, clientID, deviceCode string) (*masToken, error) {
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	form.Set("device_code", deviceCode)
	form.Set("client_id", clientID)
	raw, status, err := p.postForm(ctx, disc.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if status >= 200 && status < 300 {
		var tok masToken
		if err := json.Unmarshal(raw, &tok); err != nil {
			return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "token-antwort unverständlich", err)
		}
		if tok.AccessToken == "" {
			return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
				"token-antwort ohne access_token")
		}
		return &tok, nil
	}
	return nil, oauthError(status, raw)
}

func (p *Plugin) revoke(ctx context.Context, disc *masDiscovery, clientID, token string) error {
	if token == "" || disc.RevocationEndpoint == "" {
		return nil
	}
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "access_token")
	form.Set("client_id", clientID)
	_, _, err := p.postForm(ctx, disc.RevocationEndpoint, form)
	return err
}

// tokenExpiry liefert den Ablaufzeitpunkt; 0 bei unbekannter Laufzeit.
func tokenExpiry(expiresIn int) time.Time {
	if expiresIn <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(expiresIn) * time.Second)
}

// --- HTTP + OAuth-Fehler ---

func (p *Plugin) postForm(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "request bauen fehlgeschlagen", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SchoolConnect/1.0")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, 0, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS nicht erreichbar: "+netErrorDetail(err), err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "MAS-antwort lesen fehlgeschlagen", err)
	}
	return raw, resp.StatusCode, nil
}

// oauthError übersetzt OAuth-Fehlercodes in Sentinel-Fehler (für den
// Device-Flow) bzw. in Upstream-Fehler.
func oauthError(status int, raw []byte) error {
	var payload struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &payload)
	desc := strings.TrimSpace(payload.ErrorDescription)
	if desc == "" {
		desc = strings.TrimSpace(payload.Error)
	}
	switch payload.Error {
	case "authorization_pending":
		return fmt.Errorf("%w: %s", errPending, desc)
	case "slow_down":
		return fmt.Errorf("%w: %s", errSlowDown, desc)
	case "expired_token":
		return fmt.Errorf("%w: %s", errExpired, desc)
	case "access_denied":
		return fmt.Errorf("%w: %s", errAccessDenied, desc)
	case "invalid_grant":
		return fmt.Errorf("%w: %s", errSessionRevoked, desc)
	case "invalid_scope":
		return fmt.Errorf("%w: %s", errInvalidScope, desc)
	case "":
		return coreerrors.New(coreerrors.CodeUpstream, pluginID,
			fmt.Sprintf("MAS antwortet mit HTTP %d %s", status, truncateBody(raw)))
	default:
		return coreerrors.New(coreerrors.CodeUpstream, pluginID,
			fmt.Sprintf("MAS-fehler %q: %s", payload.Error, desc))
	}
}

// whoami liest user_id/device_id des Access-Tokens direkt vom Homeserver.
func (p *Plugin) whoami(ctx context.Context, homeserver, token string) (userID, deviceID string, err error) {
	u := strings.TrimRight(homeserver, "/") + "/_matrix/client/v3/account/whoami"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "request bauen fehlgeschlagen", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SchoolConnect/1.0")
	resp, err := p.hc.Do(req)
	if err != nil {
		return "", "", coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "homeserver nicht erreichbar", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", "", coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "homeserver-antwort lesen fehlgeschlagen", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return "", "", coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"access-token vom homeserver abgelehnt")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", coreerrors.New(coreerrors.CodeUpstream, pluginID,
			fmt.Sprintf("whoami antwortet mit HTTP %d %s", resp.StatusCode, truncateBody(raw)))
	}
	var out struct {
		UserID   string `json:"user_id"`
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.UserID == "" {
		return "", "", coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"whoami-antwort unverständlich (user_id fehlt)")
	}
	return out.UserID, out.DeviceID, nil
}

func truncateBody(raw []byte) string {
	s := strings.Join(strings.Fields(string(raw)), " ")
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// netErrorDetail macht Transportfehler (DNS, TLS/CA, Proxy, Timeout)
// diagnostizierbar. url.Error enthält nur Methode + URL, nie den Body.
func netErrorDetail(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "x509:") || strings.Contains(msg, "certificate"):
		msg += " (CA-Zertifikate fehlen? z.B. apk add ca-certificates bzw. SSL_CERT_FILE setzen)"
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "server misbehaving"):
		msg += " (DNS-Auflösung fehlgeschlagen)"
	case strings.Contains(msg, "proxyconnect"):
		msg += " (Proxy-Einstellungen HTTPS_PROXY prüfen)"
	}
	return truncateBody([]byte(msg))
}
