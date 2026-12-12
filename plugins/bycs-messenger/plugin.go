// Package bycsmessenger kapselt den ByCS Messenger (Matrix/messenger.bycs.de).
//
// Auth ist ein OAuth-2.0-Device-Code-Flow gegen MAS
// (https://mas.messenger.bycs.de), der Access-Token ist zugleich ein
// Matrix-Access-Token. Das Plugin verwaltet:
//
//   - Client-Registrierung (einmalig, gecacht in mas-client.json)
//   - Device-Login (auth/auth-poll), Token-Refresh, Revoke (logout)
//   - eine Matrix-Session je Tenant (mautrix Client + SQLite-Crypto-Store)
//   - Räume, Nachrichten (Megolm-Entschlüsselung), Recovery-Verifizierung
//
// Wichtig: AuthParams() ist leer, damit die Runtime keine generischen
// auth/logout-Funktionen erzeugt — dieses Plugin definiert beide selbst
// (Device-Code statt Passwort). Weil NeedsAuth() dadurch false ist, prüft
// jeder Handler den Tenant selbst: er kommt im REST-Betrieb aus dem
// X-SC-Tenant-Header (JWT-user_id) und darf nie der Default-Tenant sein.
package bycsmessenger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/core/tenant"
	"schoolconnect/internal/domain"
)

const (
	pluginID = "bycs-messenger"

	defaultHomeserver = "https://matrix.messenger.bycs.de"
	defaultMASBase    = "https://mas.messenger.bycs.de"
	defaultScope      = "openid email urn:matrix:client:api:*"

	timeFormat = time.RFC3339
)

// Plugin implementiert domain.Plugin.
type Plugin struct {
	hc *http.Client

	mu       sync.Mutex
	sessions map[string]*tenantSession // key: tenant

	regMu sync.Mutex
	reg   *masClientRegistration

	lockMu sync.Mutex
	locks  map[string]*sync.Mutex // prozesslokale Session-Sperre je Tenant (+ flock)

	// reauthMu serialisiert automatische Re-Logins, damit parallele Requests
	// nicht mehrere Device-Codes gleichzeitig erzeugen/pollen.
	reauthMu sync.Mutex
}

// New erzeugt das Plugin. Der Core-Client liefert Timeout/Transport; die
// Matrix-Sessions (Client + Crypto-Store) baut das Plugin pro Tenant selbst.
func New(client *http.Client) *Plugin {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Plugin{
		hc:       client,
		sessions: map[string]*tenantSession{},
	}
}

// --- domain.Plugin ---

func (p *Plugin) ID() string   { return pluginID }
func (p *Plugin) Name() string { return "ByCS Messenger" }
func (p *Plugin) Description() string {
	return "ByCS Messenger (Matrix): Authorization Code + PKCE (Device-Code-Fallback), Ordnerstruktur/Räume, Nachrichten lesen, empfangen und senden (E2EE), Anhänge, Recovery-Verifizierung."
}

// AuthParams bleibt leer: Authorization Code + PKCE bzw. Device-Code statt Passwort-Credentials.
// Die Runtime generiert dadurch keine auth/logout-Funktionen; beide sind
// unten als normale Plugin-Funktionen definiert.
func (p *Plugin) AuthParams() []domain.Param { return nil }

// Authenticate ist nur Interface-Pflicht (AuthParams ist leer).
func (p *Plugin) Authenticate(_ context.Context, _ map[string]string) error { return nil }

func (p *Plugin) Functions() []domain.Function {
	return []domain.Function{
		{
			Name:        "auth",
			Description: "Device-Code-Login starten. Liefert user_code + verification_uri_complete zum Bestätigen und speichert den Pending-Status pro Tenant.",
			Handler:     p.auth,
		},
		{
			Name:        "auth-poll",
			Description: "Pending Device-Login abfragen. Solange offen: {pending:true}; nach Bestätigung {authenticated:true,user_id,device_id}.",
			Handler:     p.authPoll,
		},
		{
			Name:        "auth-browser",
			Description: "Authorization Code + PKCE starten (bevorzugt, wie der offizielle Client). Liefert authorization_url zum Öffnen im Browser.",
			Params: []domain.Param{
				{Name: "redirect_uri", Description: "Loopback-Redirect-URI (Default " + defaultAuthCodeRedirect + ").", Aliases: []string{"redirect"}},
				{Name: "force", Description: "true = neuen Login starten, auch wenn bereits Tokens vorhanden sind.", Default: "false"},
				{Name: "wait", Description: "true = lokalen Loopback-Listener starten und auf den Browser-Callback warten (CLI auf demselben Rechner).", Default: "false"},
				{Name: "open_browser", Description: "true = Login-URL automatisch im Standardbrowser öffnen (nur mit wait=true).", Default: "true"},
			},
			Handler: p.authBrowser,
		},
		{
			Name:        "auth-browser-complete",
			Description: "Authorization Code + PKCE abschließen: komplette Redirect-URL aus der Browser-Adresszeile (oder code + state) übergeben.",
			Params: []domain.Param{
				{Name: "redirect_url", Description: "Komplette Redirect-URL aus dem Browser (enthält code und state).", Aliases: []string{"url", "callback"}},
				{Name: "code", Description: "Alternativ der reine authorization code (dann state separat angeben)."},
				{Name: "state", Description: "State-Wert aus auth-browser (nur nötig, wenn nur code übergeben wird)."},
			},
			Handler: p.authBrowserComplete,
		},
		{
			Name:        "status",
			Description: "Login-Status des Tenants: authenticated, verified, user_id, device_id, ggf. laufender Login (user_code).",
			Handler:     p.status,
		},
		{
			Name:        "logout",
			Description: "Token widerrufen, Sync stoppen, Crypto-Store schließen und die Tenant-Daten löschen.",
			Handler:     p.logout,
		},
		{
			Name:        "rooms",
			Description: "Beigetretene Räume mit Name, Topic, Avatar und Encryption-Flag auflisten.",
			Handler:     p.rooms,
		},
		{
			Name:        "messages",
			Description: "Nachrichtenverlauf eines Raums (neueste zuerst), verschlüsselte Megolm-Events werden entschlüsselt.",
			Params: []domain.Param{
				{Name: "room_id", Description: "Raum-ID aus rooms (z.B. !abc:matrix.messenger.bycs.de).", Required: true, Aliases: []string{"room", "raum"}},
				{Name: "limit", Description: "Maximale Anzahl Nachrichten (Default 50, max. 500).", Default: "50"},
				{Name: "from", Description: "Optionaler Pagination-Token aus der vorherigen Antwort (end).", Aliases: []string{"token"}},
				{Name: "dateien", Description: "Optional: Ordner, in den alle Anhänge dieser Seite heruntergeladen (und entschlüsselt) werden.", Aliases: []string{"download_dir", "files_dir"}},
			},
			Handler: p.messages,
		},
		{
			Name:        "download",
			Description: "Anhang (Datei/Bild/Video/Audio) einer Nachricht herunterladen und bei E2EE entschlüsseln. event_id aus messages (Einträge mit file).",
			Params: []domain.Param{
				{Name: "room_id", Description: "Raum-ID der Nachricht.", Required: true, Aliases: []string{"room", "raum"}},
				{Name: "event_id", Description: "Event-ID der Nachricht mit Anhang.", Required: true, Aliases: []string{"event"}},
				{Name: "ziel", Description: "Zielpfad (Datei oder Ordner). Default: aktueller Ordner + Dateiname.", Aliases: []string{"output", "out"}},
				{Name: "base64", Description: "true = Inhalt als content_base64 zurückgeben statt zu speichern (für REST/MCP).", Default: "false"},
			},
			Handler: p.download,
		},
		{
			Name: "send",
			Description: "Nachricht senden: Text (optional HTML, Antwort auf ein Event) und/oder Datei. " +
				"In verschlüsselten Räumen Ende-zu-Ende verschlüsselt (Text per Megolm, Datei per AES-256).",
			Params: []domain.Param{
				{Name: "room_id", Description: "Raum-ID (aus rooms/folders).", Required: true, Aliases: []string{"room", "raum"}},
				{Name: "text", Description: "Nachrichtentext (Klartext).", Aliases: []string{"body", "message", "nachricht"}},
				{Name: "html", Description: "Optional: formatierte Fassung des Textes als HTML (text bleibt Pflicht als Fallback)."},
				{Name: "reply_to", Description: "Optional: Event-ID, auf die geantwortet wird."},
				{Name: "datei", Description: "Optional: Pfad einer Datei zum Anhängen (CLI).", Aliases: []string{"file", "path"}},
				{Name: "datei_base64", Description: "Optional: Dateiinhalt als Base64 (REST/MCP); dateiname ist dann Pflicht.", Aliases: []string{"file_base64"}},
				{Name: "dateiname", Description: "Dateiname für datei_base64 (bzw. abweichender Name für datei).", Aliases: []string{"filename"}},
				{Name: "mimetype", Description: "Optional: MIME-Typ der Datei (Default: aus Dateiendung/Inhalt)."},
				{Name: "txn_id", Description: "Optional: Transaktions-ID für idempotente Wiederholungen (gleiche ID = keine Doppelnachricht)."},
			},
			Handler: p.send,
		},
		{
			Name: "receive",
			Description: "Neue Ereignisse empfangen (Long-Poll für Frontends): wartet bis timeout auf neue Nachrichten seit since " +
				"und liefert sie entschlüsselt plus next_batch für den nächsten Aufruf. Ohne since: nur Start-Cursor.",
			Params: []domain.Param{
				{Name: "since", Description: "next_batch der vorherigen Antwort. Leer = aktuellen Cursor holen (keine Events).", Aliases: []string{"cursor", "next_batch"}},
				{Name: "timeout", Description: "Maximale Wartezeit in Millisekunden (Default 25000, max. 55000; 0 = sofort).", Default: "25000"},
				{Name: "room_id", Description: "Optional: nur Ereignisse dieses Raums liefern.", Aliases: []string{"room", "raum"}},
			},
			Handler: p.receive,
		},
		{
			Name: "folders",
			Description: "Ordnerstruktur wie im ByCS Messenger: Spaces (Schule → Klassen/Kurse) als Baum mit Räumen, " +
				"Räume ohne Space, Direktnachrichten, Favoriten/Niedrige Priorität, ungelesene Zähler und Einladungen.",
			Handler: p.folders,
		},
		{
			Name: "read",
			Description: "Raum als gelesen markieren (Read Receipt): ohne event_id wird das neueste Event genommen. " +
				"Senkt beim nächsten folders-Sync unread/highlights und beendet weitere Benachrichtigungen.",
			Params: []domain.Param{
				{Name: "room_id", Description: "Raum-ID (aus rooms/folders).", Required: true, Aliases: []string{"room", "raum"}},
				{Name: "event_id", Description: "Optional: bis zu diesem Event als gelesen markieren (Default: neuestes Event des Raums).", Aliases: []string{"event"}},
			},
			Handler: p.read,
		},
		{
			Name: "verify-recovery",
			Description: "Secret Storage mit der Sicherheits-Passphrase (die Wörter aus dem ByCS Messenger) oder dem Recovery-Key entsperren: " +
				"Gerät per Cross-Signing verifizieren und den Key-Backup-Schlüssel lokal speichern. Danach lädt messages fehlende Schlüssel gezielt aus dem Backup.",
			Params: []domain.Param{
				{Name: "key", Description: "Sicherheits-Passphrase (exakt wie eingerichtet, inkl. Leerzeichen) oder Recovery-Key (Base58, z.B. EsTE s92N …).", Required: true, Secret: true,
					Aliases: []string{"passphrase", "recovery_key", "schluessel", "recovery-key", "phrase"}},
				{Name: "full_import", Description: "true = komplettes Key-Backup sofort importieren (mehrere MB); Default: Schlüssel bei Bedarf nachladen.", Default: "false"},
			},
			Handler: p.verifyRecovery,
		},
		{
			Name: "wortliste",
			Description: "Wörterliste des 4-Wort-Schlüssels aus dem ByCS-Web-Client (alle vier Spalten nutzen dieselbe Liste). " +
				"Optional nach Spalte, Wortanfang und Wortlänge filtern, um den exakten Schlüssel ohne Tippfehler zusammenzustellen.",
			Params: []domain.Param{
				{Name: "spalte", Description: "Spalte 1–4 im ByCS-Dialog (alle Spalten nutzen dieselbe Liste)."},
				{Name: "praefix", Description: "Nur Wörter, die (case-insensitiv) mit diesem Anfang beginnen.", Aliases: []string{"prefix", "wort", "suche", "q", "anfang"}},
				{Name: "laenge", Description: "Nur Wörter mit genau dieser Zeichenanzahl.", Aliases: []string{"länge", "length", "len", "zeichen"}},
			},
			Handler: p.wortliste,
		},
	}
}

// --- Handler ---

// auth startet den Device-Code-Flow (Fallback) oder meldet eine bestehende Session.
func (p *Plugin) auth(ctx context.Context, _ map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	// Laufenden Device-Login wiederverwenden, statt bei jedem Aufruf einen
	// neuen Code zu erzeugen.
	if s.AccessToken == "" && s.Pending != nil && time.Now().Before(s.Pending.ExpiresAt) {
		return pendingResponse(s.Pending), nil
	}
	if s.AccessToken != "" && s.UserID != "" && s.DeviceID != "" {
		// Gespeicherte Session am Server prüfen (inkl. Token-Refresh), statt
		// nur der lokalen Datei zu vertrauen.
		ts, serr := p.ensureSession(ctx)
		if serr != nil {
			return nil, serr // lokaler Fehler (DB o.ä.): Tokens nicht verwerfen
		}
		ts.mu.Lock()
		_, werr := ts.client.Whoami(ctx)
		ts.mu.Unlock()
		if werr == nil {
			return map[string]any{
				"authenticated": true,
				"user_id":       s.UserID,
				"device_id":     s.DeviceID,
			}, nil
		}
		if !isAuthFailure(werr) {
			return nil, matrixError(werr)
		}
		ts.mu.Lock()
		ts.close()
		ts.mu.Unlock()
		// Session tot: Tokens verwerfen und neuen Device-Login starten.
		p.dropSession(t)
		if s, err = p.updateSession(ctx, t, func(cur *storedSession) error {
			clearTokens(cur)
			return nil
		}); err != nil {
			return nil, err
		}
	}

	masBase := p.masBase()
	disc, err := p.discoveryFor(ctx, masBase)
	if err != nil {
		return nil, err
	}
	reg, err := p.registration(ctx, masBase, disc)
	if err != nil {
		return nil, err
	}
	deviceID, err := newDeviceID()
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "device-id erzeugen fehlgeschlagen", err)
	}
	scope := p.requestedScope(deviceID)
	dev, err := p.deviceAuthorize(ctx, disc, reg.ClientID, scope)
	if err != nil {
		return nil, err
	}
	if dev.ExpiresIn <= 0 {
		dev.ExpiresIn = 600
	}
	if dev.Interval <= 0 {
		dev.Interval = 5
	}
	pending := &pendingAuth{
		DeviceCode:              dev.DeviceCode,
		UserCode:                dev.UserCode,
		VerificationURI:         dev.VerificationURI,
		VerificationURIComplete: dev.VerificationURIComplete,
		ExpiresAt:               time.Now().Add(time.Duration(dev.ExpiresIn) * time.Second),
		Interval:                dev.Interval,
		DeviceID:                deviceID,
	}
	if _, err := p.updateSession(ctx, t, func(cur *storedSession) error {
		cur.Pending = pending
		cur.Homeserver = p.homeserver()
		cur.MasBase = masBase
		cur.ClientID = reg.ClientID
		return nil
	}); err != nil {
		return nil, err
	}
	return pendingResponse(pending), nil
}

func pendingResponse(pending *pendingAuth) map[string]any {
	if pending == nil {
		return map[string]any{"pending": true}
	}
	return map[string]any{
		"pending":                   true,
		"user_code":                 pending.UserCode,
		"verification_uri":          pending.VerificationURI,
		"verification_uri_complete": pending.VerificationURIComplete,
		"expires_at":                pending.ExpiresAt.Format(timeFormat),
		"interval":                  pending.Interval,
	}
}

// loginPendingError liefert einen Fehler, der den User direkt zum Login-Link
// führt. Der nächste Datenaufruf pollt den Device-Code automatisch und läuft
// nach der Freigabe ohne separates auth-poll weiter.
func loginPendingError(info map[string]any) error {
	link, _ := info["verification_uri_complete"].(string)
	if link == "" {
		link, _ = info["verification_uri"].(string)
	}
	code, _ := info["user_code"].(string)
	msg := "login erforderlich"
	if link != "" {
		msg += ": " + link
	}
	if code != "" {
		msg += " (code " + code + ")"
	}
	msg += " - im browser bestätigen, der nächste aufruf schließt den login automatisch ab"
	return coreerrors.New(coreerrors.CodeUnauthorized, pluginID, msg)
}

// reauth startet bei Bedarf einen neuen Device-Login oder schließt einen
// laufenden ab. Es gibt nil zurück, wenn danach Tokens vorliegen.
func (p *Plugin) reauth(ctx context.Context, _ error) error {
	t, err := requireTenant(ctx)
	if err != nil {
		return err
	}
	p.reauthMu.Lock()
	defer p.reauthMu.Unlock()

	s, err := p.readSession(t)
	if err != nil {
		return err
	}
	if s.Pending != nil && time.Now().Before(s.Pending.ExpiresAt) {
		res, perr := p.authPoll(ctx, nil)
		if perr == nil {
			if m, ok := res.(map[string]any); ok {
				if authed, _ := m["authenticated"].(bool); authed {
					return nil
				}
				return loginPendingError(m)
			}
			return loginPendingError(nil)
		}
		// Abgelaufen/abgelehnt: neuen Login starten. Netzwerkfehler dagegen
		// unverändert zurückgeben.
		if !isUnauthorized(perr) {
			return perr
		}
	}

	res, aerr := p.auth(ctx, nil)
	if aerr != nil {
		return aerr
	}
	if m, ok := res.(map[string]any); ok {
		if authed, _ := m["authenticated"].(bool); authed {
			return nil
		}
		return loginPendingError(m)
	}
	return loginPendingError(nil)
}

func isUnauthorized(err error) bool {
	var ce *coreerrors.Error
	return errors.As(err, &ce) && ce.Code == coreerrors.CodeUnauthorized
}

// authPoll fragt den Token-Endpunkt ab und schließt den Login ab.
func (p *Plugin) authPoll(ctx context.Context, _ map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	if s.Pending == nil {
		if s.AccessToken != "" && s.UserID != "" && s.DeviceID != "" {
			return map[string]any{
				"authenticated": true,
				"user_id":       s.UserID,
				"device_id":     s.DeviceID,
			}, nil
		}
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			"kein laufender Device-Login (zuerst bycs-messenger.auth aufrufen)")
	}
	if time.Now().After(s.Pending.ExpiresAt) {
		_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { cur.Pending = nil; return nil })
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"device code abgelaufen (bycs-messenger.auth erneut aufrufen)")
	}

	masBase := p.masBase()
	disc, err := p.discoveryFor(ctx, masBase)
	if err != nil {
		return nil, err
	}
	reg, err := p.registration(ctx, masBase, disc)
	if err != nil {
		return nil, err
	}
	clientID := reg.ClientID
	if s.ClientID != "" {
		clientID = s.ClientID
	}

	tok, err := p.pollDevice(ctx, disc, clientID, s.Pending.DeviceCode)
	switch {
	case errors.Is(err, errPending), errors.Is(err, errSlowDown):
		return pendingResponse(s.Pending), nil
	case errors.Is(err, errExpired), errors.Is(err, errSessionRevoked):
		_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { cur.Pending = nil; return nil })
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"device code abgelaufen (bycs-messenger.auth erneut aufrufen)")
	case errors.Is(err, errAccessDenied):
		_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { cur.Pending = nil; return nil })
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"login abgelehnt (Device-Login verweigert)")
	case err != nil:
		return nil, err
	}

	homeserver := p.homeserver()
	pendingDeviceID := ""
	if s.Pending != nil {
		pendingDeviceID = s.Pending.DeviceID
	}

	// Token zuerst sichern (der Device-Code ist jetzt verbraucht), dann
	// user_id/device_id vom Homeserver nachziehen.
	// Alte In-Memory-Session (anderes Gerät) verwerfen.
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
		cur.DeviceID = pendingDeviceID
		cur.Homeserver = homeserver
		cur.MasBase = masBase
		cur.ClientID = clientID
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
		deviceID = pendingDeviceID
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

	// Matrix-Session + Crypto best effort starten; der Token ist bereits
	// gespeichert, spätere Calls bauen die Session bei Bedarf neu auf.
	_, _ = p.ensureSession(ctx)

	return map[string]any{
		"authenticated": true,
		"user_id":       userID,
		"device_id":     deviceID,
	}, nil
}

// status meldet Login- und Verifikationsstatus und prüft die Session am Server.
func (p *Plugin) status(ctx context.Context, _ map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	authenticated := s.AccessToken != "" && s.UserID != "" && s.DeviceID != "" &&
		(s.RefreshToken != "" || s.ExpiresAt.IsZero() || time.Now().Before(s.ExpiresAt))
	checked := false
	if authenticated {
		// Am Server prüfen (inkl. gesperrtem Refresh): eine lokal vorhandene,
		// serverseitig widerrufene Session gilt nicht als angemeldet.
		if ts, serr := p.ensureSession(ctx); serr == nil {
			ts.mu.Lock()
			_, werr := ts.client.Whoami(ctx)
			ts.mu.Unlock()
			switch {
			case werr == nil:
				checked = true
			case isAuthFailure(werr):
				checked, authenticated = true, false
				ts.mu.Lock()
				ts.close()
				ts.mu.Unlock()
				p.dropSession(t)
				_, _ = p.updateSession(ctx, t, func(cur *storedSession) error { clearTokens(cur); return nil })
				if fresh, rerr := p.readSession(t); rerr == nil {
					s = fresh
				}
			}
		}
	}
	out := map[string]any{
		"authenticated": authenticated,
		"checked":       checked,
		"verified":      s.Verified,
		"backup":        s.BackupVersion != "",
		"user_id":       s.UserID,
		"device_id":     s.DeviceID,
	}
	if s.Pending != nil && time.Now().Before(s.Pending.ExpiresAt) {
		out["pending"] = true
		out["user_code"] = s.Pending.UserCode
		out["verification_uri_complete"] = s.Pending.VerificationURIComplete
		out["expires_at"] = s.Pending.ExpiresAt.Format(timeFormat)
		out["interval"] = s.Pending.Interval
	}
	return out, nil
}

// logout widerruft Tokens, stoppt Sync, schließt die DB und löscht die
// Tenant-Daten.
func (p *Plugin) logout(ctx context.Context, _ map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, _ := p.readSession(t)

	masBase := p.masBase()
	if s.MasBase != "" {
		masBase = s.MasBase
	}
	if s.AccessToken != "" || s.RefreshToken != "" {
		if disc, derr := p.discoveryFor(ctx, masBase); derr == nil {
			clientID := s.ClientID
			if clientID == "" {
				if reg, rerr := p.loadRegistration(masBase); rerr == nil && reg != nil {
					clientID = reg.ClientID
				}
			}
			if clientID != "" {
				if s.AccessToken != "" {
					_ = p.revoke(ctx, disc, clientID, s.AccessToken)
				}
				if s.RefreshToken != "" {
					_ = p.revoke(ctx, disc, clientID, s.RefreshToken)
				}
			}
		}
	}

	if ts := p.getSession(t); ts != nil {
		ts.mu.Lock()
		ts.close()
		ts.mu.Unlock()
		p.dropSession(t)
	}
	_ = os.RemoveAll(p.tenantDir(t))
	return map[string]any{"logged_out": true}, nil
}

// rooms listet beigetretene Räume inkl. State-Metadaten.
func (p *Plugin) rooms(ctx context.Context, _ map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client == nil {
		return nil, errNotAuthenticated
	}

	// Ein gefilterter /sync statt joined_rooms + /state je Raum (N+1, inkl.
	// kompletter Mitgliederlisten). Nur die benötigten State-Typen und das
	// letzte Nachrichten-Event (für Sortierung/Vorschau-Zeitstempel).
	// Der next_batch wird bewusst nicht gespeichert: To-Device-Events bleiben
	// so auf dem Server und gehen dem Crypto-Sync nicht verloren.
	resp, err := ts.client.FullSyncRequest(ctx, mautrix.ReqSync{Timeout: 0, FilterID: roomsFilter})
	if err != nil {
		if errors.Is(err, mautrix.MUnknownToken) || errors.Is(err, mautrix.MMissingToken) {
			return nil, p.matrixErrorAuto(ctx, err)
		}
		// Fallback: joined_rooms + /state je Raum (parallel, ohne State-Store-Writes).
		out, ferr := p.roomsViaState(ctx, ts)
		if ferr != nil {
			return nil, p.matrixErrorAuto(ctx, ferr)
		}
		out["source"] = "state"
		out["sync_error"] = truncateBody([]byte(err.Error()))
		return out, nil
	}
	type roomInfo struct {
		info   map[string]any
		lastTS int64
	}
	list := make([]roomInfo, 0, len(resp.Rooms.Join))
	for roomID, jr := range resp.Rooms.Join {
		info := map[string]any{
			"id":         roomID.String(),
			"name":       "",
			"topic":      "",
			"avatar_url": "",
			"encrypted":  false,
		}
		var lastTS int64
		apply := func(evts []*event.Event) {
			for _, evt := range evts {
				if evt.StateKey == nil {
					if evt.Timestamp > lastTS {
						lastTS = evt.Timestamp
					}
					continue
				}
				switch evt.Type {
				case event.StateRoomName:
					info["name"], _ = evt.Content.Raw["name"].(string)
				case event.StateTopic:
					info["topic"], _ = evt.Content.Raw["topic"].(string)
				case event.StateRoomAvatar:
					info["avatar_url"], _ = evt.Content.Raw["url"].(string)
				case event.StateEncryption:
					info["encrypted"] = true
				case event.StateCanonicalAlias:
					if info["name"] == "" {
						info["name"], _ = evt.Content.Raw["alias"].(string)
					}
				}
			}
		}
		apply(jr.State.Events)
		if jr.StateAfter != nil {
			apply(jr.StateAfter.Events)
		}
		apply(jr.Timeline.Events)
		if lastTS > 0 {
			info["last_activity"] = lastTS
		}
		list = append(list, roomInfo{info: info, lastTS: lastTS})
	}
	sort.Slice(list, func(a, b int) bool { return list[a].lastTS > list[b].lastTS })
	rooms := make([]any, 0, len(list))
	for _, r := range list {
		rooms = append(rooms, r.info)
	}
	return map[string]any{"count": len(rooms), "rooms": rooms}, nil
}

// messages lädt den Verlauf eines Raums und entschlüsselt Megolm-Events.
func (p *Plugin) messages(ctx context.Context, args map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	roomID := strings.TrimSpace(args["room_id"])
	if roomID == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`missing required param "room_id" (siehe bycs-messenger.rooms)`)
	}
	limit := 50
	if raw := strings.TrimSpace(args["limit"]); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n <= 0 {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
				`"limit" muss eine positive Zahl sein`)
		}
		limit = min(n, 500)
	}
	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client == nil || ts.mach == nil {
		return nil, errNotAuthenticated
	}
	// Ohne Backup-Schlüssel kommen Room-Keys nur per Sync (To-Device);
	// mit Backup-Schlüssel werden fehlende Keys gezielt nachgeladen.
	if ts.backupKey == nil {
		ts.startSyncLocked()
		ts.waitSynced(ctx, 5*time.Second)
	}

	// Serverseitig filtern: nur Nachrichten-Events, keine Member-/State-Events.
	filter := &mautrix.FilterPart{
		Types:           []event.Type{event.EventMessage, event.EventEncrypted, event.EventSticker},
		LazyLoadMembers: true,
	}
	resp, err := ts.client.Messages(ctx, id.RoomID(roomID), strings.TrimSpace(args["from"]), "",
		mautrix.DirectionBackward, filter, limit)
	if err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}

	evts, derrs := ts.decryptEvents(ctx, id.RoomID(roomID), resp.Chunk)
	chunk := make([]any, 0, len(evts))
	items := make([]map[string]any, len(evts))
	for i, evt := range evts {
		item := eventItem(roomID, resp.Chunk[i], evt, derrs[i])
		if item == nil {
			continue
		}
		items[i] = item
		chunk = append(chunk, item)
	}
	if dir := strings.TrimSpace(firstNonEmpty(args["dateien"], args["download_dir"], args["files_dir"])); dir != "" {
		ts.downloadAll(ctx, dir, evts, items)
	}
	return map[string]any{
		"room_id": roomID,
		"start":   resp.Start,
		"end":     resp.End,
		"chunk":   chunk,
	}, nil
}

// verifyRecovery entsperrt Secret Storage mit Passphrase oder Recovery-Key,
// verifiziert das Gerät (Cross-Signing) und speichert den Backup-Schlüssel.
// Passphrase/Recovery-Key selbst werden nie gespeichert.
func (p *Plugin) verifyRecovery(ctx context.Context, args map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	// Äußere Leerzeichen entfernen; die Wortabstände normalisiert
	// resolveSSSSKey (doppelte Leerzeichen/Zeilenumbrüche aus Copy & Paste).
	input := strings.TrimSpace(firstNonEmpty(args["key"], args["passphrase"], args["recovery_key"],
		args["schluessel"], args["recovery-key"], args["phrase"]))
	if input == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`missing required param "key" (Passphrase oder Recovery-Key)`)
	}
	fullImport, _ := strconv.ParseBool(strings.TrimSpace(args["full_import"]))

	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.mach == nil {
		return nil, errNotAuthenticated
	}

	key, kind, err := resolveSSSSKey(ctx, ts.mach, input)
	if err != nil {
		if isBadRecoveryKey(err) {
			return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
				"passphrase/recovery key falsch oder passt nicht zum Konto")
		}
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID, "secret storage nicht lesbar", err)
	}

	out := map[string]any{"key_type": kind}

	// 1) Gerät verifizieren (wie Element: Self-Signing-Key signiert das Gerät).
	verified := true
	if verr := ts.mach.FetchCrossSigningKeysFromSSSS(ctx, key); verr != nil {
		verified = false
		out["verify_error"] = truncateBody([]byte(verr.Error()))
	} else if verr := ts.mach.SignOwnDevice(ctx, ts.mach.OwnIdentity()); verr != nil {
		verified = false
		out["verify_error"] = truncateBody([]byte(verr.Error()))
	} else {
		_ = ts.mach.SignOwnMasterKey(ctx)
	}
	out["verified"] = verified

	// 2) Key-Backup entsperren (das ist, was alten Verlauf lesbar macht).
	info, berr := p.unlockBackup(ctx, ts, key)
	if berr != nil {
		out["backup"] = false
		out["backup_error"] = truncateBody([]byte(berr.Error()))
	} else {
		out["backup"] = true
		out["backup_version"] = string(info.Version)
		out["backup_keys"] = info.Count
		if fullImport {
			if ierr := ts.mach.GetAndStoreKeyBackup(ctx, info.Version, ts.backupKey); ierr != nil {
				out["import_error"] = truncateBody([]byte(ierr.Error()))
			} else {
				out["imported"] = true
			}
		}
	}
	if !verified && berr != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, pluginID,
			"weder verifizierung noch key-backup möglich", berr)
	}

	// Nur Verified/BackupVersion ändern; Tokens frisch aus der Datei lassen
	// (ein anderer Prozess kann inzwischen refresht haben).
	_, _ = p.updateSession(ctx, t, func(cur *storedSession) error {
		cur.Verified = cur.Verified || verified
		if berr == nil {
			cur.BackupVersion = string(info.Version)
		}
		return nil
	})

	return out, nil
}

// roomsViaState ist der Fallback für rooms: joined_rooms + GET /state je Raum,
// begrenzt parallel und als Raw-Request (mautrix' State() würde komplette
// Mitgliederlisten in den State-Store schreiben).
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (p *Plugin) roomsViaState(ctx context.Context, ts *tenantSession) (map[string]any, error) {
	joined, err := ts.client.JoinedRooms(ctx)
	if err != nil {
		return nil, err
	}
	infos := make([]map[string]any, len(joined.JoinedRooms))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, roomID := range joined.JoinedRooms {
		infos[i] = map[string]any{"id": roomID.String(), "name": "", "topic": "", "avatar_url": "", "encrypted": false}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var state []*event.Event
			if _, err := ts.client.MakeRequest(ctx, http.MethodGet,
				ts.client.BuildClientURL("v3", "rooms", roomID, "state"), nil, &state); err != nil {
				infos[i]["error"] = truncateBody([]byte(err.Error()))
				return
			}
			for _, evt := range state {
				switch evt.Type.Type {
				case event.StateRoomName.Type:
					infos[i]["name"], _ = evt.Content.Raw["name"].(string)
				case event.StateTopic.Type:
					infos[i]["topic"], _ = evt.Content.Raw["topic"].(string)
				case event.StateRoomAvatar.Type:
					infos[i]["avatar_url"], _ = evt.Content.Raw["url"].(string)
				case event.StateEncryption.Type:
					infos[i]["encrypted"] = true
				}
			}
		}()
	}
	wg.Wait()
	rooms := make([]any, len(infos))
	for i, info := range infos {
		rooms[i] = info
	}
	return map[string]any{"count": len(rooms), "rooms": rooms}, nil
}

// roomsFilter: nur Raum-Metadaten, keine Mitglieder, Presence, Account-Data
// oder Ephemeral-Events; Timeline auf das letzte Nachrichten-Event begrenzt.
const roomsFilter = `{"presence":{"types":[]},"account_data":{"types":[]},` +
	`"room":{"state":{"types":["m.room.name","m.room.topic","m.room.avatar","m.room.encryption","m.room.canonical_alias"],"lazy_load_members":true},` +
	`"timeline":{"limit":1,"types":["m.room.message","m.room.encrypted","m.sticker"]},` +
	`"ephemeral":{"types":[]},"account_data":{"types":[]},"include_leave":false}}`

// --- Hilfen ---

// requireTenant erzwingt einen expliziten Tenant. AuthParams() ist leer,
// deshalb kann der REST-Adapter den Header nicht generisch verlangen.
func requireTenant(ctx context.Context) (string, error) {
	t := tenant.FromContext(ctx)
	if t == tenant.Default {
		return "", coreerrors.New(coreerrors.CodeUnauthorized, pluginID, "tenant_required")
	}
	return t, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// requestedScope baut den OAuth-Scope für den Device-Login:
//   - Matrix-API-Scope ist Pflicht, sonst akzeptiert der Homeserver den
//     Access-Token nicht als Matrix-Token.
//   - Device-Scope bindet die Session an eine von uns erzeugte device_id
//     (MAS liefert ohne diesen Scope keine device_id zurück).
//   - "profile" wird entfernt: MAS' Default-Policy erlaubt es nicht und
//     lehnt den Authorization-Request sonst komplett ab.
func (p *Plugin) requestedScope(deviceID string) string {
	seen := map[string]bool{}
	parts := make([]string, 0, 4)
	add := func(scope string) {
		if scope == "" || seen[scope] {
			return
		}
		seen[scope] = true
		parts = append(parts, scope)
	}
	for _, scope := range strings.Fields(p.scope()) {
		switch {
		case scope == "profile":
			continue
		case strings.HasPrefix(scope, "urn:matrix:client:device:"),
			strings.HasPrefix(scope, "urn:matrix:org.matrix.msc2967.client:device:"):
			continue // wird durch die generierte device_id ersetzt
		default:
			add(scope)
		}
	}
	add("urn:matrix:client:api:*")
	if deviceID != "" {
		add("urn:matrix:client:device:" + deviceID)
	}
	return strings.Join(parts, " ")
}

// newDeviceID erzeugt eine MAS-konforme device_id (>= 10 Zeichen,
// a-z/A-Z/0-9/-).
func newDeviceID() (string, error) {
	raw := make([]byte, 9)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "SC" + strings.ToUpper(hex.EncodeToString(raw)), nil
}
