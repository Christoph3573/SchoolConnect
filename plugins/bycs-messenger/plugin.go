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

	fileMu sync.Mutex // serialisiert session.json-Schreibzugriffe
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
	return "ByCS Messenger (Matrix): Device-Code-Login, Räume, Nachrichten (E2EE) und Recovery-Verifizierung."
}

// AuthParams bleibt leer: Device-Code-Login statt Passwort-Credentials.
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
			},
			Handler: p.messages,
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
	}
}

// --- Handler ---

// auth startet den Device-Code-Flow (oder meldet eine bestehende Session).
func (p *Plugin) auth(ctx context.Context, _ map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	if s.AccessToken != "" && s.UserID != "" && s.DeviceID != "" &&
		(s.RefreshToken != "" || s.ExpiresAt.IsZero() || time.Now().Before(s.ExpiresAt)) {
		return map[string]any{
			"authenticated": true,
			"user_id":       s.UserID,
			"device_id":     s.DeviceID,
		}, nil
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
		Scope:                   scope,
		DeviceID:                deviceID,
	}
	s.Pending = pending
	s.Homeserver = p.homeserver()
	s.MasBase = masBase
	s.ClientID = reg.ClientID
	if err := p.saveSession(t, s); err != nil {
		return nil, err
	}
	return map[string]any{
		"pending":                   true,
		"user_code":                 pending.UserCode,
		"verification_uri":          pending.VerificationURI,
		"verification_uri_complete": pending.VerificationURIComplete,
		"expires_at":                pending.ExpiresAt.Format(timeFormat),
		"interval":                  pending.Interval,
	}, nil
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
		s.Pending = nil
		_ = p.saveSession(t, s)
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
		return map[string]any{"pending": true}, nil
	case errors.Is(err, errExpired):
		s.Pending = nil
		_ = p.saveSession(t, s)
		return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
			"device code abgelaufen (bycs-messenger.auth erneut aufrufen)")
	case errors.Is(err, errAccessDenied):
		s.Pending = nil
		_ = p.saveSession(t, s)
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
	s.AccessToken = tok.AccessToken
	s.RefreshToken = tok.RefreshToken
	s.ExpiresAt = tokenExpiry(tok.ExpiresIn)
	s.UserID = ""
	s.DeviceID = pendingDeviceID
	s.Homeserver = homeserver
	s.MasBase = masBase
	s.ClientID = clientID
	s.Pending = nil
	s.Verified = false
	if err := p.saveSession(t, s); err != nil {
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
	s.UserID = userID
	s.DeviceID = deviceID
	if err := p.saveSession(t, s); err != nil {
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

// status meldet Login- und Verifikationsstatus (ohne Netzwerkzugriff).
func (p *Plugin) status(ctx context.Context, _ map[string]string) (any, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"authenticated": s.AccessToken != "" && s.UserID != "" && s.DeviceID != "" &&
			(s.RefreshToken != "" || s.ExpiresAt.IsZero() || time.Now().Before(s.ExpiresAt)),
		"verified":  s.Verified,
		"backup":    s.BackupVersion != "",
		"user_id":   s.UserID,
		"device_id": s.DeviceID,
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
	ts, err := p.ensureSession(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client == nil {
		return nil, errNotAuthenticated
	}

	resp, err := ts.client.JoinedRooms(ctx)
	if err != nil {
		return nil, matrixError(err)
	}
	rooms := make([]any, 0, len(resp.JoinedRooms))
	for _, roomID := range resp.JoinedRooms {
		info := map[string]any{
			"id":         roomID.String(),
			"name":       "",
			"topic":      "",
			"avatar_url": "",
			"encrypted":  false,
		}
		state, serr := ts.client.State(ctx, roomID)
		if serr == nil {
			if raw, ok := stateContent(state, event.StateRoomName); ok {
				info["name"], _ = raw["name"].(string)
			}
			if raw, ok := stateContent(state, event.StateTopic); ok {
				info["topic"], _ = raw["topic"].(string)
			}
			if raw, ok := stateContent(state, event.StateRoomAvatar); ok {
				info["avatar_url"], _ = raw["url"].(string)
			}
			info["encrypted"] = len(state[event.StateEncryption]) > 0
		}
		rooms = append(rooms, info)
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
	ts, err := p.ensureSession(ctx)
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
		ts.waitSynced(ctx, 5*time.Second)
	}

	resp, err := ts.client.Messages(ctx, id.RoomID(roomID), strings.TrimSpace(args["from"]), "",
		mautrix.DirectionBackward, nil, limit)
	if err != nil {
		return nil, matrixError(err)
	}

	chunk := make([]any, 0, len(resp.Chunk))
	tried := map[id.SessionID]bool{}
	for _, evt := range resp.Chunk {
		decrypted := false
		decryptErr := ""
		if evt.Type == event.EventEncrypted {
			if evt.RoomID == "" {
				evt.RoomID = id.RoomID(roomID)
			}
			if dec, derr := ts.decryptEvent(ctx, evt, tried); derr == nil {
				evt = dec
				decrypted = true
			} else {
				decryptErr = decryptErrorReason(derr)
			}
		}
		if evt.StateKey != nil {
			continue
		}
		body, _ := evt.Content.Raw["body"].(string)
		msgtype, _ := evt.Content.Raw["msgtype"].(string)
		if evt.Type != event.EventMessage && evt.Type != event.EventSticker &&
			evt.Type != event.EventEncrypted && body == "" {
			continue
		}
		evtRoom := evt.RoomID.String()
		if evtRoom == "" {
			evtRoom = roomID
		}
		item := map[string]any{
			"event_id":  evt.ID.String(),
			"room_id":   evtRoom,
			"sender":    evt.Sender.String(),
			"timestamp": evt.Timestamp,
			"type":      evt.Type.String(),
			"msgtype":   msgtype,
			"body":      body,
			"decrypted": decrypted,
		}
		if decryptErr != "" {
			item["decrypt_error"] = decryptErr
		}
		chunk = append(chunk, item)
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
	// Nur äußere Leerzeichen entfernen: die Passphrase ist wortgenau.
	input := strings.TrimSpace(firstNonEmpty(args["key"], args["passphrase"], args["recovery_key"],
		args["schluessel"], args["recovery-key"], args["phrase"]))
	if input == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`missing required param "key" (Passphrase oder Recovery-Key)`)
	}
	fullImport, _ := strconv.ParseBool(strings.TrimSpace(args["full_import"]))

	ts, err := p.ensureSession(ctx)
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

	ts.sessMu.Lock()
	ts.sess.Verified = ts.sess.Verified || verified
	if berr == nil {
		ts.sess.BackupVersion = string(info.Version)
	}
	s := ts.sess
	ts.sessMu.Unlock()
	_ = p.saveSession(t, s)

	return out, nil
}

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
