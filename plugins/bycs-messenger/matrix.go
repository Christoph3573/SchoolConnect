package bycsmessenger

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/dbutil"
	_ "modernc.org/sqlite"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/backup"
	"maunium.net/go/mautrix/crypto/ssss"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
	"maunium.net/go/mautrix/oauth"
	"maunium.net/go/mautrix/sqlstatestore"

	coreerrors "schoolconnect/internal/core/errors"
)

// errNotAuthenticated meldet eine fehlende Session (kein Token gespeichert).
var errNotAuthenticated = coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
	"nicht angemeldet (bycs-messenger.auth aufrufen)")

// pendingAuth ist der laufende Device-Code-Login eines Tenants.
type pendingAuth struct {
	DeviceCode              string    `json:"device_code,omitempty"`
	UserCode                string    `json:"user_code,omitempty"`
	VerificationURI         string    `json:"verification_uri,omitempty"`
	VerificationURIComplete string    `json:"verification_uri_complete,omitempty"`
	ExpiresAt               time.Time `json:"expires_at"`
	Interval                int       `json:"interval,omitempty"`
	Scope                   string    `json:"scope,omitempty"`
	DeviceID                string    `json:"device_id,omitempty"`

	// Authorization Code + PKCE
	Mode             string `json:"mode,omitempty"` // "authcode" (leer = device code)
	CodeVerifier     string `json:"code_verifier,omitempty"`
	State            string `json:"state,omitempty"`
	RedirectURI      string `json:"redirect_uri,omitempty"`
	AuthorizationURL string `json:"authorization_url,omitempty"`
}

// storedSession ist der persistente Zustand eines Tenants
// (<config>/bycs-messenger/<tenant>/session.json, 0600).
type storedSession struct {
	Homeserver   string    `json:"homeserver,omitempty"`
	MasBase      string    `json:"mas_base,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
	UserID       string    `json:"user_id,omitempty"`
	DeviceID     string    `json:"device_id,omitempty"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	Verified     bool      `json:"verified,omitempty"`
	// BackupVersion ist die verifizierte Key-Backup-Version; der zugehörige
	// Privatschlüssel liegt verschlüsselt im Crypto-Store (crypto_secrets).
	BackupVersion string       `json:"backup_version,omitempty"`
	Pending       *pendingAuth `json:"pending,omitempty"`
}

// tenantSession hält die laufende Matrix-Session (Client + Crypto-Store +
// Sync-Loop) eines Tenants.
type tenantSession struct {
	tenant string
	dir    string

	mu     sync.Mutex // Lifecycle + Handler-Zugriff
	tokens *tokenManager

	client *mautrix.Client
	mach   *crypto.OlmMachine
	rawDB  *sql.DB
	store  *crypto.SQLCryptoStore
	state  *sqlstatestore.SQLStateStore

	backupKey     *backup.MegolmBackupKey
	backupVersion id.KeyBackupVersion

	cancel   context.CancelFunc
	syncDone chan struct{}
	synced   chan struct{}
}

// --- Pfade ---

func configDir() string {
	if dir := strings.TrimSpace(os.Getenv("SCHOOLCONNECT_CONFIG_DIR")); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, ".config", "schoolconnect")
}

func (p *Plugin) pluginDir() string {
	return filepath.Join(configDir(), pluginID)
}

func (p *Plugin) tenantDir(t string) string {
	return filepath.Join(p.pluginDir(), t)
}

func (p *Plugin) sessionPath(t string) string {
	return filepath.Join(p.tenantDir(t), "session.json")
}

// --- Session-Datei ---

func (p *Plugin) readSession(t string) (storedSession, error) {
	raw, err := os.ReadFile(p.sessionPath(t))
	if errors.Is(err, os.ErrNotExist) {
		return storedSession{}, nil
	}
	if err != nil {
		return storedSession{}, coreerrors.Wrap(coreerrors.CodeInternal, pluginID,
			"session lesen fehlgeschlagen", err)
	}
	var s storedSession
	if err := json.Unmarshal(raw, &s); err != nil {
		return storedSession{}, coreerrors.Wrap(coreerrors.CodeInternal, pluginID,
			"session-datei unverständlich", err)
	}
	return s, nil
}

// writeSessionFile schreibt session.json atomar (tmp + rename, 0600).
// Aufrufer müssen withSessionLock halten (siehe updateSession).
func (p *Plugin) writeSessionFile(t string, s storedSession) error {
	if err := ensureDir(p.tenantDir(t)); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "session serialisieren fehlgeschlagen", err)
	}
	path := p.sessionPath(t)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "session schreiben fehlgeschlagen", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "session speichern fehlgeschlagen", err)
	}
	return nil
}

func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "session-ordner anlegen fehlgeschlagen", err)
	}
	return nil
}

// --- Session-Registry ---

func (p *Plugin) sessionFor(t string) *tenantSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	ts := p.sessions[t]
	if ts == nil {
		ts = &tenantSession{tenant: t, dir: p.tenantDir(t)}
		p.sessions[t] = ts
	}
	return ts
}

func (p *Plugin) getSession(t string) *tenantSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[t]
}

func (p *Plugin) dropSession(t string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sessions, t)
}

// --- Aufbau / Abbau ---

// ensureSession liefert die laufende Matrix-Session des Tenants und baut sie
// bei Bedarf aus session.json auf (inkl. Crypto-Store und Sync-Loop).
func (p *Plugin) ensureSession(ctx context.Context) (*tenantSession, error) {
	t, err := requireTenant(ctx)
	if err != nil {
		return nil, err
	}
	ts := p.sessionFor(t)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client != nil {
		return ts, nil
	}
	s, err := p.readSession(t)
	if err != nil {
		return nil, err
	}
	if s.AccessToken == "" {
		if s.Pending != nil && time.Now().Before(s.Pending.ExpiresAt) {
			return nil, coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
				"login noch nicht abgeschlossen: Link "+s.Pending.VerificationURIComplete+
					" im Browser bestätigen; der nächste Aufruf schließt den Login automatisch ab")
		}
		return nil, errNotAuthenticated
	}
	if err := p.startLocked(ctx, ts, s); err != nil {
		return nil, err
	}
	return ts, nil
}

// ensureSessionAuto ist wie ensureSession, aber bei fehlender/abgelaufener
// Session wird automatisch ein Device-Login gestartet bzw. ein laufender
// Login gepollt. So muss nach einem Revoke nicht manuell auth/auth-poll
// aufgerufen werden.
func (p *Plugin) ensureSessionAuto(ctx context.Context) (*tenantSession, error) {
	ts, err := p.ensureSession(ctx)
	if err != nil {
		if !isUnauthorized(err) && !isAuthFailure(err) {
			return nil, err
		}
		if rerr := p.reauth(ctx, err); rerr != nil {
			return nil, rerr
		}
		return p.ensureSession(ctx)
	}
	// Refresh vor dem eigentlichen Request: erkennt eine widerrufene Session
	// und erneuert den Token, bevor der Handler arbeitet.
	ts.mu.Lock()
	tm := ts.tokens
	ts.mu.Unlock()
	if tm == nil {
		return ts, nil
	}
	if _, terr := tm.Token(ctx, ""); terr != nil {
		if !isAuthFailure(terr) {
			return nil, matrixError(terr)
		}
		ts.mu.Lock()
		ts.close()
		ts.mu.Unlock()
		p.dropSession(ts.tenant)
		if rerr := p.reauth(ctx, terr); rerr != nil {
			return nil, rerr
		}
		return p.ensureSession(ctx)
	}
	return ts, nil
}

func (p *Plugin) startLocked(ctx context.Context, ts *tenantSession, s storedSession) error {
	if ts.client != nil {
		return nil
	}
	if s.UserID == "" || s.DeviceID == "" {
		return errNotAuthenticated
	}
	homeserver := s.Homeserver
	if homeserver == "" {
		homeserver = p.homeserver()
	}
	cli, err := mautrix.NewClient(homeserver, id.UserID(s.UserID), s.AccessToken)
	if err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "matrix-client bauen fehlgeschlagen", err)
	}
	cli.DeviceID = id.DeviceID(s.DeviceID)
	// Token-Refresh macht ausschließlich der tokenManager (prozessübergreifend
	// gesperrt); mautrix bekommt keinen Refresh-Token und refresht nie selbst.
	base := p.hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	ts.tokens = &tokenManager{p: p, tenant: ts.tenant, access: s.AccessToken, expiry: s.ExpiresAt}
	cli.Client = &http.Client{Transport: &authTransport{base: base, tm: ts.tokens}, Timeout: 0}
	cli.Log = zerolog.Nop()

	if err := p.openStores(ctx, ts, s); err != nil {
		return err
	}
	cli.StateStore = ts.state
	cli.Store = ts.store

	zl := zerolog.Nop()
	mach := crypto.NewOlmMachine(cli, &zl, ts.store, ts.state)
	if err := mach.Load(ctx); err != nil {
		ts.closeDB()
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "olm-account laden fehlgeschlagen", err)
	}
	ts.loadBackupKey(ctx, s.BackupVersion)
	if !mach.GetAccount().Shared {
		// Fehler sind hier nicht fatal: Räume/Verlauf funktionieren auch
		// ohne sofortiges Key-Sharing; der Sync versucht es erneut.
		_ = mach.ShareKeys(ctx, -1)
	}

	synced := make(chan struct{})
	var syncedOnce sync.Once
	markSynced := func() { syncedOnce.Do(func() { close(synced) }) }
	if ext, ok := cli.Syncer.(mautrix.ExtensibleSyncer); ok {
		ext.OnSync(func(ctx context.Context, resp *mautrix.RespSync, since string) bool {
			markSynced()
			return mach.ProcessSyncResponse(ctx, resp, since)
		})
		ext.OnEventType(event.StateMember, mach.HandleMemberEvent)
		ext.OnEventType(event.StateHistoryVisibility, mach.HandleHistoryVisibility)
		ext.OnEvent(cli.StateStoreSyncHandler)
	}

	ts.client = cli
	ts.mach = mach
	ts.synced = synced
	// Kein Dauer-Sync: rooms/messages arbeiten mit direkten API-Calls und dem
	// Key-Backup. Der Sync (To-Device-Room-Keys) startet nur bei Bedarf.
	return nil
}

// startSyncLocked startet den Sync-Loop einmalig (nur nötig, solange kein
// Backup-Schlüssel vorhanden ist). Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) startSyncLocked() {
	if ts.client == nil || ts.cancel != nil {
		return
	}
	syncCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ts.cancel = cancel
	ts.syncDone = done
	cli := ts.client
	go func() {
		defer close(done)
		_ = cli.SyncWithContext(syncCtx)
	}()
}

// openStores legt SQLite-State- und Crypto-Store des Tenants an (reines Go,
// ohne cgo: modernc.org/sqlite + goolm).
func (p *Plugin) openStores(ctx context.Context, ts *tenantSession, s storedSession) error {
	if err := os.MkdirAll(ts.dir, 0o700); err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "tenant-ordner anlegen fehlgeschlagen", err)
	}
	dbPath := filepath.Join(ts.dir, "crypto.db")
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	dsn := (&url.URL{Scheme: "file", Path: dbPath, RawQuery: q.Encode()}).String()

	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "crypto-db öffnen fehlgeschlagen", err)
	}
	// Eine Verbindung genügt und vermeidet SQLITE_BUSY zwischen Sync und Handlern.
	raw.SetMaxOpenConns(1)
	db, err := dbutil.NewWithDB(raw, "sqlite3")
	if err != nil {
		_ = raw.Close()
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "crypto-db initialisieren fehlgeschlagen", err)
	}

	zl := zerolog.Nop()
	dlog := dbutil.ZeroLogger(zl)
	state := sqlstatestore.NewSQLStateStore(db, dlog, false)
	if err := state.Upgrade(ctx); err != nil {
		_ = raw.Close()
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "state-store migrieren fehlgeschlagen", err)
	}

	pickle, err := p.pickleKey()
	if err != nil {
		_ = raw.Close()
		return err
	}
	accountID := s.UserID + "|" + s.DeviceID
	store := crypto.NewSQLCryptoStore(db, dlog, accountID, id.DeviceID(s.DeviceID), pickle)
	if err := store.DB.Upgrade(ctx); err != nil {
		_ = raw.Close()
		return coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "crypto-store migrieren fehlgeschlagen", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Chmod(dbPath+suffix, 0o600)
	}

	ts.rawDB = raw
	ts.store = store
	ts.state = state
	return nil
}

func (ts *tenantSession) closeDB() {
	if ts.rawDB != nil {
		_ = ts.rawDB.Close()
	}
	ts.rawDB = nil
	ts.store = nil
	ts.state = nil
}

// close stoppt Sync, schließt die DB und verwirft die In-Memory-Session.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) close() {
	if ts.cancel != nil {
		ts.cancel()
	}
	if ts.syncDone != nil {
		select {
		case <-ts.syncDone:
		case <-time.After(5 * time.Second):
		}
	}
	ts.closeDB()
	ts.client = nil
	ts.mach = nil
	ts.backupKey = nil
	ts.backupVersion = ""
	ts.cancel = nil
	ts.syncDone = nil
	ts.synced = nil
}

func (ts *tenantSession) waitSynced(ctx context.Context, d time.Duration) {
	if ts.synced == nil {
		return
	}
	select {
	case <-ts.synced:
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// oauthMetadata baut die MAS-Metadaten für den Token-Refresh. Bevorzugt die
// gecachte Registrierung; fällt sonst auf Discovery zurück.
func (p *Plugin) oauthMetadata(ctx context.Context, masBase, sessionClientID string) (*oauth.ServerMetadata, string) {
	clientID := sessionClientID
	if reg, err := p.loadRegistration(masBase); err == nil && reg != nil {
		if clientID == "" {
			clientID = reg.ClientID
		}
		if reg.TokenEndpoint != "" {
			return &oauth.ServerMetadata{
				Issuer:                      reg.Issuer,
				RegistrationEndpoint:        reg.RegistrationEndpoint,
				DeviceAuthorizationEndpoint: reg.DeviceAuthorizationEndpoint,
				RevocationEndpoint:          reg.RevocationEndpoint,
				TokenEndpoint:               reg.TokenEndpoint,
			}, clientID
		}
	}
	disc, err := p.discover(ctx, masBase)
	if err != nil {
		return nil, clientID
	}
	return &oauth.ServerMetadata{
		Issuer:                      disc.Issuer,
		RegistrationEndpoint:        disc.RegistrationEndpoint,
		DeviceAuthorizationEndpoint: disc.DeviceAuthorizationEndpoint,
		RevocationEndpoint:          disc.RevocationEndpoint,
		TokenEndpoint:               disc.TokenEndpoint,
	}, clientID
}

// --- Pickle-Key ---

func (p *Plugin) pickleKey() ([]byte, error) {
	if secret := strings.TrimSpace(os.Getenv("BYCS_MESSENGER_PICKLE_SECRET")); secret != "" {
		sum := sha256.Sum256([]byte(secret))
		return sum[:], nil
	}
	path := filepath.Join(p.pluginDir(), "pickle.key")
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
		if len(raw) == 32 {
			return raw, nil
		}
		sum := sha256.Sum256(raw)
		return sum[:], nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "pickle-key erzeugen fehlgeschlagen", err)
	}
	if err := os.MkdirAll(p.pluginDir(), 0o700); err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "konfigurationsordner anlegen fehlgeschlagen", err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "pickle-key speichern fehlgeschlagen", err)
	}
	return key, nil
}

// --- Hilfen ---

func matrixError(err error) error {
	if err == nil {
		return nil
	}
	if isAuthFailure(err) {
		return coreerrors.Wrap(coreerrors.CodeUnauthorized, pluginID,
			"session abgelaufen oder widerrufen: "+truncateBody([]byte(err.Error()))+
				" (der nächste Aufruf startet den Login automatisch)", err)
	}
	return coreerrors.Wrap(coreerrors.CodeUpstream, pluginID,
		"matrix-anfrage fehlgeschlagen: "+truncateBody([]byte(err.Error())), err)
}

// matrixErrorAuto reagiert auf eine abgelaufene/widerrufene Session: Es startet
// automatisch einen neuen Device-Login (oder schließt einen laufenden ab) und
// liefert den Login-Link als Fehlermeldung. Bei erfolgreicher Erneuerung muss
// der Aufrufer den Request wiederholen; der nächste Aufruf läuft dann durch.
func (p *Plugin) matrixErrorAuto(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if !isAuthFailure(err) {
		return matrixError(err)
	}
	// Nicht reauth-en, während der Aufrufer ts.mu hält: auth/ensureSession
	// würde denselben Mutex erneut anfordern (Deadlock). Der nächste Aufruf
	// läuft dann über ensureSessionAuto.
	if t, terr := requireTenant(ctx); terr == nil {
		if ts := p.getSession(t); ts != nil {
			if !ts.mu.TryLock() {
				return matrixError(err)
			}
			ts.mu.Unlock()
		}
	}
	if rerr := p.reauth(ctx, err); rerr != nil {
		return rerr
	}
	return coreerrors.New(coreerrors.CodeUnauthorized, pluginID,
		"session erneuert - bitte den aufruf wiederholen")
}

// isAuthFailure: Token vom Homeserver abgelehnt oder Refresh-Token ungültig
// (nicht: Netzwerkfehler beim Refresh).
func isAuthFailure(err error) bool {
	if errors.Is(err, mautrix.MUnknownToken) || errors.Is(err, mautrix.MMissingToken) || isRevoked(err) {
		return true
	}
	if errors.Is(err, mautrix.ErrFailedToRefreshToken) {
		msg := err.Error()
		return errors.Is(err, mautrix.ErrNoRefreshToken) || strings.Contains(msg, "invalid_grant") ||
			strings.Contains(msg, "invalid_token") || strings.Contains(msg, "invalid_client")
	}
	return false
}

func isBadRecoveryKey(err error) bool {
	if err == nil {
		return false
	}
	for _, target := range []error{
		ssss.ErrIncorrectSSSSKey,
		ssss.ErrInvalidRecoveryKey,
		ssss.ErrNoDefaultKeyID,
		ssss.ErrCorruptedKeyMetadata,
		ssss.ErrNoPassphrase,
		ssss.ErrUnsupportedPassphraseAlgorithm,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
