package bycsmessenger

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/backup"
	"maunium.net/go/mautrix/crypto/ssss"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// Key-Backup-Zugriff wie im offiziellen ByCS-Web-Client (Element):
//
//	Passphrase/Recovery-Key ─▶ SSSS-Key ─▶ m.megolm_backup.v1 (Backup-Privatschlüssel)
//	m.room.encrypted ohne Session ─▶ GET /room_keys/keys/{room}/{session} ─▶ Import ─▶ Decrypt
//
// Der Backup-Privatschlüssel wird mit dem Pickle-Key verschlüsselt im
// Crypto-Store abgelegt, damit Passphrase/Recovery-Key nur einmal nötig sind.

const (
	keyKindRecoveryKey = "recovery_key"
	keyKindPassphrase  = "passphrase"
)

// errNoBackup: Konto hat kein (unterstütztes) Key-Backup.
var errNoBackup = errors.New("kein key-backup auf dem server")

// resolveSSSSKey leitet aus der Nutzereingabe den SSSS-Schlüssel ab. Erst als
// Recovery-Key (Base58, 12×4 Zeichen), sonst als Passphrase (PBKDF2-SHA512
// mit Salt/Iterationen aus den Key-Metadaten; ByCS nutzt 500 000 Runden).
func resolveSSSSKey(ctx context.Context, mach *crypto.OlmMachine, input string) (*ssss.Key, string, error) {
	if mach == nil || mach.SSSS == nil {
		return nil, "", errNotAuthenticated
	}
	keyID, keyData, err := mach.SSSS.GetDefaultKeyData(ctx)
	if err != nil {
		return nil, "", err
	}
	key, rerr := keyData.VerifyRecoveryKey(keyID, input)
	if rerr == nil || (errors.Is(rerr, ssss.ErrUnverifiableKey) && key != nil) {
		return key, keyKindRecoveryKey, nil
	}
	if keyData.Passphrase == nil {
		return nil, "", rerr
	}
	key, perr := keyData.VerifyPassphrase(keyID, input)
	if perr != nil {
		return nil, "", perr
	}
	return key, keyKindPassphrase, nil
}

// unlockBackup holt den Backup-Privatschlüssel aus SSSS, prüft ihn gegen die
// aktuelle Backup-Version (auth_data.public_key) und speichert ihn lokal.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (p *Plugin) unlockBackup(ctx context.Context, ts *tenantSession, key *ssss.Key) (*mautrix.RespRoomKeysVersion[backup.MegolmAuthData], error) {
	raw, err := ts.mach.SSSS.GetDecryptedAccountData(ctx, event.AccountDataMegolmBackupKey, key)
	if err != nil {
		return nil, fmt.Errorf("backup-schlüssel aus secret storage: %w", err)
	}
	bk, err := backup.MegolmBackupKeyFromBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("backup-schlüssel ungültig: %w", err)
	}
	info, err := ts.mach.GetAndVerifyLatestKeyBackupVersion(ctx, bk)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, errNoBackup
	}
	if err := ts.store.PutSecret(ctx, id.SecretMegolmBackupV1, base64.StdEncoding.EncodeToString(raw)); err != nil {
		return nil, fmt.Errorf("backup-schlüssel speichern: %w", err)
	}
	ts.backupKey = bk
	ts.backupVersion = info.Version
	return info, nil
}

// loadBackupKey lädt einen früher gespeicherten Backup-Schlüssel (best effort).
// Die Version wird lazy beim ersten Nachladen ermittelt.
func (ts *tenantSession) loadBackupKey(ctx context.Context, version string) {
	if ts.store == nil {
		return
	}
	enc, err := ts.store.GetSecret(ctx, id.SecretMegolmBackupV1)
	if err != nil || enc == "" {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return
	}
	bk, err := backup.MegolmBackupKeyFromBytes(raw)
	if err != nil {
		return
	}
	ts.backupKey = bk
	ts.backupVersion = id.KeyBackupVersion(version)
}

// fetchRoomKey lädt genau eine Megolm-Session aus dem Key-Backup und
// importiert sie (ein HTTP-Call, ~60 ms statt Komplett-Download).
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) fetchRoomKey(ctx context.Context, roomID id.RoomID, sessionID id.SessionID) error {
	if ts.backupKey == nil {
		return errNoBackup
	}
	if ts.backupVersion == "" {
		info, err := ts.mach.GetAndVerifyLatestKeyBackupVersion(ctx, ts.backupKey)
		if err != nil {
			return err
		}
		if info == nil {
			return errNoBackup
		}
		ts.backupVersion = info.Version
	}
	resp, err := ts.client.GetKeyBackupForRoomAndSession(ctx, ts.backupVersion, roomID, sessionID)
	if err != nil {
		return err
	}
	data, err := resp.SessionData.Decrypt(ts.backupKey)
	if err != nil {
		return err
	}
	_, err = ts.mach.ImportRoomKeyFromBackup(ctx, ts.backupVersion, roomID, sessionID, data)
	return err
}

// decryptEvent entschlüsselt ein m.room.encrypted-Event. Fehlt die Session
// lokal, wird sie einmal pro Request aus dem Key-Backup nachgeladen.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) decryptEvent(ctx context.Context, evt *event.Event, tried map[id.SessionID]bool) (*event.Event, error) {
	_ = evt.Content.ParseRaw(evt.Type)
	dec, err := ts.mach.DecryptMegolmEvent(ctx, evt)
	if err == nil || !errors.Is(err, crypto.ErrNoSessionFound) || ts.backupKey == nil {
		return dec, err
	}
	content, ok := evt.Content.Parsed.(*event.EncryptedEventContent)
	if !ok || content.SessionID == "" || tried[content.SessionID] {
		return nil, err
	}
	tried[content.SessionID] = true
	if ferr := ts.fetchRoomKey(ctx, evt.RoomID, content.SessionID); ferr != nil {
		return nil, fmt.Errorf("%w; backup: %w", err, ferr)
	}
	return ts.mach.DecryptMegolmEvent(ctx, evt)
}

// decryptErrorReason macht Entschlüsselungsfehler für Clients lesbar.
func decryptErrorReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, mautrix.MNotFound):
		return "key_not_in_backup"
	case errors.Is(err, crypto.ErrNoSessionFound):
		if strings.Contains(err.Error(), "backup:") {
			return "backup_fetch_failed: " + truncateBody([]byte(err.Error()))
		}
		return "no_key (verify-recovery mit Passphrase/Recovery-Key ausführen)"
	default:
		return truncateBody([]byte(err.Error()))
	}
}
