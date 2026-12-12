package bycsmessenger

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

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
	var lastErr error
	for _, candidate := range keyCandidates(input) {
		key, rerr := keyData.VerifyRecoveryKey(keyID, candidate)
		if rerr == nil || (errors.Is(rerr, ssss.ErrUnverifiableKey) && key != nil) {
			return key, keyKindRecoveryKey, nil
		}
		lastErr = rerr
		if keyData.Passphrase == nil {
			continue
		}
		key, perr := keyData.VerifyPassphrase(keyID, candidate)
		if perr == nil {
			return key, keyKindPassphrase, nil
		}
		lastErr = perr
	}
	return nil, "", lastErr
}

// keyCandidates liefert die Eingabevarianten für die SSSS-Prüfung. Der
// 4-Wort-Schlüssel besteht aus vier Wörtern, die der ByCS-Client mit einem
// Leerzeichen verbindet; beim Einfügen entstehen leicht doppelte Leerzeichen
// oder Zeilenumbrüche. Deshalb wird zusätzlich eine Variante mit auf einzelne
// Leerzeichen normalisierten Wortabständen geprüft. Die unveränderte Eingabe
// bleibt erste Wahl, damit eine Passphrase mit absichtlichen Leerzeichen
// weiterhin exakt funktioniert.
func keyCandidates(input string) []string {
	raw := strings.TrimSpace(input)
	candidates := []string{raw}
	if collapsed := strings.Join(strings.Fields(raw), " "); collapsed != raw {
		candidates = append(candidates, collapsed)
	}
	return candidates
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

// restoreRoomKeys lädt fehlende Megolm-Sessions gezielt aus dem Key-Backup
// (GET /room_keys/keys/{room}/{session}, ~60 ms je Call). HTTP + Backup-
// Entschlüsselung laufen parallel, der Import in SQLite seriell.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) restoreRoomKeys(ctx context.Context, roomID id.RoomID, sessionIDs []id.SessionID) map[id.SessionID]error {
	errs := make(map[id.SessionID]error, len(sessionIDs))
	fail := func(err error) map[id.SessionID]error {
		for _, sid := range sessionIDs {
			errs[sid] = err
		}
		return errs
	}
	if ts.backupKey == nil {
		return fail(errNoBackup)
	}
	if ts.backupVersion == "" {
		info, err := ts.mach.GetAndVerifyLatestKeyBackupVersion(ctx, ts.backupKey)
		if err != nil {
			return fail(err)
		}
		if info == nil {
			return fail(errNoBackup)
		}
		ts.backupVersion = info.Version
	}

	type fetched struct {
		data *backup.MegolmSessionData
		err  error
	}
	results := make([]fetched, len(sessionIDs))
	sem := make(chan struct{}, backupFetchConcurrency)
	var wg sync.WaitGroup
	for i, sid := range sessionIDs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			resp, err := ts.client.GetKeyBackupForRoomAndSession(ctx, ts.backupVersion, roomID, sid)
			if err != nil {
				results[i].err = err
				return
			}
			results[i].data, results[i].err = resp.SessionData.Decrypt(ts.backupKey)
		}()
	}
	wg.Wait()

	for i, sid := range sessionIDs {
		if results[i].err != nil {
			errs[sid] = results[i].err
			continue
		}
		if _, err := ts.mach.ImportRoomKeyFromBackup(ctx, ts.backupVersion, roomID, sid, results[i].data); err != nil {
			errs[sid] = err
		}
	}
	return errs
}

const backupFetchConcurrency = 8

// decryptEvents entschlüsselt alle m.room.encrypted-Events eines Raums. Erst
// mit lokalen Sessions; fehlende Sessions werden gesammelt, in einem Rutsch aus
// dem Key-Backup geholt und die betroffenen Events erneut entschlüsselt.
// Nicht verschlüsselte Events werden unverändert durchgereicht.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) decryptEvents(ctx context.Context, roomID id.RoomID, evts []*event.Event) ([]*event.Event, []error) {
	out := make([]*event.Event, len(evts))
	errs := make([]error, len(evts))
	sessions := make([]id.SessionID, len(evts))
	var missing []id.SessionID
	seen := map[id.SessionID]bool{}

	for i, evt := range evts {
		out[i] = evt
		if evt.Type != event.EventEncrypted {
			continue
		}
		if evt.RoomID == "" {
			evt.RoomID = roomID
		}
		_ = evt.Content.ParseRaw(evt.Type)
		if c, ok := evt.Content.Parsed.(*event.EncryptedEventContent); ok {
			sessions[i] = c.SessionID
		}
		dec, err := ts.mach.DecryptMegolmEvent(ctx, evt)
		if err == nil {
			out[i] = dec
			continue
		}
		errs[i] = err
		if sid := sessions[i]; sid != "" && errors.Is(err, crypto.ErrNoSessionFound) && !seen[sid] {
			seen[sid] = true
			missing = append(missing, sid)
		}
	}
	if len(missing) == 0 || ts.backupKey == nil {
		return out, errs
	}

	restoreErrs := ts.restoreRoomKeys(ctx, roomID, missing)
	for i, evt := range evts {
		if errs[i] == nil || !errors.Is(errs[i], crypto.ErrNoSessionFound) || sessions[i] == "" {
			continue
		}
		if rerr := restoreErrs[sessions[i]]; rerr != nil {
			errs[i] = fmt.Errorf("%w; backup: %w", errs[i], rerr)
			continue
		}
		if dec, err := ts.mach.DecryptMegolmEvent(ctx, evt); err == nil {
			out[i], errs[i] = dec, nil
		} else {
			errs[i] = err
		}
	}
	return out, errs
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
