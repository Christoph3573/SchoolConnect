//go:build goolm

package bycsmessenger

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/backup"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/crypto/ssss"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// fakeHomeserver bildet die Endpunkte nach, die der ByCS-Web-Client laut
// HAR-Mitschnitt für Passphrase → SSSS → Key-Backup → Decrypt nutzt.
type fakeHomeserver struct {
	t          *testing.T
	ssssKey    *ssss.Key
	backupKey  *backup.MegolmBackupKey
	roomID     id.RoomID
	sessionID  id.SessionID
	backupData *backup.EncryptedSessionData[backup.MegolmSessionData]
	keyFetches int
}

func (f *fakeHomeserver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if p, err := url.PathUnescape(r.URL.EscapedPath()); err == nil {
		path = p
	}
	write := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case strings.HasSuffix(path, "/account_data/m.secret_storage.default_key"):
		write(map[string]string{"key": f.ssssKey.ID})
	case strings.HasSuffix(path, "/account_data/m.secret_storage.key."+f.ssssKey.ID):
		write(f.ssssKey.Metadata)
	case strings.HasSuffix(path, "/account_data/m.megolm_backup.v1"):
		enc := f.ssssKey.Encrypt("m.megolm_backup.v1", f.backupKey.Bytes())
		write(map[string]any{"encrypted": map[string]any{f.ssssKey.ID: enc}})
	case strings.HasSuffix(path, "/room_keys/version"):
		write(map[string]any{
			"algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
			"version":   "1",
			"count":     1,
			"etag":      "1",
			"auth_data": map[string]any{
				"public_key": base64.RawStdEncoding.EncodeToString(f.backupKey.PublicKey().Bytes()),
				"signatures": map[string]any{},
			},
		})
	case strings.HasSuffix(path, "/room_keys/keys/"+f.roomID.String()+"/"+f.sessionID.String()):
		f.keyFetches++
		write(map[string]any{
			"first_message_index": 0,
			"forwarded_count":     0,
			"is_verified":         false,
			"session_data":        f.backupData,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
		write(map[string]string{"errcode": "M_NOT_FOUND", "error": "not found: " + path})
	}
}

func TestPassphraseUnlocksBackupAndDecrypts(t *testing.T) {
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	ctx := context.Background()
	const passphrase = "apfel birne kirsche pflaume"

	ssssKey, err := ssss.NewKey(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	// Schnellere KDF für den Test; ByCS nutzt 500 000 Runden.
	ssssKey.Metadata.Passphrase.Iterations = 1000
	raw, err := ssssKey.Metadata.Passphrase.GetKey(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	ssssKey, err = ssss.WrapKey(raw, ssssKey.Metadata.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	backupKey, err := backup.NewMegolmBackupKey()
	if err != nil {
		t.Fatal(err)
	}

	// Ein "fremdes" Gerät verschlüsselt eine Nachricht und sichert den Room-Key im Backup.
	roomID := id.RoomID("!room:messenger.bycs.de")
	out, err := olm.NewOutboundGroupSession()
	if err != nil {
		t.Fatal(err)
	}
	igs, err := olm.NewInboundGroupSession([]byte(out.Key()))
	if err != nil {
		t.Fatal(err)
	}
	exported, err := igs.Export(0)
	if err != nil {
		t.Fatal(err)
	}
	senderKey := id.SenderKey("c2VuZGVya2V5c2VuZGVya2V5c2VuZGVya2V5c2VuZGU")
	plain, _ := json.Marshal(map[string]any{
		"room_id": roomID,
		"type":    "m.room.message",
		"content": map[string]any{"msgtype": "m.text", "body": "Hallo aus dem Verlauf"},
	})
	cipher, err := out.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	backupData, err := backup.EncryptSessionData(backupKey, backup.MegolmSessionData{
		Algorithm:  id.AlgorithmMegolmV1,
		SenderKey:  senderKey,
		SessionKey: string(exported),
	})
	if err != nil {
		t.Fatal(err)
	}

	fake := &fakeHomeserver{t: t, ssssKey: ssssKey, backupKey: backupKey, roomID: roomID,
		sessionID: out.ID(), backupData: backupData}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	p := New(nil)
	s := storedSession{UserID: "@test:messenger.bycs.de", DeviceID: "SCTESTDEVICE"}
	ts := &tenantSession{tenant: "42", dir: p.tenantDir("42")}
	if err := p.openStores(ctx, ts, s); err != nil {
		t.Fatal(err)
	}
	defer ts.closeDB()
	cli, err := mautrix.NewClient(srv.URL, id.UserID(s.UserID), "token")
	if err != nil {
		t.Fatal(err)
	}
	cli.DeviceID = id.DeviceID(s.DeviceID)
	cli.StateStore, cli.Store = ts.state, ts.store
	zl := zerolog.Nop()
	ts.client = cli
	ts.mach = crypto.NewOlmMachine(cli, &zl, ts.store, ts.state)
	if err := ts.mach.Load(ctx); err != nil {
		t.Fatal(err)
	}

	// Falsche Passphrase wird abgelehnt.
	if _, _, err := resolveSSSSKey(ctx, ts.mach, "falsche worte hier"); err == nil || !isBadRecoveryKey(err) {
		t.Fatalf("falsche passphrase: erwartet bad-key-fehler, bekommen %v", err)
	}
	key, kind, err := resolveSSSSKey(ctx, ts.mach, passphrase)
	if err != nil || kind != keyKindPassphrase {
		t.Fatalf("resolveSSSSKey: kind=%q err=%v", kind, err)
	}
	// Recovery-Key derselben SSSS funktioniert ebenfalls.
	if _, kind, err := resolveSSSSKey(ctx, ts.mach, key.RecoveryKey()); err != nil || kind != keyKindRecoveryKey {
		t.Fatalf("recovery key: kind=%q err=%v", kind, err)
	}
	// Copy & Paste des 4-Wort-Schlüssels erzeugt leicht doppelte Leerzeichen
	// oder Umbrüche; die Verifikation muss trotzdem gelingen.
	for _, variant := range []string{
		"apfel  birne kirsche pflaume",
		" apfel\tbirne\nkirsche  pflaume ",
	} {
		if _, kind, err := resolveSSSSKey(ctx, ts.mach, variant); err != nil || kind != keyKindPassphrase {
			t.Fatalf("variant %q: kind=%q err=%v", variant, kind, err)
		}
	}
	if _, err := p.unlockBackup(ctx, ts, key); err != nil {
		t.Fatalf("unlockBackup: %v", err)
	}

	evt := &event.Event{
		Type:   event.EventEncrypted,
		RoomID: roomID,
		ID:     "$evt",
		Sender: "@lehrer:messenger.bycs.de",
		Content: event.Content{VeryRaw: mustJSON(t, map[string]any{
			"algorithm":  id.AlgorithmMegolmV1,
			"sender_key": senderKey,
			"device_id":  "OTHER",
			"session_id": out.ID(),
			"ciphertext": string(cipher),
		})},
	}
	_ = json.Unmarshal(evt.Content.VeryRaw, &evt.Content.Raw)

	// Zweite Nachricht derselben Megolm-Session: darf keinen zweiten Abruf auslösen.
	plain2, _ := json.Marshal(map[string]any{
		"room_id": roomID,
		"type":    "m.room.message",
		"content": map[string]any{"msgtype": "m.text", "body": "Zweite Nachricht"},
	})
	cipher2, err := out.Encrypt(plain2)
	if err != nil {
		t.Fatal(err)
	}
	evt2 := &event.Event{Type: event.EventEncrypted, ID: "$evt2", Sender: "@lehrer:messenger.bycs.de",
		Content: event.Content{VeryRaw: mustJSON(t, map[string]any{
			"algorithm":  id.AlgorithmMegolmV1,
			"sender_key": senderKey,
			"device_id":  "OTHER",
			"session_id": out.ID(),
			"ciphertext": string(cipher2),
		})}}
	_ = json.Unmarshal(evt2.Content.VeryRaw, &evt2.Content.Raw)
	plainEvt := &event.Event{Type: event.EventMessage, ID: "$plain", Content: event.Content{Raw: map[string]any{"body": "unverschlüsselt"}}}

	decs, errs := ts.decryptEvents(ctx, roomID, []*event.Event{evt2, plainEvt, evt})
	for i, err := range errs {
		if err != nil {
			t.Fatalf("decryptEvents[%d]: %v", i, err)
		}
	}
	for i, want := range []string{"Zweite Nachricht", "unverschlüsselt", "Hallo aus dem Verlauf"} {
		if body, _ := decs[i].Content.Raw["body"].(string); body != want {
			t.Fatalf("klartext[%d] = %q, erwartet %q", i, body, want)
		}
	}
	if fake.keyFetches != 1 {
		t.Fatalf("erwartet genau 1 backup-abruf, bekommen %d", fake.keyFetches)
	}

	// Gespeicherter Backup-Schlüssel überlebt einen Neustart (ohne Passphrase).
	ts.backupKey = nil
	ts.loadBackupKey(ctx, "1")
	if ts.backupKey == nil || ts.backupVersion != "1" {
		t.Fatal("backup-schlüssel nicht aus crypto-store geladen")
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
