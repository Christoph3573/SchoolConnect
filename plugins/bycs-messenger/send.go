package bycsmessenger

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	_ "image/gif" // Bildmaße für m.image
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/attachment"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	coreerrors "schoolconnect/internal/core/errors"
)

// maxUploadBytes begrenzt einen einzelnen Upload (ByCS/Synapse-Limit liegt
// darunter oder gleich; größere Dateien lehnt der Server ohnehin ab).
const maxUploadBytes = 100 << 20

// send schickt eine Textnachricht und/oder eine Datei in einen Raum.
// In verschlüsselten Räumen wird mit Megolm verschlüsselt (Raumschlüssel
// werden vorher an alle Geräte der Mitglieder verteilt), Dateien werden
// clientseitig mit AES-256-CTR verschlüsselt hochgeladen.
func (p *Plugin) send(ctx context.Context, args map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	roomID := id.RoomID(strings.TrimSpace(firstNonEmpty(args["room_id"], args["room"], args["raum"])))
	if roomID == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`missing required param "room_id" (siehe bycs-messenger.rooms)`)
	}
	text := firstNonEmpty(args["text"], args["body"], args["message"], args["nachricht"])
	html := strings.TrimSpace(args["html"])
	replyTo := id.EventID(strings.TrimSpace(args["reply_to"]))
	txnID := strings.TrimSpace(args["txn_id"])

	file, err := loadUpload(args)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(text) == "" && file == nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`nichts zu senden: "text" und/oder "datei"/"datei_base64" angeben`)
	}
	if html != "" && strings.TrimSpace(text) == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`"html" braucht zusätzlich "text" (Klartext-Fallback)`)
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

	encrypted, err := ts.roomEncrypted(ctx, roomID)
	if err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}

	var sent []any
	relates := func() *event.RelatesTo {
		if replyTo == "" || len(sent) > 0 {
			return nil // Antwortbezug nur an der ersten Nachricht
		}
		return &event.RelatesTo{InReplyTo: &event.InReplyTo{EventID: replyTo}}
	}
	txn := func(suffix string) string {
		if txnID == "" {
			return ""
		}
		return txnID + suffix
	}

	if file != nil {
		content, err := ts.uploadFile(ctx, file, encrypted)
		if err != nil {
			return nil, p.matrixErrorAuto(ctx, err)
		}
		content.RelatesTo = relates()
		resp, err := ts.sendMessage(ctx, roomID, encrypted, content, txn("-file"))
		if err != nil {
			return nil, p.matrixErrorAuto(ctx, err)
		}
		sent = append(sent, map[string]any{
			"event_id": resp.EventID.String(),
			"kind":     "file",
			"file": map[string]any{
				"name":     file.name,
				"mimetype": file.mimetype,
				"size":     len(file.data),
			},
		})
	}
	if strings.TrimSpace(text) != "" {
		content := &event.MessageEventContent{MsgType: event.MsgText, Body: text}
		if html != "" {
			content.Format = event.FormatHTML
			content.FormattedBody = html
		}
		content.RelatesTo = relates()
		resp, err := ts.sendMessage(ctx, roomID, encrypted, content, txn(""))
		if err != nil {
			return nil, p.matrixErrorAuto(ctx, err)
		}
		sent = append(sent, map[string]any{"event_id": resp.EventID.String(), "kind": "text"})
	}
	return map[string]any{
		"room_id":   roomID.String(),
		"encrypted": encrypted,
		"sent":      sent,
	}, nil
}

// upload ist eine zu sendende Datei.
type upload struct {
	name     string
	mimetype string
	data     []byte
}

// loadUpload liest die Datei aus "datei" (Pfad, CLI) oder "datei_base64"
// (REST/MCP). Ohne beides: nil.
func loadUpload(args map[string]string) (*upload, error) {
	path := strings.TrimSpace(firstNonEmpty(args["datei"], args["file"], args["path"]))
	b64 := strings.TrimSpace(firstNonEmpty(args["datei_base64"], args["file_base64"]))
	name := strings.TrimSpace(firstNonEmpty(args["dateiname"], args["filename"]))
	if path == "" && b64 == "" {
		return nil, nil
	}
	if path != "" && b64 != "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`entweder "datei" oder "datei_base64" angeben, nicht beides`)
	}
	var data []byte
	if path != "" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, coreerrors.Wrap(coreerrors.CodeBadRequest, pluginID, "datei nicht lesbar", err)
		}
		if info.IsDir() {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, `"datei" ist ein Ordner`)
		}
		if info.Size() > maxUploadBytes {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, "datei zu groß (max. 100 MB)")
		}
		if data, err = os.ReadFile(path); err != nil {
			return nil, coreerrors.Wrap(coreerrors.CodeBadRequest, pluginID, "datei nicht lesbar", err)
		}
		if name == "" {
			name = filepath.Base(path)
		}
	} else {
		if base64.StdEncoding.DecodedLen(len(b64)) > maxUploadBytes+3 {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, "datei zu groß (max. 100 MB)")
		}
		var err error
		if data, err = base64.StdEncoding.DecodeString(b64); err != nil {
			if data, err = base64.RawStdEncoding.DecodeString(b64); err != nil {
				return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, `"datei_base64" ist kein gültiges Base64`)
			}
		}
		if name == "" {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, `"dateiname" ist bei "datei_base64" Pflicht`)
		}
	}
	if len(data) == 0 {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, "datei ist leer")
	}
	name = sanitizeFilename(name)
	mt := strings.TrimSpace(args["mimetype"])
	if mt == "" {
		mt = mime.TypeByExtension(strings.ToLower(filepath.Ext(name)))
	}
	if mt == "" {
		mt = http.DetectContentType(data)
	}
	return &upload{name: name, mimetype: mt, data: data}, nil
}

// msgTypeFor wählt den Matrix-Nachrichtentyp anhand des MIME-Typs.
func msgTypeFor(mimetype string) event.MessageType {
	switch {
	case strings.HasPrefix(mimetype, "image/"):
		return event.MsgImage
	case strings.HasPrefix(mimetype, "video/"):
		return event.MsgVideo
	case strings.HasPrefix(mimetype, "audio/"):
		return event.MsgAudio
	}
	return event.MsgFile
}

// uploadFile lädt die Datei hoch (in E2EE-Räumen vorher verschlüsselt) und
// baut den Nachrichteninhalt. Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) uploadFile(ctx context.Context, f *upload, encrypted bool) (*event.MessageEventContent, error) {
	info := &event.FileInfo{MimeType: f.mimetype, Size: len(f.data)}
	msgType := msgTypeFor(f.mimetype)
	if msgType == event.MsgImage {
		if cfg, _, err := image.DecodeConfig(bytes.NewReader(f.data)); err == nil {
			info.Width, info.Height = cfg.Width, cfg.Height
		}
	}
	content := &event.MessageEventContent{MsgType: msgType, Body: f.name, FileName: f.name, Info: info}
	if !encrypted {
		resp, err := ts.client.UploadBytesWithName(ctx, f.data, f.mimetype, f.name)
		if err != nil {
			return nil, err
		}
		content.URL = resp.ContentURI.CUString()
		return content, nil
	}
	ef := attachment.NewEncryptedFile()
	ef.EncryptInPlace(f.data)
	ciphertext := f.data
	resp, err := ts.client.UploadBytes(ctx, ciphertext, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	content.File = &event.EncryptedFileInfo{EncryptedFile: *ef, URL: resp.ContentURI.CUString()}
	return content, nil
}

// roomEncrypted fragt den m.room.encryption-State direkt ab (der lokale
// State-Store ist ohne Dauer-Sync nicht vollständig). mautrix legt das
// Ergebnis zugleich im State-Store ab (Rotations-Einstellungen für Megolm).
func (ts *tenantSession) roomEncrypted(ctx context.Context, roomID id.RoomID) (bool, error) {
	var content event.EncryptionEventContent
	err := ts.client.StateEvent(ctx, roomID, event.StateEncryption, "", &content)
	if errors.Is(err, mautrix.MNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return content.Algorithm != "", nil
}

// sendMessage schickt den Inhalt, in E2EE-Räumen Megolm-verschlüsselt.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) sendMessage(ctx context.Context, roomID id.RoomID, encrypted bool, content *event.MessageEventContent, txnID string) (*mautrix.RespSendEvent, error) {
	req := mautrix.ReqSendEvent{TransactionID: txnID}
	if !encrypted {
		return ts.client.SendMessageEvent(ctx, roomID, event.EventMessage, content, req)
	}
	if err := ts.shareRoomKey(ctx, roomID); err != nil {
		return nil, err
	}
	enc, err := ts.mach.EncryptMegolmEvent(ctx, roomID, event.EventMessage, content)
	if crypto.IsShareError(err) {
		if err = ts.shareRoomKey(ctx, roomID); err == nil {
			enc, err = ts.mach.EncryptMegolmEvent(ctx, roomID, event.EventMessage, content)
		}
	}
	if err != nil {
		return nil, err
	}
	return ts.client.SendMessageEvent(ctx, roomID, event.EventEncrypted, enc, req)
}

// shareRoomKey verteilt die ausgehende Megolm-Session an alle Geräte der
// Mitglieder (join + invite). Ohne Dauer-Sync sieht mautrix keine
// Mitgliederwechsel; deshalb wird die Session verworfen (rotiert), sobald
// jemand den Raum verlassen hat oder ein Gerät die Session noch nicht hat —
// Ausgetretene bekommen so keine neuen Schlüssel, Neue eine frische Session.
func (ts *tenantSession) shareRoomKey(ctx context.Context, roomID id.RoomID) error {
	// Bekannte Mitglieder VOR dem Abruf (Members aktualisiert den State-Store).
	previous, _ := ts.state.GetRoomJoinedOrInvitedMembers(ctx, roomID)
	resp, err := ts.client.Members(ctx, roomID)
	if err != nil {
		return err
	}
	members := make([]id.UserID, 0, len(resp.Chunk))
	current := map[id.UserID]bool{}
	for _, evt := range resp.Chunk {
		if evt.StateKey == nil {
			continue
		}
		membership, _ := evt.Content.Raw["membership"].(string)
		if membership != string(event.MembershipJoin) && membership != string(event.MembershipInvite) {
			continue
		}
		uid := id.UserID(*evt.StateKey)
		if !current[uid] {
			current[uid] = true
			members = append(members, uid)
		}
	}
	if sess, err := ts.store.GetOutboundGroupSession(ctx, roomID); err == nil && sess != nil && sess.Shared {
		if ts.membersChanged(ctx, sess.ID(), previous, current) {
			if err := ts.store.RemoveOutboundGroupSession(ctx, roomID); err != nil {
				return err
			}
		}
	}
	return ts.mach.ShareGroupSession(ctx, roomID, members)
}

// membersChanged: ein früheres Mitglied ist weg, oder ein (nicht
// gesperrtes) Gerät eines Mitglieds hat die Session noch nicht bekommen.
func (ts *tenantSession) membersChanged(ctx context.Context, sessionID id.SessionID, previous []id.UserID, current map[id.UserID]bool) bool {
	for _, uid := range previous {
		if !current[uid] {
			return true
		}
	}
	for uid := range current {
		devices, err := ts.store.GetDevices(ctx, uid)
		if err != nil {
			continue
		}
		for devID, dev := range devices {
			if uid == ts.client.UserID && devID == ts.client.DeviceID {
				continue // das eigene Gerät bekommt die Session nie
			}
			if dev.Trust == id.TrustStateBlacklisted {
				continue
			}
			if shared, err := ts.store.IsOutboundGroupSessionShared(ctx, uid, dev.IdentityKey, sessionID); err == nil && !shared {
				return true
			}
		}
	}
	return false
}
