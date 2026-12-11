package bycsmessenger

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	coreerrors "schoolconnect/internal/core/errors"
)

// Anhänge im ByCS Messenger sind Matrix-Media:
//   - unverschlüsselte Räume: content.url = mxc://…
//   - verschlüsselte Räume: content.file = {url, key (JWK), iv, hashes.sha256}
//     → Download (authentifiziert, /_matrix/client/v1/media/download/…),
//     SHA-256 prüfen, AES-256-CTR entschlüsseln.

// maxMediaBytes begrenzt einen einzelnen Download (Speicherschutz).
const maxMediaBytes = 200 << 20

// mediaInfo beschreibt den Anhang einer Nachricht.
type mediaInfo struct {
	content   *event.MessageEventContent
	mxc       id.ContentURI
	encrypted bool
	name      string
	mimetype  string
	size      int
}

// isMediaMsgType: Nachrichtentypen mit Datei-Anhang.
func isMediaMsgType(mt string) bool {
	switch event.MessageType(mt) {
	case event.MsgFile, event.MsgImage, event.MsgVideo, event.MsgAudio:
		return true
	}
	return false
}

// extractMedia liest den Anhang aus einem (entschlüsselten) Nachrichten-Event.
func extractMedia(evt *event.Event) (*mediaInfo, bool) {
	if evt == nil || (evt.Type != event.EventMessage && evt.Type != event.EventSticker) {
		return nil, false
	}
	raw, err := json.Marshal(evt.Content.Raw)
	if err != nil {
		return nil, false
	}
	var mc event.MessageEventContent
	if err := json.Unmarshal(raw, &mc); err != nil {
		return nil, false
	}
	if evt.Type == event.EventMessage && !isMediaMsgType(string(mc.MsgType)) {
		return nil, false
	}
	mi := &mediaInfo{content: &mc}
	urlStr := mc.URL
	if mc.File != nil {
		urlStr = mc.File.URL
		mi.encrypted = true
	}
	mxc, err := urlStr.Parse()
	if err != nil || mxc.IsEmpty() {
		return nil, false
	}
	mi.mxc = mxc
	mi.name = mc.FileName
	if mi.name == "" {
		mi.name = mc.Body
	}
	if mc.Info != nil {
		mi.mimetype = mc.Info.MimeType
		mi.size = mc.Info.Size
	}
	if mi.name == "" {
		mi.name = mxc.FileID + extensionFor(mi.mimetype)
	}
	mi.name = sanitizeFilename(mi.name)
	return mi, true
}

// describe liefert die Anhang-Metadaten für messages.
func (mi *mediaInfo) describe() map[string]any {
	return map[string]any{
		"name":      mi.name,
		"mimetype":  mi.mimetype,
		"size":      mi.size,
		"mxc":       mi.mxc.String(),
		"encrypted": mi.encrypted,
	}
}

// fetchMedia lädt einen Anhang und entschlüsselt ihn bei Bedarf.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) fetchMedia(ctx context.Context, mi *mediaInfo) ([]byte, error) {
	resp, err := ts.client.Download(ctx, mi.mxc)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMediaBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxMediaBytes {
		return nil, fmt.Errorf("datei größer als %d MB", maxMediaBytes>>20)
	}
	if mi.encrypted {
		plain, derr := mi.content.File.DecryptInPlaceReturn(data)
		if derr != nil {
			return nil, fmt.Errorf("anhang entschlüsseln: %w", derr)
		}
		data = plain
	}
	return data, nil
}

// download lädt den Anhang einer einzelnen Nachricht.
func (p *Plugin) download(ctx context.Context, args map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	roomID := strings.TrimSpace(firstNonEmpty(args["room_id"], args["room"], args["raum"]))
	eventID := strings.TrimSpace(firstNonEmpty(args["event_id"], args["event"]))
	if roomID == "" || eventID == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`"room_id" und "event_id" angeben (event_id aus messages, Feld file)`)
	}
	asBase64, _ := strconv.ParseBool(strings.TrimSpace(args["base64"]))

	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client == nil || ts.mach == nil {
		return nil, errNotAuthenticated
	}

	evt, err := ts.client.GetEvent(ctx, id.RoomID(roomID), id.EventID(eventID))
	if err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}
	evts, derrs := ts.decryptEvents(ctx, id.RoomID(roomID), []*event.Event{evt})
	if derrs[0] != nil {
		return nil, coreerrors.New(coreerrors.CodeUpstream, pluginID,
			"nachricht nicht entschlüsselbar: "+decryptErrorReason(derrs[0]))
	}
	mi, ok := extractMedia(evts[0])
	if !ok {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, "nachricht enthält keinen anhang")
	}
	data, err := ts.fetchMedia(ctx, mi)
	if err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}

	out := mi.describe()
	out["event_id"] = eventID
	out["room_id"] = roomID
	out["bytes"] = len(data)
	if asBase64 {
		out["content_base64"] = base64.StdEncoding.EncodeToString(data)
		return out, nil
	}
	path, err := writeDownload(strings.TrimSpace(firstNonEmpty(args["ziel"], args["output"], args["out"])), mi.name, data)
	if err != nil {
		return nil, err
	}
	out["ziel"] = path
	return out, nil
}

// downloadAll speichert alle Anhänge einer messages-Seite in dir.
// Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) downloadAll(ctx context.Context, dir string, evts []*event.Event, items []map[string]any) {
	for i, evt := range evts {
		if items[i] == nil {
			continue
		}
		mi, ok := extractMedia(evt)
		if !ok {
			continue
		}
		file, _ := items[i]["file"].(map[string]any)
		if file == nil {
			continue
		}
		data, err := ts.fetchMedia(ctx, mi)
		if err != nil {
			file["error"] = truncateBody([]byte(err.Error()))
			continue
		}
		path, err := writeDownload(dir+string(os.PathSeparator), mi.name, data)
		if err != nil {
			file["error"] = truncateBody([]byte(err.Error()))
			continue
		}
		file["ziel"] = path
		file["bytes"] = len(data)
	}
}

// writeDownload schreibt data nach ziel: "" → aktueller Ordner, Ordner (oder
// Pfad mit abschließendem /) → Ordner/name, sonst Pfad als Datei. Vorhandene
// Dateien werden nicht überschrieben (name (2).ext …). Rechte 0600: Anhänge
// stammen aus privaten, Ende-zu-Ende-verschlüsselten Chats.
func writeDownload(ziel, name string, data []byte) (string, error) {
	var path string
	switch {
	case ziel == "":
		path = name
	case strings.HasSuffix(ziel, "/") || strings.HasSuffix(ziel, string(os.PathSeparator)):
		path = filepath.Join(ziel, name)
	default:
		if st, err := os.Stat(ziel); err == nil && st.IsDir() {
			path = filepath.Join(ziel, name)
		} else {
			path = ziel
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "zielordner anlegen fehlgeschlagen", err)
	}
	path = uniquePath(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "datei schreiben fehlgeschlagen", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "datei schreiben fehlgeschlagen", err)
	}
	if err := f.Close(); err != nil {
		return "", coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "datei schreiben fehlgeschlagen", err)
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return path, nil
}

func uniquePath(path string) string {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return path
	}
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s (%d)%s", base, n, ext)
		if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate
		}
	}
}

func sanitizeFilename(name string) string {
	// Nur den letzten Pfadteil behalten (auch bei Windows-Trennern), keine
	// Traversal-Komponenten.
	name = strings.ReplaceAll(strings.ReplaceAll(name, "\x00", ""), "\\", "/")
	name = filepath.Base(name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" {
		return "datei"
	}
	if len(name) > 200 {
		ext := filepath.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		name = name[:200-len(ext)] + ext
	}
	return name
}

func extensionFor(mimetype string) string {
	if mimetype == "" {
		return ""
	}
	if exts, err := mime.ExtensionsByType(mimetype); err == nil && len(exts) > 0 {
		return exts[0]
	}
	return ""
}
