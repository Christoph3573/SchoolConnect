//go:build goolm

package bycsmessenger

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/attachment"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

func TestEncryptedAttachmentDownload(t *testing.T) {
	plain := []byte("%PDF-1.4 Elternbrief Klassenfahrt")
	ef := attachment.NewEncryptedFile()
	cipher := append([]byte(nil), plain...)
	ef.EncryptInPlace(cipher)

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_matrix/client/v1/media/download/messenger.bycs.de/abc123" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits++
		_, _ = w.Write(cipher)
	}))
	defer srv.Close()

	cli, err := mautrix.NewClient(srv.URL, "@test:messenger.bycs.de", "token")
	if err != nil {
		t.Fatal(err)
	}
	ts := &tenantSession{client: cli}

	fileJSON, _ := json.Marshal(struct {
		*attachment.EncryptedFile
		URL string `json:"url"`
	}{ef, "mxc://messenger.bycs.de/abc123"})
	var fileMap map[string]any
	_ = json.Unmarshal(fileJSON, &fileMap)
	evt := &event.Event{Type: event.EventMessage, ID: "$f", RoomID: "!r:messenger.bycs.de",
		Content: event.Content{Raw: map[string]any{
			"msgtype":  "m.file",
			"body":     "../../Elternbrief.pdf",
			"filename": "../../Elternbrief.pdf",
			"info":     map[string]any{"mimetype": "application/pdf", "size": len(plain)},
			"file":     fileMap,
		}}}

	mi, ok := extractMedia(evt)
	if !ok || !mi.encrypted || mi.name != "Elternbrief.pdf" || mi.mxc != (id.ContentURI{Homeserver: "messenger.bycs.de", FileID: "abc123"}) {
		t.Fatalf("extractMedia: ok=%v %+v", ok, mi)
	}
	data, err := ts.fetchMedia(context.Background(), mi)
	if err != nil {
		t.Fatalf("fetchMedia: %v", err)
	}
	if !bytes.Equal(data, plain) {
		t.Fatalf("klartext falsch: %q", data)
	}

	dir := t.TempDir()
	items := []map[string]any{{"file": mi.describe()}}
	ts.downloadAll(context.Background(), dir, []*event.Event{evt}, items)
	ts.downloadAll(context.Background(), dir, []*event.Event{evt}, []map[string]any{{"file": mi.describe()}})
	for _, name := range []string{"Elternbrief.pdf", "Elternbrief (2).pdf"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%s: err=%v inhalt=%q", name, err, got)
		}
		if st, _ := os.Stat(filepath.Join(dir, name)); st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: rechte %v, erwartet 0600", name, st.Mode().Perm())
		}
	}

	// Manipulierter Ciphertext muss an der Hash-Prüfung scheitern.
	cipher[0] ^= 0xff
	if _, err := ts.fetchMedia(context.Background(), mi); err == nil {
		t.Fatal("manipulierte datei wurde akzeptiert")
	}

	// Unverschlüsselte Textnachricht ist kein Anhang.
	if _, ok := extractMedia(&event.Event{Type: event.EventMessage, Content: event.Content{Raw: map[string]any{"msgtype": "m.text", "body": "hi"}}}); ok {
		t.Fatal("textnachricht als anhang erkannt")
	}
}
