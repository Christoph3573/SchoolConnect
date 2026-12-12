//go:build goolm

package bycsmessenger

import (
	"net/http/httptest"
	"testing"

	"maunium.net/go/mautrix/id"
)

func TestReadMarksLatestEvent(t *testing.T) {
	f := newFakeChat(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, _ := newTestSession(t, srv.URL)

	res, err := p.read(tenantCtx("42"), map[string]string{"room_id": testRoom.String()})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	out := res.(map[string]any)
	if out["read"] != true || out["event_id"] != "$latest" || out["fully_read"] != true {
		t.Fatalf("unerwartete antwort: %#v", out)
	}
	if f.receipts[testRoom.String()] != id.EventID("$latest") {
		t.Fatalf("kein m.read-Receipt gesetzt: %#v", f.receipts)
	}
	if len(f.readMarker) != 1 || f.readMarker[0]["m.fully_read"] != "$latest" {
		t.Fatalf("Fully-Read-Marker fehlt: %#v", f.readMarker)
	}
}

func TestReadUsesExplicitEvent(t *testing.T) {
	f := newFakeChat(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, _ := newTestSession(t, srv.URL)

	res, err := p.read(tenantCtx("42"), map[string]string{"room_id": testRoom.String(), "event_id": "$gesehen"})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	out := res.(map[string]any)
	if out["event_id"] != "$gesehen" {
		t.Fatalf("event_id nicht übernommen: %#v", out)
	}
	if f.receipts[testRoom.String()] != id.EventID("$gesehen") {
		t.Fatalf("falsches Receipt: %#v", f.receipts)
	}
}

func TestReadRequiresRoom(t *testing.T) {
	p := New(nil)
	if _, err := p.read(tenantCtx("42"), map[string]string{}); err == nil {
		t.Fatal("leere room_id muss abgelehnt werden")
	}
}
