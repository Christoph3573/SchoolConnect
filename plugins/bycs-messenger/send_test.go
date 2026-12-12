//go:build goolm

package bycsmessenger

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

const (
	testRoom = id.RoomID("!klasse:messenger.bycs.de")
	meUser   = id.UserID("@test:messenger.bycs.de")
	bobUser  = id.UserID("@bob:messenger.bycs.de")
)

// fakeChat ist ein Mini-Homeserver mit genug E2EE-Endpunkten, damit zwei
// echte Olm-Machines (Plugin und "Bob") verschlüsselt miteinander reden.
type fakeChat struct {
	t  *testing.T
	mu sync.Mutex

	users      map[string]id.UserID // access token → user
	deviceKeys map[id.UserID]map[id.DeviceID]json.RawMessage
	otks       map[id.UserID]map[id.DeviceID]map[string]json.RawMessage
	toDevice   map[id.UserID][]map[string]any
	timeline   []map[string]any // noch nicht abgeholte Raum-Events
	sent       []map[string]any // alle gesendeten Raum-Events
	uploads    [][]byte
	receipts   map[string]id.EventID // roomID → zuletzt quittiertes Event
	readMarker []map[string]any      // Bodies von /read_markers
	encrypted  bool
	members    []id.UserID
	seq        int
}

func newFakeChat(t *testing.T) *fakeChat {
	return &fakeChat{
		t:          t,
		users:      map[string]id.UserID{"me": meUser, "bob": bobUser},
		deviceKeys: map[id.UserID]map[id.DeviceID]json.RawMessage{},
		otks:       map[id.UserID]map[id.DeviceID]map[string]json.RawMessage{},
		toDevice:   map[id.UserID][]map[string]any{},
		receipts:   map[string]id.EventID{},
		encrypted:  true,
		members:    []id.UserID{meUser, bobUser},
	}
}

func (f *fakeChat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	if p, err := url.PathUnescape(r.URL.EscapedPath()); err == nil {
		path = p
	}
	user := f.users[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	body, _ := io.ReadAll(r.Body)
	write := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	notFound := func() {
		w.WriteHeader(http.StatusNotFound)
		write(map[string]string{"errcode": "M_NOT_FOUND", "error": "not found: " + path})
	}
	switch {
	case strings.HasSuffix(path, "/keys/upload"):
		var req struct {
			DeviceKeys  json.RawMessage            `json:"device_keys"`
			OneTimeKeys map[string]json.RawMessage `json:"one_time_keys"`
		}
		_ = json.Unmarshal(body, &req)
		var dk struct {
			DeviceID id.DeviceID `json:"device_id"`
		}
		if len(req.DeviceKeys) > 0 {
			_ = json.Unmarshal(req.DeviceKeys, &dk)
			if f.deviceKeys[user] == nil {
				f.deviceKeys[user] = map[id.DeviceID]json.RawMessage{}
			}
			f.deviceKeys[user][dk.DeviceID] = req.DeviceKeys
		}
		for devID := range f.deviceKeys[user] {
			if f.otks[user] == nil {
				f.otks[user] = map[id.DeviceID]map[string]json.RawMessage{}
			}
			if f.otks[user][devID] == nil {
				f.otks[user][devID] = map[string]json.RawMessage{}
			}
			for k, v := range req.OneTimeKeys {
				f.otks[user][devID][k] = v
			}
		}
		write(map[string]any{"one_time_key_counts": map[string]int{"signed_curve25519": 50}})
	case strings.HasSuffix(path, "/keys/query"):
		var req struct {
			DeviceKeys map[id.UserID]any `json:"device_keys"`
		}
		_ = json.Unmarshal(body, &req)
		out := map[id.UserID]map[id.DeviceID]json.RawMessage{}
		for u := range req.DeviceKeys {
			out[u] = f.deviceKeys[u]
			if out[u] == nil {
				out[u] = map[id.DeviceID]json.RawMessage{}
			}
		}
		write(map[string]any{"device_keys": out, "failures": map[string]any{}})
	case strings.HasSuffix(path, "/keys/claim"):
		var req struct {
			OneTimeKeys map[id.UserID]map[id.DeviceID]string `json:"one_time_keys"`
		}
		_ = json.Unmarshal(body, &req)
		out := map[id.UserID]map[id.DeviceID]map[string]json.RawMessage{}
		for u, devs := range req.OneTimeKeys {
			out[u] = map[id.DeviceID]map[string]json.RawMessage{}
			for d := range devs {
				for k, v := range f.otks[u][d] {
					out[u][d] = map[string]json.RawMessage{k: v}
					delete(f.otks[u][d], k)
					break
				}
			}
		}
		write(map[string]any{"one_time_keys": out, "failures": map[string]any{}})
	case strings.Contains(path, "/sendToDevice/"):
		parts := strings.Split(path, "/")
		evtType := parts[len(parts)-2]
		var req struct {
			Messages map[id.UserID]map[id.DeviceID]json.RawMessage `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		for u, devs := range req.Messages {
			for _, content := range devs {
				f.toDevice[u] = append(f.toDevice[u], map[string]any{"type": evtType, "sender": user, "content": content})
			}
		}
		write(map[string]any{})
	case strings.HasSuffix(path, "/state/m.room.encryption/") || strings.HasSuffix(path, "/state/m.room.encryption"):
		if !f.encrypted {
			notFound()
			return
		}
		write(map[string]any{"algorithm": id.AlgorithmMegolmV1})
	case strings.HasSuffix(path, "/rooms/"+testRoom.String()+"/members"):
		chunk := []any{}
		for _, m := range f.members {
			chunk = append(chunk, map[string]any{
				"type": "m.room.member", "state_key": m, "sender": m, "event_id": "$m-" + string(m),
				"room_id": testRoom, "content": map[string]any{"membership": "join"},
			})
		}
		write(map[string]any{"chunk": chunk})
	case strings.Contains(path, "/rooms/"+testRoom.String()+"/messages"):
		evt := map[string]any{
			"type": "m.room.message", "sender": meUser, "event_id": "$latest",
			"origin_server_ts": 1700000000000, "content": map[string]any{"msgtype": "m.text", "body": "x"},
		}
		if len(f.sent) > 0 {
			evt = f.sent[len(f.sent)-1]
		}
		write(map[string]any{"start": "s", "end": "e", "chunk": []any{evt}})
	case strings.Contains(path, "/rooms/"+testRoom.String()+"/receipt/"):
		parts := strings.Split(path, "/")
		f.receipts[testRoom.String()] = id.EventID(parts[len(parts)-1])
		write(map[string]any{})
	case strings.HasSuffix(path, "/rooms/"+testRoom.String()+"/read_markers"):
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		f.readMarker = append(f.readMarker, req)
		write(map[string]any{})
	case strings.HasSuffix(path, "/upload"):
		f.uploads = append(f.uploads, body)
		write(map[string]any{"content_uri": fmt.Sprintf("mxc://messenger.bycs.de/up%d", len(f.uploads))})
	case strings.Contains(path, "/rooms/"+testRoom.String()+"/send/"):
		parts := strings.Split(path, "/")
		evtType := parts[len(parts)-2]
		f.seq++
		evt := map[string]any{
			"type": evtType, "sender": user, "event_id": fmt.Sprintf("$e%d", f.seq),
			"origin_server_ts": 1700000000000 + f.seq, "content": json.RawMessage(body),
		}
		f.sent = append(f.sent, evt)
		f.timeline = append(f.timeline, evt)
		write(map[string]any{"event_id": evt["event_id"]})
	case strings.HasSuffix(path, "/sync"):
		since := r.URL.Query().Get("since")
		resp := map[string]any{"next_batch": fmt.Sprintf("s%d", f.seq+1)}
		if since != "" {
			resp["to_device"] = map[string]any{"events": f.toDevice[user]}
			f.toDevice[user] = nil
			resp["rooms"] = map[string]any{"join": map[string]any{
				testRoom.String(): map[string]any{"timeline": map[string]any{"events": f.timeline}},
			}}
			f.timeline = nil
		}
		write(resp)
	default:
		notFound()
	}
}

// newTestSession baut eine Plugin-Session (SQLite-Crypto-Store) gegen srv.
func newTestSession(t *testing.T, srvURL string) (*Plugin, *tenantSession) {
	t.Helper()
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	ctx := context.Background()
	p := New(nil)
	s := storedSession{UserID: meUser.String(), DeviceID: "SCTESTDEVICE"}
	ts := &tenantSession{tenant: "42", dir: p.tenantDir("42")}
	if err := p.openStores(ctx, ts, s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ts.closeDB)
	cli, err := mautrix.NewClient(srvURL, meUser, "me")
	if err != nil {
		t.Fatal(err)
	}
	cli.DeviceID = id.DeviceID(s.DeviceID)
	cli.StateStore, cli.Store = ts.state, ts.store
	cli.Log = zerolog.Nop()
	zl := zerolog.Nop()
	ts.client = cli
	ts.mach = crypto.NewOlmMachine(cli, &zl, ts.store, ts.state)
	if err := ts.mach.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ts.mach.ShareKeys(ctx, -1); err != nil {
		t.Fatal(err)
	}
	p.sessions["42"] = ts
	return p, ts
}

// newBob baut das Gegenüber mit eigener Olm-Machine (In-Memory-Stores).
func newBob(t *testing.T, p *Plugin, srvURL string) (*mautrix.Client, *crypto.OlmMachine) {
	t.Helper()
	ctx := context.Background()
	bs := storedSession{UserID: bobUser.String(), DeviceID: "BOBDEVICE"}
	bts := &tenantSession{tenant: "bob", dir: p.tenantDir("bob")}
	if err := p.openStores(ctx, bts, bs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bts.closeDB)
	cli, err := mautrix.NewClient(srvURL, bobUser, "bob")
	if err != nil {
		t.Fatal(err)
	}
	cli.DeviceID = "BOBDEVICE"
	cli.Log = zerolog.Nop()
	cli.StateStore, cli.Store = bts.state, bts.store
	_ = bts.state.SetEncryptionEvent(ctx, testRoom, &event.EncryptionEventContent{Algorithm: id.AlgorithmMegolmV1})
	zl := zerolog.Nop()
	mach := crypto.NewOlmMachine(cli, &zl, bts.store, bts.state)
	if err := mach.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mach.ShareKeys(ctx, -1); err != nil {
		t.Fatal(err)
	}
	return cli, mach
}

// bobReceives verarbeitet Bobs To-Device-Nachrichten und entschlüsselt
// die gesendeten Raum-Events.
func bobReceives(t *testing.T, f *fakeChat, mach *crypto.OlmMachine) []*event.Event {
	t.Helper()
	ctx := context.Background()
	f.mu.Lock()
	toDevice := f.toDevice[bobUser]
	f.toDevice[bobUser] = nil
	sent := append([]map[string]any(nil), f.sent...)
	f.mu.Unlock()
	if len(toDevice) == 0 {
		t.Fatal("bob hat keinen raumschlüssel per to-device bekommen")
	}
	for _, raw := range toDevice {
		var evt event.Event
		if err := json.Unmarshal(mustJSON(t, raw), &evt); err != nil {
			t.Fatal(err)
		}
		evt.Type.Class = event.ToDeviceEventType
		if err := evt.Content.ParseRaw(evt.Type); err != nil {
			t.Fatal(err)
		}
		mach.HandleToDeviceEvent(ctx, &evt)
	}
	var out []*event.Event
	for _, raw := range sent {
		var evt event.Event
		if err := json.Unmarshal(mustJSON(t, raw), &evt); err != nil {
			t.Fatal(err)
		}
		evt.RoomID = testRoom
		if evt.Type != event.EventEncrypted {
			t.Fatalf("event %s im E2EE-raum unverschlüsselt gesendet (type %s)", evt.ID, evt.Type.Type)
		}
		if err := evt.Content.ParseRaw(evt.Type); err != nil {
			t.Fatal(err)
		}
		dec, err := mach.DecryptMegolmEvent(ctx, &evt)
		if err != nil {
			t.Fatalf("bob kann %s nicht entschlüsseln: %v", evt.ID, err)
		}
		out = append(out, dec)
	}
	return out
}

func TestSendEncryptedTextAndFile(t *testing.T) {
	f := newFakeChat(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, _ := newTestSession(t, srv.URL)
	_, bobMach := newBob(t, p, srv.URL)

	file := []byte("Elternbrief: Wandertag am Freitag")
	res, err := p.send(tenantCtx("42"), map[string]string{
		"room_id":      testRoom.String(),
		"text":         "Hallo Bob",
		"reply_to":     "$vorher",
		"datei_base64": base64.StdEncoding.EncodeToString(file),
		"dateiname":    "../brief.txt",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	out := res.(map[string]any)
	if out["encrypted"] != true || len(out["sent"].([]any)) != 2 {
		t.Fatalf("unerwartete antwort: %#v", out)
	}
	if len(f.uploads) != 1 || strings.Contains(string(f.uploads[0]), "Wandertag") {
		t.Fatal("anhang wurde nicht (verschlüsselt) hochgeladen")
	}

	decs := bobReceives(t, f, bobMach)
	if len(decs) != 2 {
		t.Fatalf("erwartet 2 nachrichten, bekommen %d", len(decs))
	}
	// 1) Datei: Bob lädt den Ciphertext und entschlüsselt ihn mit content.file.
	fileEvt := decs[0]
	mi, ok := extractMedia(fileEvt)
	if !ok || !mi.encrypted || mi.name != "brief.txt" || mi.mimetype != "text/plain; charset=utf-8" {
		t.Fatalf("datei-event unerwartet: ok=%v %#v", ok, mi)
	}
	plain, err := mi.content.File.DecryptInPlaceReturn(append([]byte(nil), f.uploads[0]...))
	if err != nil || string(plain) != string(file) {
		t.Fatalf("anhang nicht entschlüsselbar: %v", err)
	}
	if item := eventItem(testRoom.String(), fileEvt, fileEvt, nil); item["reply_to"] != "$vorher" {
		t.Fatalf("antwortbezug fehlt an erster nachricht: %#v", item)
	}
	// 2) Text, ohne zweiten Antwortbezug.
	item := eventItem(testRoom.String(), decs[1], decs[1], nil)
	if item["body"] != "Hallo Bob" || item["reply_to"] != nil {
		t.Fatalf("text-event unerwartet: %#v", item)
	}

	// Zweite Nachricht: dieselbe Megolm-Session, kein neues Key-Sharing.
	if _, err := p.send(tenantCtx("42"), map[string]string{"room_id": testRoom.String(), "text": "noch was"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	extra := len(f.toDevice[bobUser])
	f.mu.Unlock()
	if extra != 0 {
		t.Fatalf("unveränderte mitglieder: erwartet kein neues key-sharing, %d to-device", extra)
	}

	// Mitglied verlässt den Raum: neue Session, Bob bekommt nichts mehr.
	f.mu.Lock()
	f.members = []id.UserID{meUser}
	f.mu.Unlock()
	if _, err := p.send(tenantCtx("42"), map[string]string{"room_id": testRoom.String(), "text": "geheim"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	last := f.sent[len(f.sent)-1]
	f.mu.Unlock()
	var lastEvt event.Event
	_ = json.Unmarshal(mustJSON(t, last), &lastEvt)
	lastEvt.RoomID = testRoom
	_ = lastEvt.Content.ParseRaw(lastEvt.Type)
	if _, err := bobMach.DecryptMegolmEvent(context.Background(), &lastEvt); err == nil {
		t.Fatal("ausgetretenes mitglied kann neue nachricht entschlüsseln")
	}
}

func TestSendPlainRoomAndValidation(t *testing.T) {
	f := newFakeChat(t)
	f.encrypted = false
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, _ := newTestSession(t, srv.URL)

	if _, err := p.send(tenantCtx("42"), map[string]string{"room_id": testRoom.String()}); err == nil {
		t.Fatal("leere nachricht muss abgelehnt werden")
	}
	if _, err := p.send(tenantCtx("42"), map[string]string{"room_id": testRoom.String(), "datei_base64": "aGFsbG8="}); err == nil {
		t.Fatal("datei_base64 ohne dateiname muss abgelehnt werden")
	}
	res, err := p.send(tenantCtx("42"), map[string]string{
		"room_id": testRoom.String(), "text": "*hi*", "html": "<em>hi</em>", "txn_id": "abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.(map[string]any)["encrypted"] != false || f.sent[0]["type"] != "m.room.message" {
		t.Fatalf("unverschlüsselter raum: %#v / %#v", res, f.sent[0])
	}
	var content map[string]any
	_ = json.Unmarshal(f.sent[0]["content"].(json.RawMessage), &content)
	if content["formatted_body"] != "<em>hi</em>" || content["format"] != "org.matrix.custom.html" {
		t.Fatalf("html fehlt: %#v", content)
	}
}

func TestReceiveDecryptsNewMessages(t *testing.T) {
	f := newFakeChat(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	p, _ := newTestSession(t, srv.URL)
	bobCli, bobMach := newBob(t, p, srv.URL)
	ctx := tenantCtx("42")

	// Erster Aufruf: nur Cursor.
	res, err := p.receive(ctx, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	first := res.(map[string]any)
	if first["initial"] != true || first["next_batch"] == "" {
		t.Fatalf("initialer receive: %#v", first)
	}

	// Bob schreibt verschlüsselt in den Raum.
	bg := context.Background()
	if err := bobMach.ShareGroupSession(bg, testRoom, []id.UserID{meUser, bobUser}); err != nil {
		t.Fatalf("bob share: %v", err)
	}
	enc, err := bobMach.EncryptMegolmEvent(bg, testRoom, event.EventMessage,
		&event.MessageEventContent{MsgType: event.MsgText, Body: "Hausaufgabe: S. 42"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobCli.SendMessageEvent(bg, testRoom, event.EventEncrypted, enc); err != nil {
		t.Fatal(err)
	}

	res, err = p.receive(ctx, map[string]string{"since": first["next_batch"].(string), "timeout": "0"})
	if err != nil {
		t.Fatal(err)
	}
	out := res.(map[string]any)
	events := out["events"].([]any)
	if len(events) != 1 {
		t.Fatalf("erwartet 1 event, bekommen %#v", out)
	}
	item := events[0].(map[string]any)
	if item["body"] != "Hausaufgabe: S. 42" || item["decrypted"] != true || item["sender"] != bobUser.String() {
		t.Fatalf("event nicht entschlüsselt: %#v", item)
	}
	if item["room_id"] != testRoom.String() {
		t.Fatalf("room_id fehlt: %#v", item)
	}
}
