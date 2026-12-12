package bycsmessenger

import (
	"encoding/json"
	"testing"

	"maunium.net/go/mautrix"
)

func TestBuildFoldersTree(t *testing.T) {
	state := func(typ, key string, content map[string]any) map[string]any {
		return map[string]any{"type": typ, "state_key": key, "sender": "@admin:x", "event_id": "$" + typ + key, "content": content}
	}
	msg := func(ts int64) map[string]any {
		return map[string]any{"type": "m.room.message", "sender": "@a:x", "event_id": "$m", "origin_server_ts": ts,
			"content": map[string]any{"msgtype": "m.text", "body": "x"}}
	}
	via := map[string]any{"via": []any{"messenger.bycs.de"}}
	raw := map[string]any{
		"next_batch": "s1",
		"account_data": map[string]any{"events": []any{
			map[string]any{"type": "m.direct", "content": map[string]any{"@lehrer:x": []any{"!dm"}}},
		}},
		"rooms": map[string]any{
			"join": map[string]any{
				"!schule": map[string]any{"state": map[string]any{"events": []any{
					state("m.room.create", "", map[string]any{"type": "m.space"}),
					state("m.room.name", "", map[string]any{"name": "Gymnasium"}),
					state("m.space.child", "!klasse", via),
					state("m.space.child", "!alt", map[string]any{}), // entfernt
					state("m.space.child", "!fremd", via),            // nicht beigetreten
					state("m.space.child", "!schule2", via),          // Zyklus
				}}},
				"!schule2": map[string]any{"state": map[string]any{"events": []any{
					state("m.room.create", "", map[string]any{"type": "m.space"}),
					state("m.room.name", "", map[string]any{"name": "Zyklus"}),
					state("m.space.child", "!schule", via),
				}}},
				"!klasse": map[string]any{"state": map[string]any{"events": []any{
					state("m.room.create", "", map[string]any{"type": "m.space"}),
					state("m.room.name", "", map[string]any{"name": "13 G9"}),
					state("m.space.child", "!mathe", via),
				}}},
				"!mathe": map[string]any{
					"state": map[string]any{"events": []any{
						state("m.room.name", "", map[string]any{"name": "Mathe"}),
						state("m.room.encryption", "", map[string]any{"algorithm": "m.megolm.v1.aes-sha2"}),
					}},
					"timeline":             map[string]any{"events": []any{msg(200)}},
					"unread_notifications": map[string]any{"notification_count": 3, "highlight_count": 1},
				},
				"!physik": map[string]any{"state": map[string]any{"events": []any{
					state("m.room.name", "", map[string]any{"name": "Physik"}),
					state("m.space.parent", "!klasse", via), // nur Parent-Verweis
				}}},
				"!alt": map[string]any{"state": map[string]any{"events": []any{
					state("m.room.name", "", map[string]any{"name": "Altes Fach"}),
				}}, "account_data": map[string]any{"events": []any{
					map[string]any{"type": "m.tag", "content": map[string]any{"tags": map[string]any{"m.lowpriority": map[string]any{}}}},
				}}},
				"!dm": map[string]any{
					"state": map[string]any{"events": []any{
						state("m.room.member", "@lehrer:x", map[string]any{"membership": "join", "displayname": "Julian Traetow"}),
					}},
					"summary":  map[string]any{"m.heroes": []any{"@lehrer:x"}, "m.joined_member_count": 2},
					"timeline": map[string]any{"events": []any{msg(300)}},
					"account_data": map[string]any{"events": []any{
						map[string]any{"type": "m.tag", "content": map[string]any{"tags": map[string]any{"m.favourite": map[string]any{"order": 0.5}}}},
					}},
				},
			},
			"invite": map[string]any{
				"!neu": map[string]any{"invite_state": map[string]any{"events": []any{
					state("m.room.name", "", map[string]any{"name": "Studienfahrt"}),
					state("m.room.member", "@test:x", map[string]any{"membership": "invite"}),
				}}},
			},
		},
	}
	var resp mautrix.RespSync
	if err := json.Unmarshal(mustJSONT(t, raw), &resp); err != nil {
		t.Fatal(err)
	}
	out := buildFolders(&resp, "@test:x")

	spaces := out["spaces"].([]*folderNode)
	// !schule ↔ !schule2 verweisen aufeinander: keiner ist "Wurzel", trotzdem
	// darf nichts verschwinden → alphabetisch erster wird Wurzel.
	if len(spaces) != 1 || spaces[0].ID != "!schule" {
		t.Fatalf("erwartet genau den Wurzel-Space !schule, bekommen %s", dump(t, spaces))
	}
	schule := spaces[0]
	kids := map[string]*folderNode{}
	for _, c := range schule.Children {
		kids[c.ID] = c
	}
	if kids["!alt"] != nil {
		t.Fatal("entferntes m.space.child (ohne via) taucht noch auf")
	}
	if f := kids["!fremd"]; f == nil || f.Joined {
		t.Fatalf("nicht beigetretenes kind fehlt/falsch: %s", dump(t, schule.Children))
	}
	if z := kids["!schule2"]; z == nil || len(z.Children) != 1 || len(z.Children[0].Children) != 0 {
		t.Fatalf("zyklus nicht sauber abgeschnitten: %s", dump(t, z))
	}
	klasse := kids["!klasse"]
	if klasse == nil || klasse.Kind != "space" || len(klasse.Children) != 2 {
		t.Fatalf("klassen-space falsch: %s", dump(t, klasse))
	}
	// Mathe (Aktivität 200) vor Physik (nur über m.space.parent verknüpft).
	mathe, physik := klasse.Children[0], klasse.Children[1]
	if mathe.ID != "!mathe" || !mathe.Encrypted || mathe.Unread != 3 || mathe.Highlights != 1 || mathe.LastActivity != 200 {
		t.Fatalf("mathe falsch: %s", dump(t, mathe))
	}
	if mathe.LastEventID != "$m" {
		t.Fatalf("last_event_id fehlt: %q", mathe.LastEventID)
	}
	if physik.ID != "!physik" {
		t.Fatalf("raum mit m.space.parent fehlt im space: %s", dump(t, klasse.Children))
	}

	rooms := out["rooms"].([]*folderNode)
	if len(rooms) != 1 || rooms[0].ID != "!alt" || rooms[0].Tags[0] != "m.lowpriority" {
		t.Fatalf("räume ohne space falsch: %s", dump(t, rooms))
	}
	dms := out["direct"].([]*folderNode)
	if len(dms) != 1 || dms[0].Kind != "direct" || dms[0].Heroes[0] != "@lehrer:x" || dms[0].Members != 2 {
		t.Fatalf("direktnachrichten falsch: %s", dump(t, dms))
	}
	if dms[0].Name != "Julian Traetow" {
		t.Fatalf("DM-Name nicht aus m.room.member: %q", dms[0].Name)
	}
	if dms[0].MemberNames["@lehrer:x"] != "Julian Traetow" {
		t.Fatalf("member_names fehlt: %s", dump(t, dms[0].MemberNames))
	}
	if fav := out["favourites"].([]string); len(fav) != 1 || fav[0] != "!dm" {
		t.Fatalf("favoriten falsch: %v", fav)
	}
	if lp := out["low_priority"].([]string); len(lp) != 1 || lp[0] != "!alt" {
		t.Fatalf("niedrige priorität falsch: %v", lp)
	}
	inv := out["invites"].([]any)
	if len(inv) != 1 || inv[0].(map[string]any)["name"] != "Studienfahrt" || inv[0].(map[string]any)["inviter"] != "@admin:x" {
		t.Fatalf("einladungen falsch: %v", inv)
	}
	if out["count"] != 7 {
		t.Fatalf("count = %v, erwartet 7", out["count"])
	}
}

func dump(t *testing.T, v any) string {
	t.Helper()
	return string(mustJSONT(t, v))
}

func mustJSONT(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
