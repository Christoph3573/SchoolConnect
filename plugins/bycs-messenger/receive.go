package bycsmessenger

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	coreerrors "schoolconnect/internal/core/errors"
)

const (
	defaultReceiveTimeout = 25 * time.Second
	maxReceiveTimeout     = 55 * time.Second
)

// receiveFilter: neue Nachrichten (inkl. Bearbeitungen, Reaktionen,
// Löschungen und Mitgliederwechseln), keine Presence/Typing/Receipts.
// Der State-Teil liefert nur Name/Encryption für neu sichtbare Räume.
const receiveFilter = `{"presence":{"types":[]},"account_data":{"types":[]},` +
	`"room":{"state":{"types":["m.room.name","m.room.encryption"],"lazy_load_members":true},` +
	`"timeline":{"limit":50,"types":["m.room.message","m.room.encrypted","m.sticker","m.reaction","m.room.redaction","m.room.member"]},` +
	`"ephemeral":{"types":[]},"account_data":{"types":[]},"include_leave":true}}`

// receiveInitialFilter: erster Aufruf ohne since — nur Cursor holen, keine
// Timeline (Verlauf lädt das Frontend über messages).
const receiveInitialFilter = `{"presence":{"types":[]},"account_data":{"types":[]},` +
	`"room":{"state":{"types":[]},"timeline":{"limit":1,"types":["m.room.message"]},` +
	`"ephemeral":{"types":[]},"account_data":{"types":[]},"include_leave":false}}`

// receive ist der Long-Poll für Frontends: wartet bis zu timeout auf neue
// Ereignisse seit since und liefert sie entschlüsselt zurück, plus den
// Cursor (next_batch) für den nächsten Aufruf.
//
// Ohne since wird nur der aktuelle Cursor geliefert (initial:true).
// To-Device-Nachrichten (Raumschlüssel anderer Geräte) werden dabei immer
// an die Olm-Machine gegeben: der Server löscht sie, sobald ein späterer
// since bestätigt wird.
func (p *Plugin) receive(ctx context.Context, args map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	since := strings.TrimSpace(firstNonEmpty(args["since"], args["cursor"], args["next_batch"]))
	timeout := defaultReceiveTimeout
	if raw := strings.TrimSpace(args["timeout"]); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil || ms < 0 {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
				`"timeout" muss eine Zahl in Millisekunden sein (0 = sofort)`)
		}
		timeout = min(time.Duration(ms)*time.Millisecond, maxReceiveTimeout)
	}
	roomFilter := strings.TrimSpace(firstNonEmpty(args["room_id"], args["room"], args["raum"]))

	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	// Während des Long-Polls ts.mu NICHT halten — sonst blockiert ein
	// wartendes receive jedes send/messages desselben Tenants.
	ts.mu.Lock()
	cli := ts.client
	ts.mu.Unlock()
	if cli == nil {
		return nil, errNotAuthenticated
	}

	req := mautrix.ReqSync{Since: since, FilterID: receiveFilter, Timeout: int(timeout.Milliseconds())}
	if since == "" {
		req.FilterID = receiveInitialFilter
		req.Timeout = 0
	}
	resp, err := cli.FullSyncRequest(ctx, req)
	if err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client != cli || ts.mach == nil {
		return nil, coreerrors.New(coreerrors.CodeInternal, pluginID, "session wurde während receive geschlossen")
	}
	// Erst To-Device (neue Raumschlüssel), dann die Timeline entschlüsseln.
	ts.mach.ProcessSyncResponse(ctx, resp, since)

	out := map[string]any{"next_batch": resp.NextBatch}
	if since == "" {
		out["initial"] = true
		out["events"] = []any{}
		return out, nil
	}

	events := []any{}
	var limited []any
	roomIDs := make([]id.RoomID, 0, len(resp.Rooms.Join))
	for roomID := range resp.Rooms.Join {
		roomIDs = append(roomIDs, roomID)
	}
	sort.Slice(roomIDs, func(a, b int) bool { return roomIDs[a] < roomIDs[b] })
	for _, roomID := range roomIDs {
		if roomFilter != "" && roomID.String() != roomFilter {
			continue
		}
		jr := resp.Rooms.Join[roomID]
		ts.applyRoomState(ctx, roomID, jr.State.Events)
		if jr.StateAfter != nil {
			ts.applyRoomState(ctx, roomID, jr.StateAfter.Events)
		}
		timeline := jr.Timeline.Events
		for _, evt := range timeline {
			evt.RoomID = roomID
			if evt.StateKey != nil {
				ts.applyRoomState(ctx, roomID, []*event.Event{evt})
			}
		}
		decrypted, derrs := ts.decryptEvents(ctx, roomID, timeline)
		for i, evt := range decrypted {
			if item := eventItem(roomID.String(), timeline[i], evt, derrs[i]); item != nil {
				events = append(events, item)
			}
		}
		if jr.Timeline.Limited {
			// Lücke: das Frontend lädt den Rest über messages?from=prev_batch.
			limited = append(limited, map[string]any{"room_id": roomID.String(), "prev_batch": jr.Timeline.PrevBatch})
		}
	}
	out["events"] = events
	if len(limited) > 0 {
		out["limited"] = limited
	}

	if invites := inviteList(resp.Rooms.Invite, cli.UserID); len(invites) > 0 {
		out["invites"] = invites
	}
	if len(resp.Rooms.Leave) > 0 {
		left := make([]string, 0, len(resp.Rooms.Leave))
		for roomID := range resp.Rooms.Leave {
			left = append(left, roomID.String())
		}
		sort.Strings(left)
		out["left"] = left
	}
	return out, nil
}

// applyRoomState übernimmt State-Events in den State-Store und informiert
// die Olm-Machine über Mitgliederwechsel (beendet ggf. die ausgehende
// Megolm-Session). Muss mit gehaltenem ts.mu aufgerufen werden.
func (ts *tenantSession) applyRoomState(ctx context.Context, roomID id.RoomID, evts []*event.Event) {
	for _, evt := range evts {
		if evt == nil || evt.StateKey == nil {
			continue
		}
		evt.RoomID = roomID
		evt.Type.Class = event.StateEventType
		if err := evt.Content.ParseRaw(evt.Type); err != nil {
			continue
		}
		ts.client.StateStoreSyncHandler(ctx, evt)
		if evt.Type == event.StateMember {
			ts.mach.HandleMemberEvent(ctx, evt)
		}
	}
}

// inviteList bereitet offene Einladungen für Frontends auf.
func inviteList(invites map[id.RoomID]*mautrix.SyncInvitedRoom, self id.UserID) []any {
	if len(invites) == 0 {
		return nil
	}
	ids := make([]id.RoomID, 0, len(invites))
	for roomID := range invites {
		ids = append(ids, roomID)
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	out := make([]any, 0, len(ids))
	for _, roomID := range ids {
		item := map[string]any{"room_id": roomID.String(), "name": ""}
		for _, evt := range invites[roomID].State.Events {
			switch evt.Type.Type {
			case event.StateRoomName.Type:
				item["name"], _ = evt.Content.Raw["name"].(string)
			case event.StateCreate.Type:
				if t, _ := evt.Content.Raw["type"].(string); t != "" {
					item["room_type"] = t
				}
			case event.StateMember.Type:
				if m, _ := evt.Content.Raw["membership"].(string); m == string(event.MembershipInvite) &&
					evt.StateKey != nil && *evt.StateKey == self.String() {
					item["inviter"] = evt.Sender.String()
				}
			}
		}
		out = append(out, item)
	}
	return out
}
