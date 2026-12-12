package bycsmessenger

import (
	"context"
	"strings"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/id"

	coreerrors "schoolconnect/internal/core/errors"
)

// read markiert einen Raum als gelesen: Read Receipt (m.read) für das
// angegebene bzw. neueste Event und optional den Fully-Read-Marker.
// Der Server senkt dadurch unread_notifications/highlight_count, sodass
// der nächste folders-Sync den Raum ohne Benachrichtigungszähler liefert.
func (p *Plugin) read(ctx context.Context, args map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	roomID := id.RoomID(strings.TrimSpace(firstNonEmpty(args["room_id"], args["room"], args["raum"])))
	if roomID == "" {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID,
			`missing required param "room_id" (siehe bycs-messenger.folders)`)
	}
	eventID := id.EventID(strings.TrimSpace(firstNonEmpty(args["event_id"], args["event"])))

	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client == nil {
		return nil, errNotAuthenticated
	}

	if eventID == "" {
		// Ohne Event-ID das neueste Timeline-Event des Raums nehmen.
		resp, err := ts.client.Messages(ctx, roomID, "", "", mautrix.DirectionBackward, nil, 1)
		if err != nil {
			return nil, p.matrixErrorAuto(ctx, err)
		}
		if len(resp.Chunk) == 0 || resp.Chunk[0].ID == "" {
			return nil, coreerrors.New(coreerrors.CodeNotFound, pluginID,
				"kein Event zum Als-gelesen-Markieren in diesem Raum gefunden")
		}
		eventID = resp.Chunk[0].ID
	}

	if err := ts.client.MarkRead(ctx, roomID, eventID); err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}
	// m.fully_read mitziehen, damit auch der "Springe zu ungelesen"-Marker
	// wandert. Ein Fehler hier ist nicht fatal: m.read hat den Zähler bereits
	// quittiert.
	fullyRead := true
	if err := ts.client.SetReadMarkers(ctx, roomID, &mautrix.ReqSetReadMarkers{FullyRead: eventID}); err != nil {
		fullyRead = false
	}
	return map[string]any{
		"room_id":    roomID.String(),
		"event_id":   eventID.String(),
		"read":       true,
		"fully_read": fullyRead,
	}, nil
}
