package bycsmessenger

import (
	"maunium.net/go/mautrix/event"
)

// eventItem bringt ein (ggf. entschlüsseltes) Timeline-Event in das
// einheitliche Nachrichtenformat von messages und receive. orig ist das
// Event, wie es vom Server kam (zum Erkennen von "war verschlüsselt").
// Liefert nil für Events, die ein Frontend nicht anzeigen muss.
func eventItem(roomID string, orig, evt *event.Event, derr error) map[string]any {
	if evt == nil || orig == nil {
		return nil
	}
	evtRoom := evt.RoomID.String()
	if evtRoom == "" {
		evtRoom = roomID
	}
	item := map[string]any{
		"event_id":  evt.ID.String(),
		"room_id":   evtRoom,
		"sender":    evt.Sender.String(),
		"timestamp": evt.Timestamp,
		"type":      evt.Type.String(),
	}

	switch {
	case evt.Type == event.StateMember:
		// Mitgliederwechsel (Beitritt/Austritt/Einladung) für die Raum-Ansicht.
		membership, _ := evt.Content.Raw["membership"].(string)
		item["membership"] = membership
		if evt.StateKey != nil {
			item["user_id"] = *evt.StateKey
		}
		if name, _ := evt.Content.Raw["displayname"].(string); name != "" {
			item["displayname"] = name
		}
		return item
	case evt.Type == event.EventRedaction:
		redacts := evt.Redacts.String()
		if redacts == "" {
			redacts, _ = evt.Content.Raw["redacts"].(string)
		}
		item["redacts"] = redacts
		return item
	case evt.StateKey != nil:
		return nil
	}

	body, _ := evt.Content.Raw["body"].(string)
	msgtype, _ := evt.Content.Raw["msgtype"].(string)
	if evt.Type != event.EventMessage && evt.Type != event.EventSticker &&
		evt.Type != event.EventEncrypted && evt.Type != event.EventReaction && body == "" {
		return nil
	}
	item["msgtype"] = msgtype
	item["body"] = body
	item["decrypted"] = orig.Type == event.EventEncrypted && derr == nil
	if reason := decryptErrorReason(derr); reason != "" {
		item["decrypt_error"] = reason
	}
	if format, _ := evt.Content.Raw["format"].(string); format == "org.matrix.custom.html" {
		if html, _ := evt.Content.Raw["formatted_body"].(string); html != "" {
			item["formatted_body"] = html
		}
	}

	// Beziehungen: Antwort, Bearbeitung, Reaktion, Thread.
	if rel, ok := evt.Content.Raw["m.relates_to"].(map[string]any); ok {
		if reply, ok := rel["m.in_reply_to"].(map[string]any); ok {
			if eid, _ := reply["event_id"].(string); eid != "" {
				item["reply_to"] = eid
			}
		}
		relType, _ := rel["rel_type"].(string)
		target, _ := rel["event_id"].(string)
		switch relType {
		case "m.replace":
			item["edit_of"] = target
			if nc, ok := evt.Content.Raw["m.new_content"].(map[string]any); ok {
				if nb, _ := nc["body"].(string); nb != "" {
					item["body"] = nb
				}
			}
		case "m.annotation":
			item["reaction_to"] = target
			item["reaction"], _ = rel["key"].(string)
		case "m.thread":
			item["thread_root"] = target
		}
	}
	if mi, ok := extractMedia(evt); ok {
		item["file"] = mi.describe()
	}
	return item
}
