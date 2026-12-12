package bycsmessenger

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// Die "Ordnerstruktur" des ByCS Messengers sind Matrix-Spaces (Schule →
// Klassen/Kurse → Räume) plus Element-Sektionen (Direktnachrichten,
// Favoriten, Niedrige Priorität über m.direct / m.tag).

// foldersFilter: Raum-Metadaten inkl. Space-Beziehungen, Tags und m.direct.
// m.room.member ist nötig, damit der Server bei lazy-loading die
// Mitgliedschaften der Heroes (Anzeigenamen für Räume ohne m.room.name,
// insbesondere Direktnachrichten) mitliefert. Timeline auf das letzte
// Nachrichten-Event begrenzt (Sortierung).
const foldersFilter = `{"presence":{"types":[]},"account_data":{"types":["m.direct"]},` +
	`"room":{"state":{"types":["m.room.create","m.room.name","m.room.topic","m.room.avatar","m.room.encryption",` +
	`"m.room.canonical_alias","m.room.member","m.space.child","m.space.parent"],"lazy_load_members":true},` +
	`"timeline":{"limit":1,"types":["m.room.message","m.room.encrypted","m.sticker"]},` +
	`"ephemeral":{"types":[]},"account_data":{"types":["m.tag"]},"include_leave":false}}`

// folderNode ist ein Raum oder Space im Baum.
type folderNode struct {
	ID           string            `json:"id"`
	Kind         string            `json:"kind"` // space | room | direct
	Name         string            `json:"name"`
	Topic        string            `json:"topic,omitempty"`
	AvatarURL    string            `json:"avatar_url,omitempty"`
	Joined       bool              `json:"joined"`
	Encrypted    bool              `json:"encrypted,omitempty"`
	Tags         []string          `json:"tags,omitempty"`
	Heroes       []string          `json:"heroes,omitempty"`
	MemberNames  map[string]string `json:"member_names,omitempty"` // Hero-ID → Displayname (m.room.member)
	Members      int               `json:"members,omitempty"`
	Unread       int               `json:"unread,omitempty"`
	Highlights   int               `json:"highlights,omitempty"`
	LastActivity int64             `json:"last_activity,omitempty"`
	LastEventID  string            `json:"last_event_id,omitempty"`
	Children     []*folderNode     `json:"children,omitempty"`

	children    []string          // Kind-IDs aus m.space.child (nur Spaces)
	parents     []string          // m.space.parent
	memberNames map[string]string // alle gesehenen m.room.member-Displaynames
}

// folders liefert die Ordnerstruktur: Spaces als Baum, Räume ohne Space,
// Direktnachrichten, Favoriten/Niedrige Priorität und offene Einladungen.
func (p *Plugin) folders(ctx context.Context, _ map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	ts, err := p.ensureSessionAuto(ctx)
	if err != nil {
		return nil, err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.client == nil {
		return nil, errNotAuthenticated
	}
	resp, err := ts.client.FullSyncRequest(ctx, mautrix.ReqSync{Timeout: 0, FilterID: foldersFilter})
	if err != nil {
		return nil, p.matrixErrorAuto(ctx, err)
	}
	return buildFolders(resp, ts.client.UserID), nil
}

// buildFolders baut aus einem gefilterten Sync den Ordnerbaum (ohne I/O,
// damit testbar).
func buildFolders(resp *mautrix.RespSync, self id.UserID) map[string]any {
	direct := directRooms(resp.AccountData.Events)
	nodes := map[string]*folderNode{}
	for roomID, jr := range resp.Rooms.Join {
		nodes[roomID.String()] = folderNodeFromSync(roomID, jr, direct[roomID.String()])
	}

	// Kind-Beziehungen: m.space.child der Spaces, ergänzt um m.space.parent
	// der Räume (falls der Space den Raum nicht selbst listet).
	childOf := map[string]map[string]bool{}
	link := func(parent, child string) {
		if childOf[parent] == nil {
			childOf[parent] = map[string]bool{}
		}
		childOf[parent][child] = true
	}
	for _, n := range nodes {
		if n.Kind == "space" {
			for _, c := range n.children {
				link(n.ID, c)
			}
		}
		for _, parent := range n.parents {
			if pn := nodes[parent]; pn != nil && pn.Kind == "space" && !childOf[parent][n.ID] {
				pn.children = append(pn.children, n.ID)
				link(parent, n.ID)
			}
		}
	}
	hasParent := map[string]bool{}
	for parent, kids := range childOf {
		if nodes[parent] == nil {
			continue
		}
		for kid := range kids {
			hasParent[kid] = true
		}
	}

	reached := map[string]bool{}
	var build func(n *folderNode, path map[string]bool) *folderNode
	build = func(n *folderNode, path map[string]bool) *folderNode {
		reached[n.ID] = true
		cp := *n
		cp.Children = nil
		if n.Kind != "space" || path[n.ID] {
			return &cp // Zyklen in Space-Graphen abbrechen
		}
		path[n.ID] = true
		for _, kid := range n.children {
			if kn := nodes[kid]; kn != nil {
				cp.Children = append(cp.Children, build(kn, path))
			} else {
				// Nicht beigetretener Raum/Space: nur die ID ist bekannt.
				cp.Children = append(cp.Children, &folderNode{ID: kid, Kind: "room", Joined: false})
			}
		}
		delete(path, n.ID)
		sortNodes(cp.Children)
		return &cp
	}

	// Wurzeln: Spaces ohne Eltern. Danach Spaces, die nur über Zyklen
	// erreichbar wären, deterministisch als zusätzliche Wurzeln.
	var allSpaces []*folderNode
	for _, n := range nodes {
		if n.Kind == "space" {
			allSpaces = append(allSpaces, n)
		}
	}
	sort.Slice(allSpaces, func(a, b int) bool {
		x, y := strings.ToLower(allSpaces[a].Name), strings.ToLower(allSpaces[b].Name)
		if x != y {
			return x < y
		}
		return allSpaces[a].ID < allSpaces[b].ID
	})
	var spaces []*folderNode
	for _, n := range allSpaces {
		if !hasParent[n.ID] {
			spaces = append(spaces, build(n, map[string]bool{}))
		}
	}
	for {
		// Unter den übrigen (nur zyklisch verknüpften) Spaces den mit den
		// meisten Nachfahren wählen — das ist die "Spitze" des Zyklus.
		var best *folderNode
		bestCount := -1
		for _, n := range allSpaces {
			if reached[n.ID] {
				continue
			}
			if c := descendants(nodes, n.ID); c > bestCount {
				best, bestCount = n, c
			}
		}
		if best == nil {
			break
		}
		spaces = append(spaces, build(best, map[string]bool{}))
	}

	var rooms, dms []*folderNode
	var favourites, lowPriority []string
	for _, n := range nodes {
		for _, tag := range n.Tags {
			switch tag {
			case string(event.RoomTagFavourite):
				favourites = append(favourites, n.ID)
			case string(event.RoomTagLowPriority):
				lowPriority = append(lowPriority, n.ID)
			}
		}
		if n.Kind == "space" || reached[n.ID] {
			continue
		}
		if n.Kind == "direct" {
			dms = append(dms, build(n, nil))
		} else {
			rooms = append(rooms, build(n, nil))
		}
	}
	sortNodes(spaces)
	sortNodes(rooms)
	sortNodes(dms)
	sort.Strings(favourites)
	sort.Strings(lowPriority)

	out := map[string]any{
		"count":        len(nodes),
		"spaces":       nonNilNodes(spaces),
		"rooms":        nonNilNodes(rooms),
		"direct":       nonNilNodes(dms),
		"favourites":   nonNilStrings(favourites),
		"low_priority": nonNilStrings(lowPriority),
	}
	if invites := inviteList(resp.Rooms.Invite, self); len(invites) > 0 {
		out["invites"] = invites
	}
	return out
}

// descendants zählt die von einem Space aus erreichbaren Räume/Spaces.
func descendants(nodes map[string]*folderNode, start string) int {
	seen := map[string]bool{start: true}
	stack := []string{start}
	for len(stack) > 0 {
		cur := nodes[stack[len(stack)-1]]
		stack = stack[:len(stack)-1]
		if cur == nil {
			continue
		}
		for _, kid := range cur.children {
			if !seen[kid] {
				seen[kid] = true
				stack = append(stack, kid)
			}
		}
	}
	return len(seen) - 1
}

// folderNodeFromSync liest die Metadaten eines beigetretenen Raums.
func folderNodeFromSync(roomID id.RoomID, jr *mautrix.SyncJoinedRoom, isDirect bool) *folderNode {
	n := &folderNode{ID: roomID.String(), Kind: "room", Joined: true}
	if isDirect {
		n.Kind = "direct"
	}
	var alias string
	apply := func(evts []*event.Event) {
		for _, evt := range evts {
			if evt.StateKey == nil {
				if evt.Timestamp >= n.LastActivity {
					n.LastActivity = evt.Timestamp
					if evt.ID != "" {
						n.LastEventID = evt.ID.String()
					}
				}
				continue
			}
			switch evt.Type.Type {
			case event.StateCreate.Type:
				if t, _ := evt.Content.Raw["type"].(string); t == string(event.RoomTypeSpace) {
					n.Kind = "space"
				}
			case event.StateRoomName.Type:
				n.Name, _ = evt.Content.Raw["name"].(string)
			case event.StateTopic.Type:
				n.Topic, _ = evt.Content.Raw["topic"].(string)
			case event.StateRoomAvatar.Type:
				n.AvatarURL, _ = evt.Content.Raw["url"].(string)
			case event.StateEncryption.Type:
				n.Encrypted = true
			case event.StateMember.Type:
				// Lazy-loading liefert die Mitgliedschaften der Heroes für
				// Räume ohne Namen (v. a. Direktnachrichten) mit.
				if dn, _ := evt.Content.Raw["displayname"].(string); dn != "" && *evt.StateKey != "" {
					if n.memberNames == nil {
						n.memberNames = map[string]string{}
					}
					n.memberNames[*evt.StateKey] = dn
				}
			case event.StateCanonicalAlias.Type:
				alias, _ = evt.Content.Raw["alias"].(string)
			case event.StateSpaceChild.Type:
				// Leerer Inhalt (ohne via) = Kind wurde entfernt.
				if via, _ := evt.Content.Raw["via"].([]any); len(via) > 0 && *evt.StateKey != "" {
					n.children = appendUnique(n.children, *evt.StateKey)
				} else {
					n.children = removeString(n.children, *evt.StateKey)
				}
			case event.StateSpaceParent.Type:
				if via, _ := evt.Content.Raw["via"].([]any); len(via) > 0 && *evt.StateKey != "" {
					n.parents = appendUnique(n.parents, *evt.StateKey)
				}
			}
		}
	}
	apply(jr.State.Events)
	if jr.StateAfter != nil {
		apply(jr.StateAfter.Events)
	}
	apply(jr.Timeline.Events)
	if n.Name == "" {
		n.Name = alias
	}
	for _, evt := range jr.AccountData.Events {
		if evt.Type.Type != event.AccountDataRoomTags.Type {
			continue
		}
		if tags, ok := evt.Content.Raw["tags"].(map[string]any); ok {
			for tag := range tags {
				n.Tags = append(n.Tags, tag)
			}
			sort.Strings(n.Tags)
		}
	}
	for _, h := range jr.Summary.Heroes {
		n.Heroes = append(n.Heroes, h.String())
	}
	// Anzeigenamen der Heroes aus den m.room.member-Events (siehe Filter).
	if len(n.Heroes) > 0 && len(n.memberNames) > 0 {
		names := map[string]string{}
		for _, h := range n.Heroes {
			if dn := n.memberNames[h]; dn != "" {
				names[h] = dn
			}
		}
		if len(names) > 0 {
			n.MemberNames = names
			// DMs haben oft keinen m.room.name; dann den Namen aus den
			// Displaynames bilden (wie der Messenger/Client es täte).
			if isDirect && strings.TrimSpace(n.Name) == "" {
				n.Name = directDisplayName(n.Heroes, names)
			}
		}
	}
	if jr.Summary.JoinedMemberCount != nil {
		n.Members = *jr.Summary.JoinedMemberCount
	}
	if jr.UnreadNotifications != nil {
		n.Unread = jr.UnreadNotifications.NotificationCount
		n.Highlights = jr.UnreadNotifications.HighlightCount
	}
	return n
}

// directDisplayName bildet aus den Hero-Displaynames einen DM-Namen
// ("Julian Traetow", bei mehreren "Julian Traetow +2"). Fehlt ein
// Displayname, dient der lokale Teil der User-ID als Fallback.
func directDisplayName(heroes []string, names map[string]string) string {
	parts := make([]string, 0, len(heroes))
	for _, h := range heroes {
		name := strings.TrimSpace(names[h])
		if name == "" {
			name = userLocalpart(h)
		}
		if name != "" {
			parts = append(parts, name)
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return fmt.Sprintf("%s +%d", parts[0], len(parts)-1)
	}
}

// userLocalpart liefert "@julian:bycs.de" → "julian".
func userLocalpart(userID string) string {
	s := strings.TrimPrefix(userID, "@")
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return s
}

// directRooms liest m.direct (Benutzer → Räume) als Raum-Set.
func directRooms(evts []*event.Event) map[string]bool {
	out := map[string]bool{}
	for _, evt := range evts {
		if evt.Type.Type != event.AccountDataDirectChats.Type {
			continue
		}
		for _, rooms := range evt.Content.Raw {
			list, _ := rooms.([]any)
			for _, r := range list {
				if s, ok := r.(string); ok {
					out[s] = true
				}
			}
		}
	}
	return out
}

// sortNodes: Spaces zuerst, dann nach letzter Aktivität (neueste zuerst),
// dann nach Name.
func sortNodes(list []*folderNode) {
	sort.SliceStable(list, func(a, b int) bool {
		x, y := list[a], list[b]
		if (x.Kind == "space") != (y.Kind == "space") {
			return x.Kind == "space"
		}
		if x.Kind == "space" {
			return strings.ToLower(x.Name) < strings.ToLower(y.Name)
		}
		if x.LastActivity != y.LastActivity {
			return x.LastActivity > y.LastActivity
		}
		return strings.ToLower(x.Name) < strings.ToLower(y.Name)
	})
}

func appendUnique(list []string, v string) []string {
	for _, s := range list {
		if s == v {
			return list
		}
	}
	return append(list, v)
}

func removeString(list []string, v string) []string {
	out := list[:0]
	for _, s := range list {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

func nonNilNodes(l []*folderNode) []*folderNode {
	if l == nil {
		return []*folderNode{}
	}
	return l
}

func nonNilStrings(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}
