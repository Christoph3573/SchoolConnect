package schuelerportal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// chatFunctions liefert die Chat-Funktionen des Plugins. Sie werden vom
// Plugin (z.B. Functions) mit eingebunden; nur lesend, kein Senden.
func (p *Plugin) chatFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "chats",
			Description: "Chat-Liste laden (GET /<schule>/api/chat): id, name, owner, createdAt, unreadMessagesCount, latestMessage, isRequest, messages.",
			Handler:     p.chats,
		},
		{
			Name:        "chat",
			Description: "Einzelnen Chat laden (GET /<schule>/api/chat/<id>).",
			Params: []domain.Param{
				{Name: "id", Description: "Chat-ID (positive Ganzzahl).", Required: true},
			},
			Handler: p.chat,
		},
		{
			Name:        "chat-mitglieder",
			Description: "Mitglieder eines Chats laden (GET /<schule>/api/chat/<id>/member).",
			Params: []domain.Param{
				{Name: "id", Description: "Chat-ID (positive Ganzzahl).", Required: true},
			},
			Handler: p.chatMitglieder,
		},
		{
			Name:        "chat-anfrage-ziele",
			Description: "Mögliche Ziele für eine Kontaktanfrage laden (GET /<schule>/api/chat-request/targets).",
			Handler:     p.chatAnfrageZiele,
		},
	}
}

// --- Handler ---

func (p *Plugin) chats(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, "/api/chat", &raw); err != nil {
		return nil, err
	}
	chats, err := decodeList(raw)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, p.ID(), "antwort unverständlich", err)
	}
	return map[string]any{"schule": c.Schule, "count": len(chats), "chats": chats}, nil
}

func (p *Plugin) chat(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	id, err := parseID(args["id"])
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, fmt.Sprintf("/api/chat/%d", id), &raw); err != nil {
		return nil, err
	}
	chat := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &chat); err != nil {
			return nil, coreerrors.Wrap(coreerrors.CodeUpstream, p.ID(), "antwort unverständlich", err)
		}
	}
	if chat == nil {
		chat = map[string]any{}
	}
	return map[string]any{"schule": c.Schule, "chat": chat}, nil
}

func (p *Plugin) chatMitglieder(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	id, err := parseID(args["id"])
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, fmt.Sprintf("/api/chat/%d/member", id), &raw); err != nil {
		return nil, err
	}
	mitglieder, err := decodeList(raw)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, p.ID(), "antwort unverständlich", err)
	}
	return map[string]any{"schule": c.Schule, "count": len(mitglieder), "mitglieder": mitglieder}, nil
}

func (p *Plugin) chatAnfrageZiele(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, "/api/chat-request/targets", &raw); err != nil {
		return nil, err
	}
	ziele, err := decodeList(raw)
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeUpstream, p.ID(), "antwort unverständlich", err)
	}
	return map[string]any{"schule": c.Schule, "count": len(ziele), "ziele": ziele}, nil
}

// --- Helfer ---

// decodeList akzeptiert sowohl [] als auch {"data":[...]} und liefert nie nil.
func decodeList(raw json.RawMessage) ([]any, error) {
	liste := []any{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return liste, nil
	}
	if err := json.Unmarshal(raw, &liste); err != nil {
		var wrapped struct {
			Data []any `json:"data"`
		}
		if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
			return nil, err
		}
		liste = wrapped.Data
	}
	if liste == nil {
		liste = []any{}
	}
	return liste, nil
}

// parseID prüft eine Chat-ID: positive Ganzzahl, Whitespace erlaubt.
func parseID(in string) (int, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		return 0, fmt.Errorf("id fehlt (positive Ganzzahl)")
	}
	id, err := strconv.Atoi(s)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("ungültige id %q (positive Ganzzahl erwartet)", in)
	}
	return id, nil
}
