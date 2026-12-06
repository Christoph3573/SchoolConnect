package schuelerportal

import (
	"bytes"
	"context"
	"encoding/json"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// changelogFunctions liefert die Changelog-Datenfunktion. Getrennt von
// Functions(), damit die Registrierung zentral erfolgen kann.
func (p *Plugin) changelogFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "changelog",
			Description: "Changelog laden (GET /<schule>/api/changelog-entries): Versions-/Änderungseinträge, Felder unverändert durchgereicht.",
			Handler:     p.changelog,
		},
	}
}

func (p *Plugin) changelog(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	// Antwortform unbekannt: [] oder {"data":[...]} — beides akzeptieren.
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, "/api/changelog-entries", &raw); err != nil {
		return nil, err
	}
	eintraege, err := decodeEintraege(raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schule": c.Schule, "count": len(eintraege), "eintraege": eintraege}, nil
}

// decodeEintraege akzeptiert ein Array oder {"data":[...]} und gibt nie nil
// zurück. Die Einträge bleiben unveränderte map-Objekte.
func decodeEintraege(raw []byte) ([]any, error) {
	eintraege := []any{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return eintraege, nil
	}
	if err := json.Unmarshal(raw, &eintraege); err != nil {
		var wrapped struct {
			Data []any `json:"data"`
		}
		if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
			return nil, coreerrors.Wrap(coreerrors.CodeUpstream, "schuelerportal", "antwort unverständlich", err)
		}
		eintraege = wrapped.Data
	}
	if eintraege == nil {
		eintraege = []any{}
	}
	return eintraege, nil
}
