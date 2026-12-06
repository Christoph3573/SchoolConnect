package schuelerportal

import (
	"context"
	"encoding/json"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// screenNewsFunctions liefert die Screen-News-Datenfunktion. Getrennt von
// Functions(), damit die Registrierung zentral erfolgen kann.
func (p *Plugin) screenNewsFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "screen-news",
			Description: "Meldungen für Infoscreens laden (GET /<schule>/api/screen-news): Einträge {title, text (HTML), colors{background, headline, text}}, Felder unverändert durchgereicht.",
			Handler:     p.screenNews,
		},
	}
}

func (p *Plugin) screenNews(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	// Antwortform laut SPA-Bundle: Array, defensiv auch {"data":[...]}.
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, "/api/screen-news", &raw); err != nil {
		return nil, err
	}
	meldungen, err := decodeEintraege(raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schule": c.Schule, "count": len(meldungen), "meldungen": meldungen}, nil
}
