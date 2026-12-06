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

// newsFunctions liefert die News-Funktion (Registrierung macht der Core).
func (p *Plugin) newsFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "news",
			Description: "News laden (GET /<schule>/api/news): Einträge {title, content (mehrzeilig/HTML), files[]}.",
			Params: []domain.Param{
				{Name: "limit", Description: "Optional: nur die ersten N Einträge (0 oder leer = alle)."},
			},
			Handler: p.news,
		},
	}
}

func (p *Plugin) news(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	limit, err := parseLimit(args["limit"])
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	// Antwortform je nach Datenstand: [] oder {"data":[...]} — beides akzeptieren.
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, "/api/news", &raw); err != nil {
		return nil, err
	}
	news := []any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &news); err != nil {
			var wrapped struct {
				Data []any `json:"data"`
			}
			if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
				return nil, coreerrors.Wrap(coreerrors.CodeUpstream, p.ID(), "antwort unverständlich", err)
			}
			news = wrapped.Data
		}
	}
	if news == nil {
		news = []any{}
	}
	news = cutNews(news, limit)
	return map[string]any{"schule": c.Schule, "count": len(news), "news": news}, nil
}

// parseLimit löst den optionalen limit-Parameter auf: "" oder "0" = 0 (alle),
// positive Ganzzahl = N (erste N Einträge). Negative/nicht-numerische Werte
// sind Fehler.
func parseLimit(in string) (int, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("ungültiges limit %q (positive Ganzzahl oder 0 = alle)", in)
	}
	return n, nil
}

// cutNews schneidet bei limit > 0 die ersten N Einträge ab; 0 = alle.
// Gibt nie nil zurück (die Antwort soll nie null enthalten).
func cutNews(items []any, limit int) []any {
	if items == nil {
		return []any{}
	}
	if limit > 0 && limit < len(items) {
		return items[:limit]
	}
	return items
}
