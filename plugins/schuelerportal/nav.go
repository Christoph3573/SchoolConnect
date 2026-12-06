package schuelerportal

import (
	"context"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// navFunctions liefert die Nav-Funktion (Feature-Flags der Schule).
// Bewusst separat von Functions(), die Registrierung macht der Core.
func (p *Plugin) navFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "nav",
			Description: "Feature-Flags der Schule laden (GET /<schule>/api/nav): z.B. news, chats, unterricht, events, timetable, schuelerausweis, schuelerfoto. Werte kommen unverändert zurück, fehlende Keys bleiben weg — Defaults merged die App.",
			Handler:     p.nav,
		},
	}
}

func (p *Plugin) nav(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	var flags map[string]any
	if err := p.getAPI(ctx, c.Schule, "/api/nav", &flags); err != nil {
		return nil, err
	}
	return map[string]any{"schule": c.Schule, "flags": flags}, nil
}
