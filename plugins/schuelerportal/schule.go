package schuelerportal

import (
	"context"
	"fmt"
	"strings"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// schuleFunctions liefert die öffentlichen Schul-Infos. Bewusst getrennt von
// Functions(): GET /<schule>/api/school braucht keinen Login (die SPA ruft es
// vor dem Anmelden auf), der Orchestrator registriert die Funktion separat.
func (p *Plugin) schuleFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "schule",
			Description: "Schuldaten laden (GET /<schule>/api/school, ohne Login): Adresse, Kontakt, Schulart, Unterstützungs-/Testzeitraum-Felder.",
			Params: []domain.Param{
				{Name: "schule", Description: "Schulkürzel im API-Pfad, z.B. indomagy (Default aus Credentials/env)."},
			},
			Handler: p.schuleInfo,
		},
	}
}

// schuleInfo holt die Schuldaten. Kein validate()/ensureAuth(): der Endpunkt
// ist öffentlich, es wird nur das Schulkürzel aufgelöst. (Handler heißt nicht
// schule, weil Plugin bereits das Feld p.schule für das Kürzel hat.)
func (p *Plugin) schuleInfo(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if c.Schule == "" || !schuleRe.MatchString(c.Schule) {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(),
			fmt.Sprintf("ungültiges schulkürzel %q (z.B. indomagy)", c.Schule))
	}
	var info map[string]any
	if err := p.doAPI(ctx, c.Schule, "/api/school", &info); err != nil {
		return nil, err
	}
	return map[string]any{"schule": c.Schule, "info": ohnePHPKeys(info)}, nil
}

// ohnePHPKeys entfernt phps serialisierte Objekt-Müllkeys der Form
// "\x00*\x00ignoreMissing" (auch exceptKeys/onlyKeys), die Laravel bei der
// JSON-Kodierung mitliefert. Rekursiv, obwohl die echte Antwort flach ist.
func ohnePHPKeys(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if strings.Contains(k, "\x00") {
			continue
		}
		out[k] = ohnePHPKeysValue(v)
	}
	return out
}

func ohnePHPKeysValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return ohnePHPKeys(t)
	case []any:
		for i, e := range t {
			t[i] = ohnePHPKeysValue(e)
		}
		return t
	}
	return v
}
