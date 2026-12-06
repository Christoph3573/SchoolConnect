// Tagesunterricht: Stunden, Inhalte und Hausaufgaben eines Tages.
// Bewusst nur GET — Anlegen/Ändern ist nicht Teil dieser Datei.
package schuelerportal

import (
	"context"
	"strings"
	"time"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// unterrichtFunctions liefert die Tagesunterricht-Funktion. Getrennt von
// Functions(), damit die Registrierung zentral erfolgt.
func (p *Plugin) unterrichtFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "unterricht",
			Description: "Unterricht eines Tages laden (GET /<schule>/api/unterricht/<YYYY-MM-DD>): Einträge {subject{long,short}, teacher, content{text, files[]}, hour_from, hour_to, homework{id, homework, due_at, files[], back}}, Felder unverändert durchgereicht.",
			Params: []domain.Param{
				{Name: "datum", Description: "Optional: Datum YYYY-MM-DD, Default heute (Europe/Berlin)."},
			},
			Handler: p.unterricht,
		},
	}
}

func (p *Plugin) unterricht(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	datum, err := unterrichtDatum(args["datum"], time.Now())
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), `parameter "datum": `+err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	stunden := []map[string]any{}
	if err := p.getAPI(ctx, c.Schule, unterrichtPfad(datum), &stunden); err != nil {
		return nil, err
	}
	eintraege := make([]any, len(stunden))
	for i, e := range stunden {
		eintraege[i] = e
	}
	return map[string]any{"schule": c.Schule, "datum": datum, "count": len(eintraege), "stunden": eintraege}, nil
}

// --- Helfer (pur, ohne Netz) ---

// unterrichtDatum löst den optionalen datum-Parameter auf: leer bedeutet
// heute in Europe/Berlin (Fallback UTC). now ist injizierbar, damit der
// Default ohne Uhrzeit-Abhängigkeit testbar bleibt. Die strikte Prüfung
// übernimmt parseDatum (termine.go).
func unterrichtDatum(in string, now time.Time) (string, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		loc, err := time.LoadLocation("Europe/Berlin")
		if err != nil {
			loc = time.UTC
		}
		s = now.In(loc).Format("2006-01-02")
	}
	t, err := parseDatum(s)
	if err != nil {
		return "", err
	}
	return t.Format("2006-01-02"), nil
}

// unterrichtPfad baut den Pfad unterhalb des Schul-Segments, das getAPI
// selbst davorsetzt (apiBase + "/" + schule + path).
func unterrichtPfad(datum string) string {
	return "/api/unterricht/" + datum
}
