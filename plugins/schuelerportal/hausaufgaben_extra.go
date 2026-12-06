// Lesefunktionen zu Hausaufgaben: Einzel-Detail und Archiv.
// Bewusst nur GET — Abgeben, Toggle und Upload sind nicht Teil dieser Datei.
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

// hausaufgabenExtraFunctions liefert die zusätzlichen Lesefunktionen rund um
// Hausaufgaben. Die Liste selbst bleibt in Functions()/hausaufgaben.
func (p *Plugin) hausaufgabenExtraFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "hausaufgabe",
			Description: "Einzelne Hausaufgabe laden (GET /<schule>/api/hausaufgabe/<id>): u.a. id, homework, teacher, date, due_at, completed, files[], submissions[]{submissionFiles, correctionFiles, teacher, teacherCorrection, schuelerSubmittedAt, teacherCorrectedAt}.",
			Params: []domain.Param{
				{Name: "id", Description: "Hausaufgaben-ID (positive Ganzzahl).", Required: true},
			},
			Handler: p.hausaufgabe,
		},
		{
			Name:        "hausaufgaben-archiv",
			Description: "Archiv der vergangenen Hausaufgaben laden (GET /<schule>/api/hausaufgaben/past/sorted/<page>), seitenweise ab Seite 1.",
			Params: []domain.Param{
				{Name: "seite", Description: "Optional: Archiv-Seite ab 1.", Default: "1"},
			},
			Handler: p.hausaufgabenArchiv,
		},
	}
}

// --- Handler ---

func (p *Plugin) hausaufgabe(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	id, err := parsePositiveInt(args["id"], 0)
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), `parameter "id": `+err.Error())
	}
	if id == 0 {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), `parameter "id" fehlt (positive Ganzzahl)`)
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	var detail map[string]any
	if err := p.getAPI(ctx, c.Schule, hausaufgabePfad(id), &detail); err != nil {
		return nil, err
	}
	if detail == nil {
		detail = map[string]any{}
	}
	return map[string]any{"schule": c.Schule, "hausaufgabe": detail}, nil
}

func (p *Plugin) hausaufgabenArchiv(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	seite, err := parsePositiveInt(args["seite"], 1)
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), `parameter "seite": `+err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	// Antwortform je nach Datenstand: [] oder {"data":[...]} — beides akzeptieren.
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, hausaufgabenArchivPfad(seite), &raw); err != nil {
		return nil, err
	}
	aufgaben := []any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &aufgaben); err != nil {
			var wrapped struct {
				Data []any `json:"data"`
			}
			if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
				return nil, coreerrors.Wrap(coreerrors.CodeUpstream, p.ID(), "antwort unverständlich", err)
			}
			aufgaben = wrapped.Data
		}
	}
	if aufgaben == nil {
		aufgaben = []any{}
	}
	return map[string]any{
		"schule": c.Schule, "seite": seite, "count": len(aufgaben), "aufgaben": aufgaben,
	}, nil
}

// --- Helfer (pur, ohne Netz) ---

// parsePositiveInt löst einen positiven Ganzzahl-Parameter auf; leer ergibt
// def. 0, negative Werte und Text sind Fehler.
func parsePositiveInt(in string, def int) (int, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("ungültiger wert %q (positive Ganzzahl erwartet)", in)
	}
	return n, nil
}

func hausaufgabePfad(id int) string {
	return fmt.Sprintf("/api/hausaufgabe/%d", id)
}

func hausaufgabenArchivPfad(seite int) string {
	return fmt.Sprintf("/api/hausaufgaben/past/sorted/%d", seite)
}
