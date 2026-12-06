package schuelerportal

import (
	"context"
	"fmt"
	"strings"
	"time"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// --- Functions ---

// termineFunctions liefert die Termin-Funktionen des Plugins
// (Registrierung erfolgt zentral in Functions()).
func (p *Plugin) termineFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "termine",
			Description: "Termine laden (GET /<schule>/api/termine): Buckets termine, schulaufgaben, ex-temporalen, absenzen — je Quelle getrennt. Einträge unverändert (title/start/all_day bzw. typ/fach/klasse/date).",
			Params: []domain.Param{
				{Name: "typ", Description: "Optional filtern: alle (Default), termine, schulaufgaben (typ != k), klausuren (typ == k) oder absenzen — schulaufgaben/klausuren wirken auf Einträge aus beiden Leistungsnachweis-Listen."},
				{Name: "von", Description: "Optional ab Datum (YYYY-MM-DD), inklusiv."},
				{Name: "bis", Description: "Optional bis Datum (YYYY-MM-DD), inklusiv."},
			},
			Handler: p.termine,
		},
	}
}

// typWerte sind die gültigen Werte für den typ-Filter (erster = Default).
var typWerte = map[string]bool{
	"alle": true, "termine": true, "schulaufgaben": true, "klausuren": true, "absenzen": true,
}

// --- Handler ---

func (p *Plugin) termine(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}

	var raw struct {
		Calendar           []map[string]any `json:"calendar"`
		Leistungsnachweise struct {
			Schulaufgaben []map[string]any `json:"schulaufgaben"`
			ExTemporalen  []map[string]any `json:"ex_temporalen"`
		} `json:"leistungsnachweise"`
		Absenzen []map[string]any `json:"absenzen"`
	}
	if err := p.getAPI(ctx, c.Schule, "/api/termine", &raw); err != nil {
		return nil, err
	}

	typ := strings.ToLower(strings.TrimSpace(args["typ"]))
	if typ == "" {
		typ = "alle"
	}
	if !typWerte[typ] {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(),
			fmt.Sprintf("unbekannter typ %q (alle, termine, schulaufgaben, klausuren, absenzen)", args["typ"]))
	}

	von, err := parseDatumOderNil(args["von"], "von")
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	bis, err := parseDatumOderNil(args["bis"], "bis")
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}

	out := bucketTermine(raw.Calendar, raw.Leistungsnachweise.Schulaufgaben,
		raw.Leistungsnachweise.ExTemporalen, raw.Absenzen, typ, von, bis)
	out["schule"] = c.Schule
	return out, nil
}

// parseDatumOderNil parst einen optionalen YYYY-MM-DD-Filter; leer = kein Filter.
func parseDatumOderNil(s, feld string) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	t, err := parseDatum(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", feld, err)
	}
	return &t, nil
}

// --- Pure Helfer ---

// parseDatum parst strikt YYYY-MM-DD (kein Zeitanteil, keine Abkürzungen).
func parseDatum(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return time.Time{}, fmt.Errorf("datum %q ist kein YYYY-MM-DD", s)
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("datum %q ist kein YYYY-MM-DD", s)
	}
	return t, nil
}

// eintragDatum liest das Vergleichsdatum eines Eintrags: "date"
// (Leistungsnachweise) bzw. "start" (Kalender/Absenzen), auf YYYY-MM-DD
// gekürzt (start kann einen Zeitanteil tragen). ok=false bei fehlendem Datum.
func eintragDatum(e map[string]any) (time.Time, bool) {
	for _, key := range []string{"date", "start"} {
		s, ok := e[key].(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if len(s) >= 10 {
			s = s[:10]
		}
		if t, err := parseDatum(s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// imBereich prüft, ob ein Eintrag in [von, bis] liegt (inklusiv). Einträge
// ohne lesbares Datum bleiben erhalten (nichts stillschweigend verwerfen).
func imBereich(e map[string]any, von, bis *time.Time) bool {
	d, ok := eintragDatum(e)
	if !ok {
		return true
	}
	if von != nil && d.Before(*von) {
		return false
	}
	if bis != nil && d.After(*bis) {
		return false
	}
	return true
}

// leistungsTyp liest das typ-Feld eines Leistungsnachweises ("s"|"k"|…).
func leistungsTyp(e map[string]any) string {
	s, _ := e["typ"].(string)
	return strings.ToLower(strings.TrimSpace(s))
}

// bucketTermine gruppiert Kalender, Leistungsnachweise und Absenzen in die
// vier quellgetreuen Ausgabe-Buckets und filtert nach typ (Eintragsebene)
// sowie von/bis (inklusiv). Buckets: termine ← calendar, schulaufgaben ←
// leistungsnachweise.schulaufgaben, ex-temporalen ← leistungsnachweise.
// ex_temporalen, absenzen ← absenzen. typ "schulaufgaben"/"klausuren" filtert
// die Leistungsnachweise nach ihrem typ-Feld (!= "k" bzw. == "k"), aus beiden
// Listen. Einträge werden unverändert durchgereicht; leere Buckets sind
// []any{}, nie null.
func bucketTermine(calendar, schulaufgaben, exTemporalen, absenzen []map[string]any, typ string, von, bis *time.Time) map[string]any {
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ == "" {
		typ = "alle"
	}
	willKalender := typ == "alle" || typ == "termine"
	willAbsenzen := typ == "alle" || typ == "absenzen"
	willLeistung := typ == "alle" || typ == "schulaufgaben" || typ == "klausuren"
	// matchLeistung wertet den typ des Eintrags aus, nicht den Ausgabe-Bucket.
	matchLeistung := func(e map[string]any) bool {
		switch typ {
		case "alle":
			return true
		case "schulaufgaben":
			return leistungsTyp(e) != "k"
		case "klausuren":
			return leistungsTyp(e) == "k"
		}
		return false
	}

	termine := []any{}
	sa := []any{}
	ex := []any{}
	abs := []any{}

	immer := func(map[string]any) bool { return true }
	add := func(dst *[]any, src []map[string]any, keep func(map[string]any) bool) {
		for _, e := range src {
			if e != nil && imBereich(e, von, bis) && keep(e) {
				*dst = append(*dst, e)
			}
		}
	}

	if willKalender {
		add(&termine, calendar, immer)
	}
	if willLeistung {
		add(&sa, schulaufgaben, matchLeistung)
		add(&ex, exTemporalen, matchLeistung)
	}
	if willAbsenzen {
		add(&abs, absenzen, immer)
	}

	counts := map[string]any{
		"termine": len(termine), "schulaufgaben": len(sa),
		"ex-temporalen": len(ex), "absenzen": len(abs),
	}
	return map[string]any{
		"count": len(termine) + len(sa) + len(ex) + len(abs), "counts": counts,
		"termine": termine, "schulaufgaben": sa, "ex-temporalen": ex, "absenzen": abs,
	}
}
