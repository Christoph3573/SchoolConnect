package schuelerportal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	coreerrors "schoolconnect/internal/core/errors"
	"schoolconnect/internal/domain"
)

// ausweisFunctions deklariert die Ausweis-Funktion; die Registrierung
// übernimmt der Orchestrator in Functions().
func (p *Plugin) ausweisFunctions() []domain.Function {
	return []domain.Function{
		{
			Name:        "ausweis",
			Description: "Ausweis-Dokument laden (GET /<schule>/api/ausweis): liefert nur die URL des generierten Dokuments, kein Download.",
			Handler:     p.ausweis,
		},
	}
}

func (p *Plugin) ausweis(ctx context.Context, args map[string]string) (any, error) {
	c := normalizeCreds(args)
	if err := c.validate(); err != nil {
		return nil, coreerrors.New(coreerrors.CodeBadRequest, p.ID(), err.Error())
	}
	if err := p.ensureAuth(ctx, c); err != nil {
		return nil, err
	}
	// Form unklar (hinter Login nicht verifiziert): String oder {url|data}.
	var raw json.RawMessage
	if err := p.getAPI(ctx, c.Schule, "/api/ausweis", &raw); err != nil {
		return nil, err
	}
	u, err := ausweisURL(raw)
	if err != nil {
		return nil, coreerrors.New(coreerrors.CodeUpstream, p.ID(), err.Error())
	}
	return map[string]any{"schule": c.Schule, "url": u}, nil
}

// ausweisURL extrahiert die Ausweis-URL tolerant aus String,
// {"url":"…"} oder {"data":"…"} (data auch als Objekt mit url).
func ausweisURL(raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", fmt.Errorf("ausweis-antwort ist leer")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			return "", fmt.Errorf("ausweis-antwort enthält keine url")
		}
		return checkAusweisURL(s)
	}
	var obj struct {
		URL  string          `json:"url"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", fmt.Errorf("ausweis-antwort unverständlich: %w", err)
	}
	if strings.TrimSpace(obj.URL) != "" {
		return checkAusweisURL(obj.URL)
	}
	if len(bytes.TrimSpace(obj.Data)) > 0 {
		var ds string
		if err := json.Unmarshal(obj.Data, &ds); err == nil {
			return checkAusweisURL(ds)
		}
		var d struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(obj.Data, &d); err == nil && strings.TrimSpace(d.URL) != "" {
			return checkAusweisURL(d.URL)
		}
	}
	return "", fmt.Errorf("ausweis-antwort enthält keine url")
}

func checkAusweisURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("ausweis-url ungültig: %q", s)
	}
	return s, nil
}
