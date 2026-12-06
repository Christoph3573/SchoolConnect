package schuelerportal

import (
	"context"
	"testing"
	"time"

	coreerrors "schoolconnect/internal/core/errors"
)

func TestUnterricht(t *testing.T) {
	// 2026-12-06 23:30 UTC ist in Europe/Berlin (CET, +1) bereits der 7.
	now := time.Date(2026, 12, 6, 23, 30, 0, 0, time.UTC)

	t.Run("Datum", func(t *testing.T) {
		tests := []struct {
			name    string
			in      string
			want    string
			wantErr bool
		}{
			{"leer ergibt heute in Europe/Berlin", "", "2026-12-07", false},
			{"gültiges Datum", "2026-01-02", "2026-01-02", false},
			{"Leerraum wird getrimmt", " 2026-01-02 ", "2026-01-02", false},
			{"ungültiger Tag", "2026-02-30", "", true},
			{"ungültiger Monat", "2026-13-01", "", true},
			{"ohne Null-Auffüllung", "2026-1-2", "", true},
			{"falsches Format", "02.01.2026", "", true},
			{"mit Zeitanteil", "2026-01-02T10:00", "", true},
			{"Text", "morgen", "", true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got, err := unterrichtDatum(tt.in, now)
				if (err != nil) != tt.wantErr {
					t.Fatalf("unterrichtDatum(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
				}
				if got != tt.want {
					t.Fatalf("unterrichtDatum(%q) = %q, want %q", tt.in, got, tt.want)
				}
			})
		}
	})

	t.Run("Pfadbildung", func(t *testing.T) {
		// Die Schule steht schon im Request (getAPI setzt apiBase+"/"+schule davor),
		// daher bleibt der Pfad schulunabhängig.
		if got := unterrichtPfad("2026-12-06"); got != "/api/unterricht/2026-12-06" {
			t.Fatalf("unterrichtPfad = %q, want %q", got, "/api/unterricht/2026-12-06")
		}
		// Das Schulkürzel selbst normalisiert normalizeCreds (lower-case, Default).
		if got := normalizeCreds(map[string]string{"schule": " INDOMAGY "}).Schule; got != "indomagy" {
			t.Fatalf("normalizeCreds schule = %q, want %q", got, "indomagy")
		}
	})

	t.Run("Funktionsdeklaration", func(t *testing.T) {
		fns := (&Plugin{}).unterrichtFunctions()
		if len(fns) != 1 {
			t.Fatalf("unterrichtFunctions() liefert %d Funktionen, want 1", len(fns))
		}
		fn := fns[0]
		if fn.Name != "unterricht" {
			t.Fatalf("Name = %q, want %q", fn.Name, "unterricht")
		}
		if len(fn.Params) != 1 || fn.Params[0].Name != "datum" || fn.Params[0].Required {
			t.Fatalf("Params = %+v, want genau ein optionales datum", fn.Params)
		}
	})

	t.Run("Handler lehnt ungültiges Datum ohne Netz ab", func(t *testing.T) {
		p := &Plugin{} // client nil: darf vor ensureAuth/GET nicht erreicht werden
		_, err := p.unterricht(context.Background(), map[string]string{
			"schule": "indomagy", "username": "u", "password": "p", "datum": "2026-13-01",
		})
		ce, ok := err.(*coreerrors.Error)
		if !ok || ce.Code != coreerrors.CodeBadRequest {
			t.Fatalf("err = %v, want BAD_REQUEST", err)
		}
	})
}
