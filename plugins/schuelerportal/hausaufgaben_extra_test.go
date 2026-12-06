package schuelerportal

import "testing"

func TestHausaufgabenExtra(t *testing.T) {
	t.Run("parsePositiveInt", func(t *testing.T) {
		tests := []struct {
			name    string
			in      string
			def     int
			want    int
			wantErr bool
		}{
			{"gültig", "7", 1, 7, false},
			{"gültig mit Leerraum", " 12 ", 1, 12, false},
			{"null ist ungültig", "0", 1, 0, true},
			{"negativ ist ungültig", "-3", 1, 0, true},
			{"text ist ungültig", "abc", 1, 0, true},
			{"leer nutzt Default 1", "", 1, 1, false},
			{"leer nutzt Default 0", "   ", 0, 0, false},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got, err := parsePositiveInt(tt.in, tt.def)
				if (err != nil) != tt.wantErr {
					t.Fatalf("parsePositiveInt(%q, %d) err = %v, wantErr %v", tt.in, tt.def, err, tt.wantErr)
				}
				if got != tt.want {
					t.Fatalf("parsePositiveInt(%q, %d) = %d, want %d", tt.in, tt.def, got, tt.want)
				}
			})
		}
	})

	t.Run("Pfadbildung", func(t *testing.T) {
		if got, want := hausaufgabePfad(42), "/api/hausaufgabe/42"; got != want {
			t.Fatalf("hausaufgabePfad(42) = %q, want %q", got, want)
		}
		if got, want := hausaufgabenArchivPfad(1), "/api/hausaufgaben/past/sorted/1"; got != want {
			t.Fatalf("hausaufgabenArchivPfad(1) = %q, want %q", got, want)
		}
	})
}
