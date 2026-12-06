package schuelerportal

import "testing"

func TestDecodeEintraege(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		count int
		some  map[string]any
	}{
		{name: "array", in: `[{"version":"1.2","text":"Fix"}]`, count: 1, some: map[string]any{"version": "1.2", "text": "Fix"}},
		{name: "wrapped", in: `{"data":[{"version":"1.3"}]}`, count: 1, some: map[string]any{"version": "1.3"}},
		{name: "empty array", in: `[]`, count: 0},
		{name: "empty data", in: `{"data":[]}`, count: 0},
		{name: "empty body", in: ``, count: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeEintraege([]byte(tc.in))
			if err != nil {
				t.Fatalf("unerwarteter Fehler: %v", err)
			}
			if got == nil {
				t.Fatal("ergebnis ist nil, erwartet nicht-nil Slice")
			}
			if len(got) != tc.count {
				t.Fatalf("count = %d, want %d", len(got), tc.count)
			}
			if tc.some != nil {
				m, ok := got[0].(map[string]any)
				if !ok {
					t.Fatalf("eintrag[0] ist %T, erwartet map[string]any", got[0])
				}
				for k, v := range tc.some {
					if m[k] != v {
						t.Fatalf("%s = %v, want %v", k, m[k], v)
					}
				}
			}
		})
	}
	if _, err := decodeEintraege([]byte(`{`)); err == nil {
		t.Fatal("kaputtes JSON muss Fehler liefern")
	}
}
