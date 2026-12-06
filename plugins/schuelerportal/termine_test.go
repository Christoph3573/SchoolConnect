package schuelerportal

import (
	"testing"
	"time"
)

func mussDatum(t *testing.T, s string) *time.Time {
	t.Helper()
	d, err := parseDatum(s)
	if err != nil {
		t.Fatalf("parseDatum(%q): %v", s, err)
	}
	return &d
}

func bucket(t *testing.T, out map[string]any, key string) []any {
	t.Helper()
	v, ok := out[key]
	if !ok {
		t.Fatalf("bucket %q fehlt", key)
	}
	liste, ok := v.([]any)
	if !ok {
		t.Fatalf("bucket %q ist %T, will []any", key, v)
	}
	return liste
}

func TestTermineParseDatum(t *testing.T) {
	tests := []struct {
		in   string
		want string // "" = Fehler erwartet
	}{
		{"2026-12-06", "2026-12-06"},
		{" 2026-01-01 ", "2026-01-01"},
		{"2024-02-29", "2024-02-29"},
		{"", ""},
		{"2026-12-6", ""},
		{"2026-1-06", ""},
		{"06.12.2026", ""},
		{"2026-12-06T08:00:00", ""},
		{"2026-13-01", ""},
		{"2026-00-10", ""},
		{"2025-02-29", ""},
		{"umschlag", ""},
	}
	for _, tt := range tests {
		got, err := parseDatum(tt.in)
		if tt.want == "" {
			if err == nil {
				t.Errorf("parseDatum(%q): Fehler erwartet, bekam %v", tt.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseDatum(%q): %v", tt.in, err)
			continue
		}
		if got.Format("2006-01-02") != tt.want {
			t.Errorf("parseDatum(%q) = %v, will %s", tt.in, got, tt.want)
		}
	}
}

func TestTermineLeer(t *testing.T) {
	out := bucketTermine(nil, nil, nil, nil, "alle", nil, nil)
	if out["count"].(int) != 0 {
		t.Errorf("count = %v, will 0", out["count"])
	}
	for _, key := range []string{"termine", "schulaufgaben", "ex-temporalen", "absenzen"} {
		if l := bucket(t, out, key); len(l) != 0 || l == nil {
			t.Errorf("bucket %q = %#v, will leeres, nicht-nil []any{}", key, l)
		}
	}
	counts, ok := out["counts"].(map[string]any)
	if !ok || len(counts) != 4 {
		t.Fatalf("counts = %#v", out["counts"])
	}
	if counts["ex-temporalen"].(int) != 0 {
		t.Errorf("counts[ex-temporalen] = %v", counts["ex-temporalen"])
	}
}

func TestTermineTypFilter(t *testing.T) {
	calendar := []map[string]any{
		{"title": "Ferien", "start": "2026-12-20", "all_day": true},
	}
	schulaufgaben := []map[string]any{
		{"typ": "s", "fach": "M", "klasse": "10a", "date": "2026-12-01"},
		{"typ": "k", "fach": "D", "klasse": "10a", "date": "2026-12-02"},
		{"typ": "x", "fach": "E", "klasse": "10a", "date": "2026-12-03"}, // KL
	}
	exTemporalen := []map[string]any{
		{"typ": "s", "fach": "Ph", "klasse": "10a", "date": "2026-12-04"},
	}
	absenzen := []map[string]any{
		{"title": "Krank", "start": "2026-12-05T08:00:00", "all_day": false},
	}

	tests := []struct {
		typ                 string
		termine, sa, ex, ab int
	}{
		{"alle", 1, 3, 1, 1},
		{"", 1, 3, 1, 1},
		{"termine", 1, 0, 0, 0},
		{"schulaufgaben", 0, 2, 1, 0}, // typ != k aus beiden Listen
		{"klausuren", 0, 1, 0, 0},     // typ == k aus beiden Listen
		{"absenzen", 0, 0, 0, 1},
	}
	for _, tt := range tests {
		out := bucketTermine(calendar, schulaufgaben, exTemporalen, absenzen, tt.typ, nil, nil)
		checks := []struct {
			key  string
			want int
		}{
			{"termine", tt.termine}, {"schulaufgaben", tt.sa},
			{"ex-temporalen", tt.ex}, {"absenzen", tt.ab},
		}
		for _, ch := range checks {
			if got := len(bucket(t, out, ch.key)); got != ch.want {
				t.Errorf("typ=%q bucket %q = %d, will %d", tt.typ, ch.key, got, ch.want)
			}
		}
		if got := out["count"].(int); got != tt.termine+tt.sa+tt.ex+tt.ab {
			t.Errorf("typ=%q count = %d", tt.typ, got)
		}
	}

	// Kein Datenverlust: bei typ=alle entspricht die Summe der Buckets der
	// Summe aller Quelllisten.
	out := bucketTermine(calendar, schulaufgaben, exTemporalen, absenzen, "alle", nil, nil)
	quellen := len(calendar) + len(schulaufgaben) + len(exTemporalen) + len(absenzen)
	summe := len(bucket(t, out, "termine")) + len(bucket(t, out, "schulaufgaben")) +
		len(bucket(t, out, "ex-temporalen")) + len(bucket(t, out, "absenzen"))
	if summe != quellen {
		t.Errorf("Summe Buckets = %d, Quelllisten = %d (Datenverlust)", summe, quellen)
	}
	// ex-temporalen bleibt eigener Bucket, nicht in schulaufgaben gekippt.
	if len(bucket(t, out, "schulaufgaben")) != len(schulaufgaben) {
		t.Errorf("schulaufgaben-Bucket = %d, Quelle = %d", len(bucket(t, out, "schulaufgaben")), len(schulaufgaben))
	}
	if len(bucket(t, out, "ex-temporalen")) != len(exTemporalen) {
		t.Errorf("ex-temporalen-Bucket = %d, Quelle = %d", len(bucket(t, out, "ex-temporalen")), len(exTemporalen))
	}
}

func TestTermineVonBisInklusiv(t *testing.T) {
	calendar := []map[string]any{
		{"title": "davor", "start": "2026-11-30"},
		{"title": "von-grenze", "start": "2026-12-01"},
		{"title": "mitte", "start": "2026-12-15T09:00:00"},
		{"title": "bis-grenze", "start": "2026-12-31"},
		{"title": "danach", "start": "2027-01-01"},
		{"title": "ohne-datum"},
	}
	absenzen := []map[string]any{
		{"title": "früh", "start": "2026-11-01"},
		{"title": "im-bereich", "start": "2026-12-10"},
	}
	von := mussDatum(t, "2026-12-01")
	bis := mussDatum(t, "2026-12-31")

	out := bucketTermine(calendar, nil, nil, absenzen, "alle", von, bis)
	got := bucket(t, out, "termine")
	if len(got) != 4 { // von-grenze, mitte, bis-grenze, ohne-datum
		t.Fatalf("termine = %d, will 4: %#v", len(got), got)
	}

	// Grenzen inklusiv: von-Grenze zählt mit, davor nicht.
	onlyVon := bucketTermine(calendar, nil, nil, nil, "alle", von, nil)
	if len(bucket(t, onlyVon, "termine")) != 5 { // von-grenze, mitte, bis-grenze, danach, ohne-datum
		t.Errorf("von-Filter = %d, will 5", len(bucket(t, onlyVon, "termine")))
	}
	onlyBis := bucketTermine(calendar, nil, nil, nil, "alle", nil, bis)
	if len(bucket(t, onlyBis, "termine")) != 5 { // davor, von-grenze, mitte, bis-grenze, ohne-datum
		t.Errorf("bis-Filter = %d, will 5", len(bucket(t, onlyBis, "termine")))
	}

	// Zeitanteil im start wird auf das Datum gekürzt (ohne-datum bleibt erhalten).
	mitte := bucketTermine(calendar, nil, nil, nil, "alle", mussDatum(t, "2026-12-15"), mussDatum(t, "2026-12-15"))
	if len(bucket(t, mitte, "termine")) != 2 { // mitte + ohne-datum
		t.Errorf("Tagesfilter auf start mit Zeitanteil = %d, will 2", len(bucket(t, mitte, "termine")))
	}
}

func TestTermineLeistungenVonBis(t *testing.T) {
	sa := []map[string]any{
		{"typ": "s", "date": "2026-11-30"},
		{"typ": "s", "date": "2026-12-01"},
		{"typ": "k", "date": "2026-12-31"},
		{"typ": "k", "date": "2027-01-01"},
	}
	ex := []map[string]any{
		{"typ": "s", "date": "2026-12-10"},
		{"typ": "k", "date": "2026-12-11"},
	}
	von := mussDatum(t, "2026-12-01")
	bis := mussDatum(t, "2026-12-31")

	// typ=alle: nur der Zeitraum filtert, Quelle bleibt getrennt.
	out := bucketTermine(nil, sa, ex, nil, "alle", von, bis)
	if got := len(bucket(t, out, "schulaufgaben")); got != 2 { // s 12-01, k 12-31
		t.Errorf("schulaufgaben = %d, will 2", got)
	}
	if got := len(bucket(t, out, "ex-temporalen")); got != 2 { // s 12-10, k 12-11
		t.Errorf("ex-temporalen = %d, will 2", got)
	}

	// typ=schulaufgaben: typ != k, aus beiden Listen.
	saFilter := bucketTermine(nil, sa, ex, nil, "schulaufgaben", von, bis)
	if got := len(bucket(t, saFilter, "schulaufgaben")); got != 1 { // s 12-01
		t.Errorf("schulaufgaben (typ!=k) = %d, will 1", got)
	}
	if got := len(bucket(t, saFilter, "ex-temporalen")); got != 1 { // s 12-10
		t.Errorf("ex-temporalen (typ!=k) = %d, will 1", got)
	}

	// typ=klausuren: typ == k, aus beiden Listen.
	kaFilter := bucketTermine(nil, sa, ex, nil, "klausuren", von, bis)
	if got := len(bucket(t, kaFilter, "schulaufgaben")); got != 1 { // k 12-31
		t.Errorf("schulaufgaben (typ==k) = %d, will 1", got)
	}
	if got := len(bucket(t, kaFilter, "ex-temporalen")); got != 1 { // k 12-11
		t.Errorf("ex-temporalen (typ==k) = %d, will 1", got)
	}
}
