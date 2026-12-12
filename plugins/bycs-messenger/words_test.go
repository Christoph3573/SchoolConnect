package bycsmessenger

import (
	"reflect"
	"testing"
)

func TestPassphraseWordList(t *testing.T) {
	words, err := passphraseWordList()
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 1044 {
		t.Fatalf("wortanzahl: got %d, want 1044", len(words))
	}
	seen := make(map[string]bool, len(words))
	for _, w := range words {
		if w == "" {
			t.Fatal("leeres wort in liste")
		}
		if seen[w] {
			t.Fatalf("doppeltes wort %q", w)
		}
		seen[w] = true
	}
	// Der reale Schlüssel enthält "Kaffee"; "Kaffe" ist ein häufiger Tippfehler.
	if !seen["Kaffee"] {
		t.Fatal(`"Kaffee" fehlt in der wortliste`)
	}
	if seen["Kaffe"] {
		t.Fatal(`"Kaffe" darf nicht in der wortliste sein`)
	}
}

func TestWortlisteFilter(t *testing.T) {
	p := New(nil)
	ctx := tenantCtx("38")

	res, err := p.wortliste(ctx, map[string]string{"spalte": "2", "praefix": "schl"})
	if err != nil {
		t.Fatal(err)
	}
	out := res.(map[string]any)
	want := []string{"Schlaf", "Schlange", "Schleife", "Schloss", "Schluss"}
	if got := out["woerter"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("woerter: got %v, want %v", got, want)
	}
	if out["count"] != len(want) {
		t.Fatalf("count: got %v, want %d", out["count"], len(want))
	}
	if out["spalte"] != 2 {
		t.Fatalf("spalte: got %v, want 2", out["spalte"])
	}

	// Wortlänge: "Kaffee" hat 6 Zeichen, "Kaffeehaus" o.ä. nicht enthalten.
	res, err = p.wortliste(ctx, map[string]string{"praefix": "kaf", "laenge": "6"})
	if err != nil {
		t.Fatal(err)
	}
	out = res.(map[string]any)
	if got := out["woerter"]; !reflect.DeepEqual(got, []string{"Kaffee"}) {
		t.Fatalf("kaf/6: got %v", got)
	}
}

func TestWortlisteSpaltenGleich(t *testing.T) {
	p := New(nil)
	ctx := tenantCtx("38")
	var first []string
	for spalte := 1; spalte <= 4; spalte++ {
		res, err := p.wortliste(ctx, map[string]string{"spalte": string(rune('0' + spalte))})
		if err != nil {
			t.Fatal(err)
		}
		out := res.(map[string]any)
		words := out["woerter"].([]string)
		if spalte == 1 {
			first = words
			continue
		}
		if !reflect.DeepEqual(words, first) {
			t.Fatalf("spalte %d liefert eine andere liste", spalte)
		}
	}
}

func TestWortlisteUngueltig(t *testing.T) {
	p := New(nil)
	ctx := tenantCtx("38")
	for _, args := range []map[string]string{
		{"spalte": "0"},
		{"spalte": "5"},
		{"spalte": "x"},
		{"laenge": "0"},
		{"laenge": "x"},
	} {
		if _, err := p.wortliste(ctx, args); err == nil {
			t.Fatalf("args %v: erwartet fehler", args)
		}
	}
}
