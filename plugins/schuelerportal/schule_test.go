package schuelerportal

import (
	"encoding/json"
	"strings"
	"testing"
)

// Echte Antwort von GET /indomagy/api/school (ohne Session), inkl. der
// PHP-Objekt-Müllkeys, die ohnePHPKeys entfernen muss.
const schoolJSON = `{
  "\u0000*\u0000ignoreMissing": false,
  "\u0000*\u0000exceptKeys": [],
  "\u0000*\u0000onlyKeys": [],
  "address1": "Gymnasium Markt Indersdorf",
  "address2": null,
  "street": "Arnbacher Str. 40",
  "zip": 85229,
  "city": "Markt Indersdorf",
  "phone": "08136-80880",
  "fax": "08136-8088203",
  "website": "www.gym-indersdorf.de",
  "email": "sekretariat@gym-indersdorf.de",
  "type": "Sprachliches, Naturwissenschaftlich-technologisches und Musisches Gymnasium",
  "sp_support_mail": "system@gym-indersdorf.de",
  "test_period": null
}`

func TestSchuleOhnePHPKeys(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(schoolJSON), &raw); err != nil {
		t.Fatalf("JSON einlesen: %v", err)
	}
	if _, ok := raw["\x00*\x00ignoreMissing"]; !ok {
		t.Fatalf("Beispielantwort enthält den Müllkey nicht — Testaufbau falsch")
	}

	info := ohnePHPKeys(raw)

	for k := range info {
		if strings.Contains(k, "\x00") {
			t.Errorf("Müllkey nicht entfernt: %q", k)
		}
	}
	for _, k := range []string{"\x00*\x00ignoreMissing", "\x00*\x00exceptKeys", "\x00*\x00onlyKeys"} {
		if _, ok := info[k]; ok {
			t.Errorf("Müllkey %q ist noch vorhanden", k)
		}
	}

	// Echte Felder bleiben erhalten.
	if got := info["address1"]; got != "Gymnasium Markt Indersdorf" {
		t.Errorf("address1 = %v", got)
	}
	if got := info["city"]; got != "Markt Indersdorf" {
		t.Errorf("city = %v", got)
	}
	if got := info["website"]; got != "www.gym-indersdorf.de" {
		t.Errorf("website = %v", got)
	}
	if got := info["sp_support_mail"]; got != "system@gym-indersdorf.de" {
		t.Errorf("sp_support_mail = %v", got)
	}

	// zip kommt als Zahl (encoding/json -> float64).
	zip, ok := info["zip"].(float64)
	if !ok || zip != 85229 {
		t.Errorf("zip = %v (%T), erwartet Zahl 85229", info["zip"], info["zip"])
	}

	// Null-Felder bleiben als nil erhalten.
	for _, k := range []string{"address2", "test_period"} {
		v, ok := info[k]
		if !ok {
			t.Errorf("Feld %q fehlt, erwartet null", k)
			continue
		}
		if v != nil {
			t.Errorf("Feld %q = %v, erwartet null", k, v)
		}
	}
}
