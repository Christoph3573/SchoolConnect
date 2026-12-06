package schuelerportal

import "testing"

func TestAusweisURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		fail bool
	}{
		{"string", `"https://example.org/ausweis/1.pdf"`, "https://example.org/ausweis/1.pdf", false},
		{"objekt url", `{"url":"https://example.org/a.pdf"}`, "https://example.org/a.pdf", false},
		{"objekt data string", `{"data":"https://example.org/b.pdf"}`, "https://example.org/b.pdf", false},
		{"objekt data objekt", `{"data":{"url":"https://example.org/c.pdf"}}`, "https://example.org/c.pdf", false},
		{"leer", ``, "", true},
		{"leerer string", `""`, "", true},
		{"müll", `42`, "", true},
		{"objekt ohne url", `{"foo":"bar"}`, "", true},
		{"relative url", `"ausweis/1.pdf"`, "", true},
		{"kein http", `"javascript:alert(1)"`, "", true},
	}
	for _, c := range cases {
		got, err := ausweisURL([]byte(c.in))
		if c.fail {
			if err == nil {
				t.Errorf("%s: erwartete Fehler, got %q", c.name, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: unerwarteter Fehler: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
