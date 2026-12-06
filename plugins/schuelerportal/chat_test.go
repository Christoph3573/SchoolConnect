package schuelerportal

import "testing"

func TestChatParseID(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    int
		wantErr bool
	}{
		{name: "gültig", in: "12", want: 12},
		{name: "gültig mit Leerzeichen", in: " 7 ", want: 7},
		{name: "null", in: "0", wantErr: true},
		{name: "negativ", in: "-3", wantErr: true},
		{name: "text", in: "abc", wantErr: true},
		{name: "leer", in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseID(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseID(%q) = %d, erwartete Fehler", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseID(%q) unerwarteter Fehler: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("parseID(%q) = %d, will %d", tt.in, got, tt.want)
			}
		})
	}
}
