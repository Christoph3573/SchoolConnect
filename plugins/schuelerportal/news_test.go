package schuelerportal

import "testing"

func TestNewsParseLimit(t *testing.T) {
	ok := map[string]int{"": 0, "0": 0, " 3 ": 3, "10": 10}
	for in, want := range ok {
		got, err := parseLimit(in)
		if err != nil {
			t.Errorf("parseLimit(%q) unerwarteter Fehler: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseLimit(%q) = %d, will %d", in, got, want)
		}
	}
	for _, in := range []string{"-1", "abc", "1.5", "drei"} {
		if _, err := parseLimit(in); err == nil {
			t.Errorf("parseLimit(%q) hätte Fehler liefern müssen", in)
		}
	}
}

func TestNewsCutNews(t *testing.T) {
	items := []any{"a", "b", "c", "d"}
	cases := []struct {
		limit int
		want  int
	}{
		{0, 4},  // 0 = alle
		{-1, 4}, // negativ = alle (parseLimit verhindert das bereits)
		{2, 2},  // schneidet
		{9, 4},  // größer als vorhanden = alle
	}
	for _, tc := range cases {
		if got := len(cutNews(items, tc.limit)); got != tc.want {
			t.Errorf("cutNews(limit=%d) lieferte %d Einträge, will %d", tc.limit, got, tc.want)
		}
	}
	if got := cutNews(nil, 0); got == nil {
		t.Error("cutNews(nil) darf nicht nil sein (nie null in der Antwort)")
	}
}
