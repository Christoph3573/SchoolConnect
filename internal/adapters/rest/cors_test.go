package rest

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"schoolconnect/internal/app"
)

func TestCORS(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := New(app.New(log), log).WithCORS([]string{"http://localhost:5173/"}).Handler()

	pre := httptest.NewRequest(http.MethodOptions, "/api/x/y", nil)
	pre.Header.Set("Origin", "http://localhost:5173")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, pre)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}

	other := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	other.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, other)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Body.String() != "ok" {
		t.Fatalf("fremde origin bekommt cors-header: %v", rec.Header())
	}

	// Ohne WithCORS: keine CORS-Header.
	plain := New(app.New(log), log).Handler()
	rec = httptest.NewRecorder()
	plain.ServeHTTP(rec, pre)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("cors ohne konfiguration aktiv")
	}
}
