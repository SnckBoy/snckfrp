package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionReturnsEmptyTunnelsAsArray(t *testing.T) {
	app := &App{
		state: State{
			Admin: Admin{Username: "admin"},
			Profiles: []Profile{{ID: "empty-profile", Name: "Windows PC", Tunnels: nil}},
		},
		sessions: map[string]Session{
			"valid-session": {CSRF: "csrf-value", Expires: time.Now().Add(time.Hour)},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "valid-session"})
	rec := httptest.NewRecorder()

	app.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("session status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Profiles []struct {
			Tunnels json.RawMessage `json:"tunnels"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Profiles) != 1 {
		t.Fatalf("profiles length = %d, want 1", len(body.Profiles))
	}
	if got := strings.TrimSpace(string(body.Profiles[0].Tunnels)); got != "[]" {
		t.Fatalf("empty tunnels JSON = %s, want []", got)
	}
}
