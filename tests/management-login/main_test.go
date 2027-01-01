package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLogin(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cookie, err := r.Cookie("session")
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			if r.FormValue("username") == "viewer" && r.FormValue("password") == "test" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "open"})
				w.WriteHeader(http.StatusSeeOther)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path != "/clients":
			t.Error("wrong request")
		case err != nil || cookie.Value != "open":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer s.Close()
	pin := fmt.Sprintf("%x", sha256.Sum256(s.Certificate().Raw))
	run := func(fp, p string) error { return check(s.Listener.Addr().String(), "127.0.0.1", fp, "viewer", p) }
	if run(strings.Repeat("0", 64), "test") == nil || calls.Load() != 0 {
		t.Fatal("untrusted peer received HTTP")
	}
	if run(pin, "wrong") == nil {
		t.Fatal("wrong password accepted")
	}
	if err := run(pin, "test"); err != nil || calls.Load() != 5 {
		t.Fatal(err)
	}
}
