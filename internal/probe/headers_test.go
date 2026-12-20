package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeaderSelectionExcludesSecretsAndBoundsText(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx\x1b[31m\r\nforged\u202e")
	h.Set("Cf-Ray", strings.Repeat("a", 900))
	h.Set("Set-Cookie", "session=private-cookie")
	h.Set("Authorization", "Bearer private-token")
	h.Set("X-Private-Key", "private-key")
	got := SelectedHeaders(h)
	b, _ := json.Marshal(got)
	if len(got) != 2 || strings.Contains(string(b), "private") || strings.Contains(got["Server"], "\x1b") || strings.Contains(got["Server"], "\n") || len(got["Cf-Ray"]) != 515 {
		t.Fatalf("unsafe selection: %s", b)
	}
}

func TestCaptureHeadersAcrossRedirectAndBlockedRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=do-not-record")
		if r.URL.Path == "/start" {
			w.Header().Set("Cf-Ray", "redirect-marker")
			http.Redirect(w, r, "/end", 302)
			return
		}
		if r.URL.Path == "/blocked" {
			w.Header().Set("Cf-Ray", "blocked-marker")
			http.Redirect(w, r, "http://other.invalid/", 302)
			return
		}
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte("application content"))
	}))
	defer srv.Close()
	f := Fetcher{Config: Config{AllowPrivate: true, MaxRedirects: 3}}
	r := f.Fetch(context.Background(), localRequest(t, srv.URL, "/start"))
	if r.Error != "" || r.Headers["Server"] != "nginx" || len(r.Redirects) != 1 || r.Redirects[0].Headers["Cf-Ray"] != "redirect-marker" {
		t.Fatalf("missing evidence: %+v", r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "do-not-record") {
		t.Fatal("cookie leaked")
	}
	r = f.Fetch(context.Background(), localRequest(t, srv.URL, "/blocked"))
	if r.ErrorKind != "redirect_blocked" || r.Headers["Cf-Ray"] != "blocked-marker" {
		t.Fatalf("blocked redirect evidence lost: %+v", r)
	}
}
