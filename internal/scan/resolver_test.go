package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDoHResolver(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "example.com" || r.Header.Get("Accept") != "application/dns-json" {
			t.Errorf("unexpected DNS request")
		}
		if r.URL.Query().Get("type") == "A" {
			w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"data":"1.1.1.1"}]}`))
		} else {
			w.Write([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2606:4700:4700::1111"}]}`))
		}
	}))
	defer server.Close()
	old := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = old }()
	resolve, err := DoHResolver(server.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := resolve(context.Background(), "example.com")
	if err != nil || len(ips) != 2 {
		t.Fatalf("resolve: %v %v", ips, err)
	}
	if _, err := DoHResolver("http://example.com/dns-query", time.Second); err == nil {
		t.Fatal("accepted plaintext DNS endpoint")
	}
}
