package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func localRequest(t *testing.T, serverURL, path string) Request {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return Request{Hostname: "unresolvable.example.invalid", Path: path, Scheme: u.Scheme, Port: port, IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
}

func TestPinnedRequestPreservesHostPathAndIgnoresProxy(t *testing.T) {
	var proxyCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyCalls.Add(1); w.WriteHeader(502) }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	var gotHost, gotPath string
	var requestMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMu.Lock()
		gotHost, gotPath = r.Host, r.URL.RequestURI()
		requestMu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<title>  Example &amp; <b>service</b> </title><p>unique application content</p>")
	}))
	defer server.Close()
	q := localRequest(t, server.URL, "/a%2Fb?mode=one&mode=two")
	r := (Fetcher{Config: Config{AllowPrivate: true}}).Fetch(context.Background(), q)
	if r.Error != "" || !r.Comparable() || r.RemoteIP != "127.0.0.1" {
		t.Fatalf("pinned request failed: %+v", r)
	}
	requestMu.Lock()
	defer requestMu.Unlock()
	if gotHost != net.JoinHostPort(q.Hostname, strconv.Itoa(q.Port)) || gotPath != q.Path {
		t.Fatalf("Host/path changed: %q %q", gotHost, gotPath)
	}
	if proxyCalls.Load() != 0 || r.Title != "Example & service" || r.ContentType != "text/html" {
		t.Fatalf("unexpected response: %+v, proxy=%d", r, proxyCalls.Load())
	}
}

func TestSameHostRedirectRemainsPinned(t *testing.T) {
	var calls atomic.Int32
	var hostsMu sync.Mutex
	var hosts []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		hostsMu.Lock()
		hosts = append(hosts, r.Host)
		hostsMu.Unlock()
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "http://"+r.Host+"/landing?from=history", http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, "historical server content")
	}))
	defer server.Close()
	q := localRequest(t, server.URL, "/start")
	r := (Fetcher{Config: Config{AllowPrivate: true, MaxRedirects: 2}}).Fetch(context.Background(), q)
	if !r.Comparable() || calls.Load() != 2 || !strings.HasSuffix(r.FinalURL, "/landing?from=history") || r.RemoteIP != "127.0.0.1" {
		t.Fatalf("redirect escaped pinned target: %+v", r)
	}
	if len(r.Redirects) != 1 || r.Redirects[0].Status != 302 || r.Redirects[0].RemoteIP != "127.0.0.1" {
		t.Fatalf("redirect evidence missing: %+v", r.Redirects)
	}
	hostsMu.Lock()
	defer hostsMu.Unlock()
	for _, host := range hosts {
		if host != net.JoinHostPort(q.Hostname, strconv.Itoa(q.Port)) {
			t.Fatalf("Host changed across redirect: %v", hosts)
		}
	}
}

func TestCrossHostAndUnexpectedPortRedirectNeverFetchDestination(t *testing.T) {
	var sinkCalls atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkCalls.Add(1)
		_, _ = fmt.Fprint(w, "same content as live CDN")
	}))
	defer sink.Close()
	sinkURL, _ := url.Parse(sink.URL)
	for _, kind := range []string{"cross-host", "unexpected-port", "credentials"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				destination := sink.URL
				if kind == "unexpected-port" {
					destination = "http://unresolvable.example.invalid:" + sinkURL.Port() + "/"
				}
				if kind == "credentials" {
					destination = "http://user:secret@" + r.Host + "/"
				}
				http.Redirect(w, r, destination, http.StatusFound)
			}))
			defer server.Close()
			r := (Fetcher{Config: Config{AllowPrivate: true, MaxRedirects: 3}}).Fetch(context.Background(), localRequest(t, server.URL, "/"))
			if r.Comparable() || r.ErrorKind != "redirect_blocked" || sinkCalls.Load() != 0 {
				t.Fatalf("unsafe redirect followed: %+v, calls=%d", r, sinkCalls.Load())
			}
		})
	}
}

func TestRedirectLoopIsBounded(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Redirect(w, r, "/again", 302) }))
	defer server.Close()
	r := (Fetcher{Config: Config{AllowPrivate: true, MaxRedirects: 2}}).Fetch(context.Background(), localRequest(t, server.URL, "/"))
	if r.ErrorKind != "redirect_blocked" || calls.Load() != 3 {
		t.Fatalf("redirect loop not bounded: %+v, calls=%d", r, calls.Load())
	}
}

func TestTLSSNIIsHostnameAndUntrustedCertificateFails(t *testing.T) {
	sni := make(chan string, 1)
	var handlerCalls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handlerCalls.Add(1) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) { sni <- info.ServerName; return nil, nil }}
	server.StartTLS()
	defer server.Close()
	q := localRequest(t, server.URL, "/")
	r := (Fetcher{Config: Config{AllowPrivate: true}}).Fetch(context.Background(), q)
	if r.ErrorKind != "tls_verification_failed" || r.TLSVerified || r.Comparable() || handlerCalls.Load() != 0 {
		t.Fatalf("untrusted TLS accepted: %+v", r)
	}
	select {
	case got := <-sni:
		if got != q.Hostname {
			t.Fatalf("SNI=%q, want %q", got, q.Hostname)
		}
	default:
		t.Fatal("TLS ClientHello was not received")
	}
}

func TestTruncatedEmptyAndErrorBodiesCannotMatch(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		limit      int64
	}{
		{"truncated", "same-prefix-much-larger-body", 200, 5},
		{"empty", "", 200, 128},
		{"not-found", "common error page", 404, 128},
		{"server-error", "common error page", 503, 128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status); _, _ = fmt.Fprint(w, tc.body) }))
			defer server.Close()
			r := (Fetcher{Config: Config{AllowPrivate: true, MaxBodyBytes: tc.limit}}).Fetch(context.Background(), localRequest(t, server.URL, "/"))
			if r.Comparable() || ExactMatch(r, r) {
				t.Fatalf("incomplete/error page is comparable: %+v", r)
			}
			if tc.name == "truncated" && (!r.Truncated || r.SHA256 != "" || r.Bytes != tc.limit) {
				t.Fatalf("truncation lost: %+v", r)
			}
		})
	}
}

func TestExactMatchRequiresAllEvidence(t *testing.T) {
	reference := Response{Scheme: "https", Status: 200, ContentType: "text/html", Bytes: 123, SHA256: "same-body-hash", FinalURL: "https://api.example.com/path?q=1"}
	if !ExactMatch(reference, reference) {
		t.Fatal("same complete response should match")
	}
	for _, tc := range []struct {
		name   string
		change func(*Response)
	}{
		{"status", func(r *Response) { r.Status = 201 }},
		{"content-type", func(r *Response) { r.ContentType = "application/json" }},
		{"length", func(r *Response) { r.Bytes++ }},
		{"hash", func(r *Response) { r.SHA256 = "different" }},
		{"path", func(r *Response) { r.FinalURL = "https://api.example.com/other?q=1" }},
		{"query", func(r *Response) { r.FinalURL = "https://api.example.com/path?q=2" }},
		{"hostname", func(r *Response) { r.FinalURL = "https://other.example.com/path?q=1" }},
		{"error", func(r *Response) { r.Error = "connection failed" }},
		{"truncated", func(r *Response) { r.Truncated = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := reference
			tc.change(&candidate)
			if ExactMatch(reference, candidate) {
				t.Fatalf("different %s matched", tc.name)
			}
		})
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	q := localRequest(t, server.URL, "/")
	r := (Fetcher{Config: Config{AllowPrivate: true, Timeout: 40 * time.Millisecond}}).Fetch(context.Background(), q)
	if r.ErrorKind != "timeout" || r.Comparable() {
		t.Fatalf("timeout lost: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = (Fetcher{Config: Config{AllowPrivate: true}}).Fetch(ctx, q)
	if r.ErrorKind != "canceled" {
		t.Fatalf("cancellation lost: %+v", r)
	}
}

func TestNonPublicDestinationsRejectedBeforeConnection(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	q := localRequest(t, server.URL, "/")
	r := (Fetcher{}).Fetch(context.Background(), q)
	if r.ErrorKind != "non_public_address" || calls.Load() != 0 {
		t.Fatalf("private address fetched: %+v", r)
	}
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1", "224.0.0.1", "fc00::1", "fe80::1"} {
		if PublicAddress(netip.MustParseAddr(ip)) {
			t.Errorf("special address %s classified public", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !PublicAddress(netip.MustParseAddr(ip)) {
			t.Errorf("public address %s rejected", ip)
		}
	}
}

func TestConcurrentFetcherKeepsIndependentEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, r.URL.Path) }))
	defer server.Close()
	fetcher := Fetcher{Config: Config{AllowPrivate: true}}
	base := localRequest(t, server.URL, "/")
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q := base
			q.Path = fmt.Sprintf("/request-%d", i)
			r := fetcher.Fetch(context.Background(), q)
			if r.Error != "" || string(r.Body) != q.Path || !strings.HasSuffix(r.FinalURL, q.Path) {
				t.Errorf("concurrent evidence mixed: %+v", r)
			}
		}(i)
	}
	wg.Wait()
}
