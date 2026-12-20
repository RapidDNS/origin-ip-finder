// Package probe fetches pages while keeping the URL hostname, HTTP Host and TLS
// SNI intact and pinning every connection (including redirects) to selected IPs.
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Timeout      time.Duration
	MaxBodyBytes int64
	MaxRedirects int
	AllowPrivate bool
	UserAgent    string
}

type Request struct {
	Hostname string
	Path     string
	Scheme   string
	IPs      []netip.Addr
	// Port is normally zero (80/443). Explicit ports are useful for local tests.
	Port int
}

type Hop struct {
	Headers  map[string]string `json:"headers,omitempty"`
	URL      string            `json:"url"`
	RemoteIP string            `json:"remote_ip,omitempty"`
	Status   int               `json:"status"`
}

type Response struct {
	Headers     map[string]string `json:"headers,omitempty"`
	Scheme      string            `json:"scheme"`
	URL         string            `json:"url"`
	FinalURL    string            `json:"final_url,omitempty"`
	RemoteIP    string            `json:"remote_ip,omitempty"`
	Status      int               `json:"status,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Title       string            `json:"title,omitempty"`
	Bytes       int64             `json:"bytes"`
	SHA256      string            `json:"sha256,omitempty"`
	Truncated   bool              `json:"truncated"`
	TLSVerified bool              `json:"tls_verified"`
	DurationMS  int64             `json:"duration_ms"`
	Redirects   []Hop             `json:"redirects,omitempty"`
	Error       string            `json:"error,omitempty"`
	ErrorKind   string            `json:"error_kind,omitempty"`
	Body        []byte            `json:"-"`
}

func (r Response) Comparable() bool {
	return r.Error == "" && r.Status >= 200 && r.Status < 300 && !r.Truncated && r.Bytes > 0 && r.SHA256 != ""
}

type Fetcher struct{ Config Config }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

var titleRE = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
var tagRE = regexp.MustCompile(`<[^>]*>`)

// PublicAddress excludes private and special-purpose addresses. Unknown public
// addresses remain usable; this is a routing check, not a CDN classification.
func PublicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range specialNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var specialNetworks = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "100::/64", "2001:db8::/32", "2001:2::/48"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func (f Fetcher) Fetch(ctx context.Context, q Request) (out Response) {
	start := time.Now()
	defer func() { out.DurationMS = time.Since(start).Milliseconds() }()
	out.Scheme = q.Scheme
	cfg := f.Config
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 2 << 20
	}
	if cfg.MaxRedirects < 0 {
		cfg.MaxRedirects = 0
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "origin-ip-finder/1.0 (+https://github.com/RapidDNS/origin-ip-finder)"
	}
	fail := func(kind string, err error) Response { out.ErrorKind = kind; out.Error = err.Error(); return out }
	if q.Scheme != "http" && q.Scheme != "https" {
		return fail("invalid_request", errors.New("only HTTP and HTTPS are supported"))
	}
	if q.Hostname == "" || strings.ContainsAny(q.Hostname, "\r\n/@:#?[]") {
		return fail("invalid_request", errors.New("invalid hostname"))
	}
	if len(q.IPs) == 0 {
		return fail("no_address", errors.New("no IP addresses to connect to"))
	}
	for _, ip := range q.IPs {
		if !ip.IsValid() || (!cfg.AllowPrivate && !PublicAddress(ip)) {
			return fail("non_public_address", fmt.Errorf("address %s is not a public target", ip))
		}
	}
	path, err := url.ParseRequestURI(q.Path)
	if err != nil || path.IsAbs() || path.Host != "" || !strings.HasPrefix(q.Path, "/") || strings.HasPrefix(q.Path, "//") {
		return fail("invalid_request", errors.New("path must be a relative request path beginning with /"))
	}
	port := q.Port
	if port == 0 {
		if q.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return fail("invalid_request", errors.New("invalid port"))
	}
	host := q.Hostname
	if (q.Scheme == "http" && port != 80) || (q.Scheme == "https" && port != 443) {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	u := &url.URL{Scheme: q.Scheme, Host: host, Path: path.Path, RawPath: path.RawPath, RawQuery: path.RawQuery}
	out.URL = u.String()
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	var mu sync.Mutex
	var connected string
	var hops []Hop
	transport := &http.Transport{
		// A proxy could route a historical-IP request back to the live CDN.
		Proxy:                  nil,
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    cfg.Timeout,
		ResponseHeaderTimeout:  cfg.Timeout,
		MaxResponseHeaderBytes: 1 << 20,
		TLSClientConfig:        &tls.Config{ServerName: q.Hostname, MinVersion: tls.VersionTLS12},
	}
	transport.DialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		dialHost, dialPort, splitErr := net.SplitHostPort(address)
		if splitErr != nil || !strings.EqualFold(strings.TrimSuffix(dialHost, "."), strings.TrimSuffix(q.Hostname, ".")) {
			return nil, errors.New("refusing a connection outside the requested hostname")
		}
		if dialPort != "80" && dialPort != "443" && dialPort != strconv.Itoa(port) {
			return nil, errors.New("refusing a redirect to an unexpected port")
		}
		var lastErr error
		for _, ip := range q.IPs {
			c, e := (&net.Dialer{Timeout: cfg.Timeout}).DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), dialPort))
			if e == nil {
				mu.Lock()
				connected = ip.String()
				mu.Unlock()
				return c, nil
			}
			lastErr = e
			if dialCtx.Err() != nil {
				break
			}
		}
		return nil, lastErr
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(req)
		if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
			mu.Lock()
			hops = append(hops, Hop{URL: req.URL.String(), RemoteIP: connected, Status: resp.StatusCode, Headers: SelectedHeaders(resp.Header)})
			mu.Unlock()
		}
		return resp, err
	}), Timeout: cfg.Timeout}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > cfg.MaxRedirects {
			return errors.New("redirect limit reached")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("redirect scheme is not HTTP or HTTPS")
		}
		if req.URL.User != nil || !strings.EqualFold(req.URL.Hostname(), q.Hostname) {
			return errors.New("cross-host redirect stopped; its content cannot prove an IP match")
		}
		p := req.URL.Port()
		if p != "" && p != "80" && p != "443" && p != strconv.Itoa(port) {
			return errors.New("redirect to an unexpected port stopped")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, out.URL, nil)
	if err != nil {
		return fail("invalid_request", err)
	}
	req.Header.Set("User-Agent", cfg.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if addr, e := netip.ParseAddrPort(info.Conn.RemoteAddr().String()); e == nil {
			mu.Lock()
			connected = addr.Addr().Unmap().String()
			mu.Unlock()
		}
	}}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := client.Do(req)
	if resp != nil {
		out.Headers = SelectedHeaders(resp.Header)
	}
	mu.Lock()
	out.RemoteIP = connected
	out.Redirects = hops
	mu.Unlock()
	if err != nil {
		kind := "request_error"
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			kind = "tls_verification_failed"
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			kind = "timeout"
		}
		if errors.Is(err, context.Canceled) {
			kind = "canceled"
		}
		if resp != nil {
			out.Status = resp.StatusCode
			out.FinalURL = resp.Request.URL.String()
			resp.Body.Close()
			kind = "redirect_blocked"
		}
		return fail(kind, err)
	}
	defer resp.Body.Close()
	out.Status = resp.StatusCode
	out.FinalURL = resp.Request.URL.String()
	out.TLSVerified = resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0
	out.ContentType, _, _ = mime.ParseMediaType(resp.Header.Get("Content-Type"))
	body, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBodyBytes+1))
	if err != nil {
		return fail("body_read_error", err)
	}
	out.Truncated = int64(len(body)) > cfg.MaxBodyBytes
	if out.Truncated {
		body = body[:cfg.MaxBodyBytes]
	}
	out.Bytes = int64(len(body))
	out.Body = body
	if !out.Truncated {
		digest := sha256.Sum256(body)
		out.SHA256 = hex.EncodeToString(digest[:])
	}
	if title := titleRE.FindSubmatch(body); len(title) > 1 {
		out.Title = strings.Join(strings.Fields(html.UnescapeString(tagRE.ReplaceAllString(string(title[1]), ""))), " ")
		if len(out.Title) > 240 {
			out.Title = out.Title[:240]
		}
	}
	return out
}

// ExactMatch compares complete, successful responses at the same final path.
// Redirect-only, failed, empty and truncated responses can never match.
func ExactMatch(reference, candidate Response) bool {
	if !reference.Comparable() || !candidate.Comparable() {
		return false
	}
	if reference.Status != candidate.Status || reference.Bytes != candidate.Bytes || reference.SHA256 != candidate.SHA256 {
		return false
	}
	if reference.ContentType != candidate.ContentType {
		return false
	}
	a, e1 := url.Parse(reference.FinalURL)
	b, e2 := url.Parse(candidate.FinalURL)
	return e1 == nil && e2 == nil && strings.EqualFold(a.Hostname(), b.Hostname()) && a.EscapedPath() == b.EscapedPath() && a.RawQuery == b.RawQuery
}
