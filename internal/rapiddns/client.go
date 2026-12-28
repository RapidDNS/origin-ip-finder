// Package rapiddns reads stored exact-hostname A/AAAA observations from RapidDNS.
package rapiddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBaseURL   = "https://rapiddns.io"
	maxResponseBytes = 1 << 20
	maxRetryDelay    = 5 * time.Minute
	SourceAPI        = "rapiddns_api"
	SourceExport     = "local_export"
)

// Options configures one shared, concurrency-safe client. Zero Timeout and
// MaxPages select 30 seconds per attempt and 100 pages. Zero Retries disables
// retries; zero MinInterval disables spacing. The caller should reuse a client
// across hosts so that spacing and server-requested cooldowns are shared.
type Options struct {
	BaseURL     string
	APIKey      string
	Timeout     time.Duration
	MaxPages    int
	Retries     int
	MinInterval time.Duration
}

// Record is one stored observation. RecordedDate may be empty; it is never a
// confirmed DNS change time, first-seen time or last-seen time.
type Record struct {
	IP           string `json:"ip"`
	Type         string `json:"type"`
	RecordedDate string `json:"recorded_date"`
}

// History describes fetched observations. Complete refers only to successful
// traversal of the API's available data without a reported or local limit. It
// does not imply complete historical coverage or a consistent database snapshot.
type History struct {
	Hostname         string   `json:"hostname"`
	Records          []Record `json:"records"`
	Limited          bool     `json:"limited"`
	Complete         bool     `json:"complete"`
	Pages            int      `json:"pages"`
	TimestampMeaning string   `json:"timestamp_meaning"`
	Source           string   `json:"source,omitempty"`
}

// APIError is an unsuccessful API response. Message never contains the API key.
type APIError struct {
	StatusCode int
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("RapidDNS API returned HTTP %d: %s", e.StatusCode, e.Message)
}

// Client must not be copied after use.
type Client struct {
	endpoint    url.URL
	key         string
	http        *http.Client
	maxPages    int
	retries     int
	interval    time.Duration
	gate        chan struct{}
	mu          sync.Mutex
	nextRequest time.Time
}

// NewClient accepts an HTTPS origin without credentials, query or path. Plain
// HTTP is permitted only for literal loopback addresses in local test servers.
// Redirects are never followed, even on the same origin.
func NewClient(options Options) (*Client, error) {
	if options.BaseURL == "" {
		options.BaseURL = DefaultBaseURL
	}
	u, err := url.Parse(options.BaseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("RapidDNS base URL must be an HTTPS origin without credentials, path, query or fragment")
	}
	loopback := false
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		loopback = addr.IsLoopback()
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, errors.New("RapidDNS base URL requires HTTPS (HTTP is allowed only for literal loopback test addresses)")
	}
	if options.APIKey == "" {
		return nil, errors.New("RapidDNS API key is required")
	}
	for _, c := range options.APIKey {
		if c <= 32 || c >= 127 {
			return nil, errors.New("RapidDNS API key must contain only visible ASCII characters")
		}
	}
	if options.Timeout < 0 || options.MaxPages < 0 || options.Retries < 0 || options.MinInterval < 0 {
		return nil, errors.New("RapidDNS timeout, page limit, retries and request interval cannot be negative")
	}
	if options.Timeout == 0 {
		options.Timeout = 30 * time.Second
	}
	if options.MaxPages == 0 {
		options.MaxPages = 100
	}
	if options.MaxPages > 100 {
		return nil, errors.New("RapidDNS supports at most 100 history pages")
	}
	if options.Retries > 10 {
		return nil, errors.New("RapidDNS retries must be between 0 and 10")
	}
	u.Path = "/api/subdomain-ip-history"
	u.RawPath = ""
	client := &Client{
		endpoint: *u, key: options.APIKey, maxPages: options.MaxPages,
		retries: options.Retries, interval: options.MinInterval,
		gate: make(chan struct{}, 1),
		http: &http.Client{Timeout: options.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	client.gate <- struct{}{}
	return client, nil
}

// History returns partial, verified records along with an error if a later page
// fails. Callers must check the error and Complete before describing the result.
// Hostnames must be ASCII; use an IDNA A-label for an internationalized name.
func (c *Client) History(ctx context.Context, hostname string) (History, error) {
	hostname, err := normalizeHostname(hostname)
	history := History{Hostname: hostname, Records: make([]Record, 0), Source: SourceAPI}
	if err != nil {
		return history, err
	}
	seen := make(map[Record]struct{})
	for page := 1; page <= c.maxPages; page++ {
		data, err := c.fetchPage(ctx, hostname, page)
		if err != nil {
			return history, err
		}
		history.Pages++
		history.Limited = history.Limited || *data.Limited
		if history.TimestampMeaning != "" && history.TimestampMeaning != data.TimestampMeaning {
			return history, errors.New("RapidDNS timestamp meaning changed between pages")
		}
		history.TimestampMeaning = data.TimestampMeaning
		for _, record := range data.Records {
			if _, exists := seen[record]; exists {
				continue
			}
			seen[record] = struct{}{}
			history.Records = append(history.Records, record)
		}
		if !*data.HasNext {
			history.Complete = !history.Limited
			return history, nil
		}
	}
	history.Limited = true
	return history, nil
}

type pageData struct {
	Hostname         string   `json:"hostname"`
	Records          []Record `json:"records"`
	Page             int      `json:"page"`
	PageSize         int      `json:"page_size"`
	AvailableRecords *int     `json:"available_records"`
	Limited          *bool    `json:"limited"`
	HasNext          *bool    `json:"has_next"`
	TimestampMeaning string   `json:"timestamp_meaning"`
}

func (c *Client) fetchPage(ctx context.Context, hostname string, page int) (*pageData, error) {
	u := c.endpoint
	u.RawQuery = url.Values{"hostname": {hostname}, "page": {strconv.Itoa(page)}}.Encode()
	for attempt := 0; ; attempt++ {
		if err := c.waitTurn(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, errors.New("cannot construct RapidDNS request")
		}
		req.Header.Set("X-API-KEY", c.key)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "origin-ip-finder/1")
		response, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("RapidDNS request failed: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
		response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read RapidDNS response: %w", readErr)
		}
		if len(body) > maxResponseBytes {
			return nil, errors.New("RapidDNS response exceeds 1 MiB limit")
		}
		if response.StatusCode == http.StatusOK {
			return decodePage(body, hostname, page)
		}
		apiErr, dailyLimit := c.responseError(response, body)
		retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 && response.StatusCode <= 599
		if apiErr.RetryAfter > 0 {
			c.deferRequests(apiErr.RetryAfter)
		}
		if !retryable || dailyLimit || attempt >= c.retries || apiErr.RetryAfter > maxRetryDelay {
			return nil, apiErr
		}
		delay := time.Second << attempt
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		if apiErr.RetryAfter > delay {
			delay = apiErr.RetryAfter
		}
		c.deferRequests(delay)
	}
}

func decodePage(body []byte, hostname string, page int) (*pageData, error) {
	var envelope struct {
		Data *pageData `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, errors.New("RapidDNS returned invalid history JSON")
	}
	d := envelope.Data
	if d == nil || d.Hostname != hostname || d.Records == nil || d.Page != page || d.PageSize != 100 || d.AvailableRecords == nil || d.Limited == nil || d.HasNext == nil || d.TimestampMeaning == "" {
		return nil, errors.New("RapidDNS returned missing or inconsistent history fields")
	}
	available := *d.AvailableRecords
	expected := available - (page-1)*d.PageSize
	if expected < 0 {
		expected = 0
	}
	if expected > d.PageSize {
		expected = d.PageSize
	}
	if available < 0 || available > 10000 || len(d.Records) != expected || *d.HasNext != (page*d.PageSize < available) {
		return nil, errors.New("RapidDNS returned inconsistent history pagination")
	}
	for i := range d.Records {
		r := &d.Records[i]
		addr, err := netip.ParseAddr(r.IP)
		if err != nil || addr.Zone() != "" || (r.Type != "A" && r.Type != "AAAA") || (r.Type == "A") != addr.Is4() {
			return nil, errors.New("RapidDNS returned an invalid IP observation")
		}
		r.IP = addr.String()
		if r.RecordedDate != "" {
			if _, err := time.Parse("2006-01-02", r.RecordedDate); err != nil {
				return nil, errors.New("RapidDNS returned an invalid stored record date")
			}
		}
	}
	return d, nil
}

func (c *Client) responseError(response *http.Response, body []byte) (*APIError, bool) {
	var envelope struct {
		Error      string      `json:"error"`
		Message    string      `json:"message"`
		DailyLimit *int        `json:"daily_limit"`
		RetryAfter json.Number `json:"retry_after"`
	}
	_ = json.Unmarshal(body, &envelope)
	message := envelope.Error
	if message == "" {
		message = envelope.Message
	}
	if message == "" {
		message = http.StatusText(response.StatusCode)
	}
	if response.StatusCode >= 300 && response.StatusCode <= 399 {
		message = "redirect refused to protect API credentials"
	}
	message = strings.ReplaceAll(message, c.key, "[REDACTED]")
	message = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, message)
	if len(message) > 512 {
		message = message[:512]
	}
	delay := retryAfter(response.Header.Get("Retry-After"), time.Now())
	if seconds, err := envelope.RetryAfter.Int64(); err == nil && seconds > 0 {
		jsonDelay := durationSeconds(seconds)
		if jsonDelay > delay {
			delay = jsonDelay
		}
	}
	return &APIError{StatusCode: response.StatusCode, Message: message, RetryAfter: delay}, response.StatusCode == 429 && envelope.DailyLimit != nil
}

func retryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
		return durationSeconds(seconds)
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return date.Sub(now)
	}
	return 0
}

func durationSeconds(seconds int64) time.Duration {
	if seconds <= 0 {
		return 0
	}
	const maxSeconds = int64((1<<63 - 1) / int64(time.Second))
	if seconds > maxSeconds {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(seconds) * time.Second
}

func (c *Client) deferRequests(delay time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	until := time.Now().Add(delay)
	if until.After(c.nextRequest) {
		c.nextRequest = until
	}
}

func (c *Client) waitTurn(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.gate:
	}
	defer func() { c.gate <- struct{}{} }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		delay := time.Until(c.nextRequest)
		if delay <= 0 {
			c.nextRequest = time.Now().Add(c.interval)
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func normalizeHostname(value string) (string, error) {
	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	invalid := func() (string, error) {
		return "", errors.New("history hostname must be an ASCII hostname without a URL, IP address, port or wildcard (use punycode for IDNs)")
	}
	if len(hostname) > 253 || !strings.Contains(hostname, ".") {
		return invalid()
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		return invalid()
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return invalid()
		}
		for _, char := range label {
			if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-' {
				continue
			}
			return invalid()
		}
	}
	return hostname, nil
}
