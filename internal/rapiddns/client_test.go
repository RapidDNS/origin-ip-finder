package rapiddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T, handler http.HandlerFunc, options Options) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	options.BaseURL = server.URL
	options.APIKey = "test-key-only"
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func writePage(w http.ResponseWriter, page, available int, limited bool, records []Record) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"hostname": "api.example.com", "page": page, "page_size": 100,
		"available_records": available, "has_next": page*100 < available,
		"limited": limited, "timestamp_meaning": "stored_record_date", "records": records,
	}})
}

func TestHistoryRealResponse(t *testing.T) {
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/subdomain-ip-history" || r.URL.Query().Get("hostname") != "api.example.com" || r.URL.Query().Get("page") != "1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		if r.Header.Get("X-API-KEY") != "test-key-only" || r.Header.Get("Authorization") != "" {
			t.Error("incorrect authentication")
		}
		_, _ = fmt.Fprint(w, `{"data":{"hostname":"api.example.com","records":[{"ip":"192.0.2.1","type":"A","recorded_date":"2026-09-06"},{"ip":"2001:db8::1","type":"AAAA","recorded_date":""}],"page":1,"page_size":100,"available_records":2,"limited":false,"has_next":false,"timestamp_meaning":"stored_record_date"}}`)
	}, Options{})
	history, err := client.History(context.Background(), " Api.Example.COM. ")
	if err != nil {
		t.Fatal(err)
	}
	if !history.Complete || history.Limited || history.Pages != 1 || len(history.Records) != 2 || history.TimestampMeaning != "stored_record_date" {
		t.Fatalf("incorrect result: %+v", history)
	}
	if history.Records[1].RecordedDate != "" {
		t.Fatal("unknown date must remain empty")
	}
}

func TestPaginationAndObservationDeduplication(t *testing.T) {
	var calls atomic.Int32
	first := make([]Record, 100)
	for i := range first {
		first[i] = Record{IP: fmt.Sprintf("192.0.2.%d", i+1), Type: "A", RecordedDate: "2026-09-06"}
	}
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == 1 {
			writePage(w, 1, 103, false, first)
			return
		}
		writePage(w, 2, 103, false, []Record{first[99], {IP: "192.0.2.100", Type: "A", RecordedDate: "2026-09-05"}, {IP: "2001:db8::1", Type: "AAAA", RecordedDate: ""}})
	}, Options{})
	history, err := client.History(context.Background(), "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || history.Pages != 2 || !history.Complete || len(history.Records) != 102 {
		t.Fatalf("pagination/deduplication failed: %+v", history)
	}
	if history.Records[100].RecordedDate != "2026-09-05" {
		t.Fatal("same IP on a distinct date was removed")
	}
}

func TestLimitsNeverClaimComplete(t *testing.T) {
	for _, localLimit := range []bool{false, true} {
		t.Run(fmt.Sprintf("local=%t", localLimit), func(t *testing.T) {
			records := make([]Record, 100)
			for i := range records {
				records[i] = Record{IP: "192.0.2.1", Type: "A"}
			}
			var calls atomic.Int32
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				available := 100
				if localLimit {
					available = 101
				}
				writePage(w, 1, available, !localLimit, records)
			}, Options{MaxPages: 1})
			history, err := client.History(context.Background(), "api.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if history.Complete || !history.Limited || calls.Load() != 1 || history.Pages != 1 {
				t.Fatalf("limit lost: %+v", history)
			}
		})
	}
}

func TestPartialResultAfterPageFailure(t *testing.T) {
	first := make([]Record, 100)
	for i := range first {
		first[i] = Record{IP: "192.0.2.1", Type: "A"}
	}
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			writePage(w, 1, 101, false, first)
			return
		}
		w.WriteHeader(503)
		_, _ = fmt.Fprint(w, `{"error":"DNS search is currently busy. Please retry shortly."}`)
	}, Options{})
	history, err := client.History(context.Background(), "api.example.com")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 503 {
		t.Fatalf("incorrect error: %v", err)
	}
	if history.Complete || history.Pages != 1 || len(history.Records) != 1 {
		t.Fatalf("partial records lost: %+v", history)
	}
}

func TestRetryTransientErrorsAndBoundAttempts(t *testing.T) {
	for _, status := range []int{429, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(status)
				_, _ = fmt.Fprint(w, `{"error":"temporarily unavailable"}`)
			}, Options{Retries: 1})
			_, err := client.History(context.Background(), "api.example.com")
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != status || calls.Load() != 2 {
				t.Fatalf("bounded retry failed: calls=%d, err=%v", calls.Load(), err)
			}
		})
	}
}

func TestRetryCanRecover(t *testing.T) {
	var calls atomic.Int32
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		writePage(w, 1, 0, false, []Record{})
	}, Options{Retries: 1})
	history, err := client.History(context.Background(), "api.example.com")
	if err != nil || !history.Complete || history.Pages != 1 || calls.Load() != 2 {
		t.Fatalf("recovery failed: %+v, %v", history, err)
	}
}

func TestKnownDailyAllowanceDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(429)
		_, _ = fmt.Fprint(w, `{"status":"error","message":"Daily API limit exceeded.","daily_limit":1000}`)
	}, Options{Retries: 2})
	_, err := client.History(context.Background(), "api.example.com")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || calls.Load() != 1 || apiErr.Message != "Daily API limit exceeded." {
		t.Fatalf("daily quota retried or lost: %v", err)
	}
}

func TestRetryAfterCancellation(t *testing.T) {
	for _, header := range []bool{false, true} {
		t.Run(fmt.Sprintf("header=%t", header), func(t *testing.T) {
			var calls atomic.Int32
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if header {
					w.Header().Set("Retry-After", "60")
				}
				w.WriteHeader(429)
				_, _ = fmt.Fprint(w, `{"error":"Rate limit exceeded","code":"rate_limit_exceeded","retry_after":60}`)
			}, Options{Retries: 2})
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			_, err := client.History(ctx, "api.example.com")
			if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
				t.Fatalf("retry wait not cancelled: %v, calls=%d", err, calls.Load())
			}
			client.mu.Lock()
			delay := time.Until(client.nextRequest)
			client.mu.Unlock()
			if delay < 50*time.Second {
				t.Fatalf("server cooldown not honored: %s", delay)
			}
		})
	}
}

func TestRetryAfterFormatsAndExcessiveDelay(t *testing.T) {
	now := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"10", 10 * time.Second}, {"-1", 0}, {"invalid", 0},
		{now.Add(time.Minute).Format(http.TimeFormat), time.Minute},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
	} {
		if got := retryAfter(tc.value, now); got != tc.want {
			t.Errorf("retryAfter(%q)=%s, want %s", tc.value, got, tc.want)
		}
	}
	var calls atomic.Int32
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(503)
	}, Options{Retries: 2})
	_, err := client.History(context.Background(), "api.example.com")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 24*time.Hour || calls.Load() != 1 {
		t.Fatalf("excessive delay must return without early retry: %v", err)
	}
}

func TestRejectRedirectWithoutLeakingKey(t *testing.T) {
	var redirectedCalls atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirectedCalls.Add(1) }))
	defer sink.Close()
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/capture", http.StatusFound)
	}, Options{Retries: 2})
	_, err := client.History(context.Background(), "api.example.com")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 302 || redirectedCalls.Load() != 0 {
		t.Fatalf("unsafe redirect: %v, calls=%d", err, redirectedCalls.Load())
	}
}

func TestSameOriginRedirectAlsoRejected(t *testing.T) {
	var calls atomic.Int32
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Redirect(w, r, "/another-path", 308) }, Options{})
	_, err := client.History(context.Background(), "api.example.com")
	if err == nil || calls.Load() != 1 {
		t.Fatalf("redirect must not bypass the shared rate gate: %v", err)
	}
}

func TestSharedRequestIntervalAndCancellation(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		writePage(w, 1, 0, false, []Record{})
	}, Options{MinInterval: 40 * time.Millisecond})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.History(context.Background(), "api.example.com"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	mu.Lock()
	for i := 1; i < len(times); i++ {
		if times[i].Sub(times[i-1]) < 25*time.Millisecond {
			t.Errorf("requests were not spaced: %v", times)
		}
	}
	mu.Unlock()
	client.deferRequests(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.History(ctx, "api.example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request sent: %v", err)
	}
}

func TestMalformedResponsesCannotBecomeEmptySuccess(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"data":null}`, `{"error":"temporarily unavailable"}`, `not-json`,
		`{"data":{"hostname":"api.example.com","records":[],"page":1,"page_size":100,"available_records":0,"has_next":false,"timestamp_meaning":"stored_record_date"}}`,
		`{"data":{"hostname":"other.example.com","records":[],"page":1,"page_size":100,"available_records":0,"limited":false,"has_next":false,"timestamp_meaning":"stored_record_date"}}`,
		`{"data":{"hostname":"api.example.com","records":[],"page":1,"page_size":100,"available_records":1,"limited":false,"has_next":false,"timestamp_meaning":"stored_record_date"}}`,
		`{"data":{"hostname":"api.example.com","records":[{"ip":"192.0.2.1","type":"AAAA","recorded_date":""}],"page":1,"page_size":100,"available_records":1,"limited":false,"has_next":false,"timestamp_meaning":"stored_record_date"}}`,
	} {
		t.Run(body[:min(len(body), 40)], func(t *testing.T) {
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, body) }, Options{})
			history, err := client.History(context.Background(), "api.example.com")
			if err == nil || history.Complete {
				t.Fatalf("invalid response accepted: %+v, %v", history, err)
			}
		})
	}
}

func TestServerCannotEchoKeyIntoError(t *testing.T) {
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid key " + r.Header.Get("X-API-KEY")})
	}, Options{})
	_, err := client.History(context.Background(), "api.example.com")
	if err == nil || strings.Contains(err.Error(), "test-key-only") {
		t.Fatalf("key leaked: %v", err)
	}
}

func TestRejectUnsafeOptionsAndInvalidHostnames(t *testing.T) {
	for _, base := range []string{"http://rapiddns.io", "http://localhost:1234", "https://user:pass@example.com", "https://example.com/api", "https://example.com?key=secret", "https://example.com#fragment", "https://"} {
		if _, err := NewClient(Options{BaseURL: base, APIKey: "test-only"}); err == nil {
			t.Errorf("accepted base URL %q", base)
		}
	}
	for _, options := range []Options{{}, {APIKey: "bad\nkey"}, {APIKey: "test-only", MaxPages: 101}, {APIKey: "test-only", Retries: -1}} {
		if _, err := NewClient(options); err == nil {
			t.Errorf("accepted invalid options")
		}
	}
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) { t.Error("invalid hostname reached server") }, Options{})
	for _, host := range []string{"", "localhost", "https://example.com", "example.com:443", "192.0.2.1", "*.example.com", "example..com", "-bad.example.com", "例子.com"} {
		if _, err := client.History(context.Background(), host); err == nil {
			t.Errorf("accepted hostname %q", host)
		}
	}
}
