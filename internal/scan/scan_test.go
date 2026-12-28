package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RapidDNS/origin-ip-finder/internal/exporthistory"
	"github.com/RapidDNS/origin-ip-finder/internal/exportstats"
	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/rapiddns"
)

type historyFunc func(context.Context, string) (rapiddns.History, error)

func (f historyFunc) History(ctx context.Context, host string) (rapiddns.History, error) {
	return f(ctx, host)
}

// All classifications and addresses here are fixture-only. Fetch and Resolve
// are injected, so tests never connect to these illustrative public addresses.
func fixtureDatabase(t *testing.T) *netclass.Database {
	t.Helper()
	doc := netclass.Document{SchemaVersion: 1, Version: "unit-test", VerifiedAt: "2026-09-06"}
	for _, spec := range []struct{ name, category, scope, cidr string }{
		{"Fixture edge", "cdn", "edge", "8.0.0.2/32"},
		{"Fixture cloud", "cloud", "cloud", "8.0.0.3/32"},
		{"Fixture egress", "cdn", "origin-egress", "8.0.0.5/32"},
		{"Fixture WAF", "waf", "edge", "8.0.0.6/32"},
	} {
		doc.Networks = append(doc.Networks, netclass.Network{Provider: spec.name, Category: spec.category, Scope: spec.scope, SourceURL: "https://example.com/test-fixture", VerifiedAt: doc.VerifiedAt, CIDRs: []string{spec.cidr}})
		doc.Coverage = append(doc.Coverage, netclass.Coverage{Provider: spec.name, Status: "verified", Detail: "Unit test fixture only", SourceURL: "https://example.com/test-fixture"})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	db, err := netclass.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func fixtureResponse(q probe.Request, content, title string) probe.Response {
	digest := sha256.Sum256([]byte(content))
	return probe.Response{Scheme: q.Scheme, URL: q.Scheme + "://" + q.Hostname + q.Path, FinalURL: q.Scheme + "://" + q.Hostname + q.Path, RemoteIP: q.IPs[0].String(), Status: 200, ContentType: "text/html", Title: title, Bytes: int64(len(content)), SHA256: hex.EncodeToString(digest[:]), TLSVerified: q.Scheme == "https", Body: []byte(content)}
}

func newFixtureScanner(t *testing.T, records []rapiddns.Record) *Scanner {
	t.Helper()
	api := historyFunc(func(ctx context.Context, host string) (rapiddns.History, error) {
		if ctx.Err() != nil {
			return rapiddns.History{}, ctx.Err()
		}
		return rapiddns.History{Hostname: host, Records: records, Complete: true, Pages: 1, TimestampMeaning: "stored_record_date"}, nil
	})
	scanner, err := New(api, fixtureDatabase(t), Options{Concurrency: 3, MaxIPs: 100, BaselineSamples: 2, Path: "/app?view=main", Probe: probe.Config{Timeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	scanner.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.0.0.1")}, nil
	}
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		return fixtureResponse(q, "application-specific content", "Example application")
	}
	return scanner
}

func historyRecords(ips ...string) []rapiddns.Record {
	var records []rapiddns.Record
	for _, ip := range ips {
		records = append(records, rapiddns.Record{IP: ip, Type: "A", RecordedDate: "2026-09-06"})
	}
	return records
}

func TestMatchingClassificationCurrentProxyCloudUnknownAndEgress(t *testing.T) {
	scanner := newFixtureScanner(t, historyRecords("8.0.0.1", "8.0.0.2", "8.0.0.3", "8.0.0.4", "8.0.0.5", "8.0.0.6"))
	result := scanner.Scan(context.Background(), " API.Example.COM. ")
	if len(result.Errors) != 0 || result.Hostname != "api.example.com" || len(result.Candidates) != 6 {
		t.Fatalf("scan failed: %+v", result)
	}
	for i, expected := range []struct {
		classification string
		origin         bool
	}{
		{"matched_current_address", false}, {"matched_known_proxy", false},
		{"matched_cloud_host", true}, {"matched_unclassified_ip", true},
		{"matched_proxy_egress_range", false}, {"matched_known_proxy", false},
	} {
		candidate := result.Candidates[i]
		if candidate.Classification != expected.classification || candidate.OriginCandidate != expected.origin {
			t.Errorf("candidate %s: got %s origin=%t", candidate.IP, candidate.Classification, candidate.OriginCandidate)
		}
		if len(candidate.Checks) != 2 || !candidate.Checks[0].Matched || !candidate.Checks[1].Matched {
			t.Errorf("missing HTTP/HTTPS matches for %s", candidate.IP)
		}
		for _, check := range candidate.Checks {
			if len(check.Response.Body) != 0 || len(check.Matches) == 0 {
				t.Errorf("body retained or match references absent: %+v", check)
			}
		}
	}
	if len(result.Candidates[3].Networks) != 0 || !hasWarning(result.Candidates[3].Warnings, "coverage is incomplete") {
		t.Fatal("unknown network must retain coverage uncertainty")
	}
	if len(result.Candidates[4].Networks) != 1 || result.Candidates[4].Networks[0].Scope != "origin-egress" || result.Candidates[4].Networks[0].IsEdgeProxy() {
		t.Fatal("proxy egress evidence must retain its direction without claiming an edge endpoint")
	}
	for _, baseline := range result.Baselines {
		if !baseline.Stable || len(baseline.Samples) != 2 {
			t.Errorf("stable baseline lost: %+v", baseline)
		}
		for _, sample := range baseline.Samples {
			if sample.Body != nil {
				t.Fatal("baseline body retained in report")
			}
		}
	}
}

func TestChangingAndSingleSampleBaselinesDoNotProduceOrigin(t *testing.T) {
	for _, changing := range []bool{false, true} {
		t.Run(fmt.Sprintf("changing=%t", changing), func(t *testing.T) {
			scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
			if !changing {
				scanner.Options.BaselineSamples = 1
			}
			counts := map[string]int{}
			scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
				body := "variant-one"
				if q.IPs[0].String() == "8.0.0.1" {
					counts[q.Scheme]++
					if counts[q.Scheme] > 1 {
						body = "variant-two"
					}
				}
				return fixtureResponse(q, body, "Example application")
			}
			result := scanner.Scan(context.Background(), "api.example.com")
			candidate := result.Candidates[0]
			if candidate.Classification != "matched_unstable_baseline" || candidate.OriginCandidate || !hasWarning(result.Warnings, "baseline_not_stable") {
				t.Fatalf("unstable match promoted: %+v", result)
			}
		})
	}
}

func TestGenericAndSoftErrorPagesNeverProduceOrigin(t *testing.T) {
	for _, title := range []string{"Welcome to nginx!", "Apache2 Ubuntu Default Page", "IIS Windows Server", "Just a moment...", "Attention Required! | Cloudflare", "Default Web Site Page", "Access Denied", "403 Forbidden", "404 Not Found"} {
		t.Run(title, func(t *testing.T) {
			scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
			scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
				return fixtureResponse(q, "same generic or error page", title)
			}
			result := scanner.Scan(context.Background(), "api.example.com")
			candidate := result.Candidates[0]
			if candidate.Classification != "matched_generic_page" || candidate.OriginCandidate {
				t.Fatalf("generic/error match promoted: %+v", candidate)
			}
		})
	}
}

func TestRedirectFailureOrDifferentEvidenceCannotMatch(t *testing.T) {
	for _, kind := range []string{"redirect", "error-status", "truncated", "content-type", "path", "body"} {
		t.Run(kind, func(t *testing.T) {
			scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
			scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
				r := fixtureResponse(q, "same apparent application content", "Example")
				if q.IPs[0].String() == "8.0.0.1" {
					return r
				}
				switch kind {
				case "redirect":
					r.Error = "cross-host redirect stopped"
					r.ErrorKind = "redirect_blocked"
					r.Status = 302
				case "error-status":
					r.Status = 503
				case "truncated":
					r.Truncated = true
				case "content-type":
					r.ContentType = "application/json"
				case "path":
					r.FinalURL += "-different"
				case "body":
					r.SHA256 = "different-hash"
				}
				return r
			}
			result := scanner.Scan(context.Background(), "api.example.com")
			if result.Candidates[0].Classification != "no_content_match" || result.Candidates[0].OriginCandidate {
				t.Fatalf("invalid evidence matched: %+v", result.Candidates[0])
			}
		})
	}
}

func TestHistoryMetadataPartialFailureDeduplicationAndLocalCap(t *testing.T) {
	scanner := newFixtureScanner(t, nil)
	records := historyRecords("8.0.0.4", "8.0.0.4", "8.0.0.3", "8.0.0.5")
	records[1].RecordedDate = "2026-09-05"
	scanner.API = historyFunc(func(context.Context, string) (rapiddns.History, error) {
		return rapiddns.History{Records: records, Pages: 2, Limited: true, Complete: false, TimestampMeaning: "stored_record_date"}, errors.New("later page unavailable")
	})
	scanner.Options.MaxIPs = 2
	result := scanner.Scan(context.Background(), "api.example.com")
	if result.History.Records != 4 || result.History.UniqueIPs != 3 || result.History.TestedIPs != 2 || result.History.Pages != 2 || result.History.Complete || !result.History.Limited || result.History.TimestampMeaning != "stored_record_date" {
		t.Fatalf("history metadata lost: %+v", result.History)
	}
	if len(result.Candidates) != 2 || len(result.Candidates[0].RecordedDates) != 2 || !hasWarning(result.Warnings, "history_incomplete") || !hasWarning(result.Warnings, "candidate_limit") || len(result.Errors) != 1 {
		t.Fatalf("partial result not surfaced: %+v", result)
	}
}

func TestFailedTLSCannotMatchButSuccessfulHTTPRemainsEvidence(t *testing.T) {
	scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		if q.Scheme == "https" {
			return probe.Response{Scheme: q.Scheme, Error: "certificate verification failed", ErrorKind: "tls_verification_failed"}
		}
		return fixtureResponse(q, "complete HTTP application content", "Application")
	}
	result := scanner.Scan(context.Background(), "api.example.com")
	candidate := result.Candidates[0]
	if !candidate.OriginCandidate || candidate.Classification != "matched_unclassified_ip" {
		t.Fatalf("valid HTTP evidence was lost: %+v", candidate)
	}
	if !candidate.Checks[0].Matched || candidate.Checks[1].Matched || candidate.Checks[1].Response.TLSVerified || candidate.Checks[1].Response.ErrorKind != "tls_verification_failed" {
		t.Fatalf("TLS verification failure was treated as a match: %+v", candidate.Checks)
	}
}

func TestSharedScannerConcurrentRunsKeepHostEvidenceSeparate(t *testing.T) {
	scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := fmt.Sprintf("host-%d.example.com", i)
			result := scanner.Scan(context.Background(), host)
			if len(result.Errors) != 0 || result.Hostname != host || len(result.Candidates) != 1 {
				t.Errorf("concurrent scan failed: %+v", result)
				return
			}
			for _, check := range result.Candidates[0].Checks {
				if !strings.Contains(check.Response.FinalURL, "://"+host+"/") || !check.Matched {
					t.Errorf("host evidence mixed: host=%s response=%+v", host, check)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestPrivateAddressesSkippedAndNotCountedAsTested(t *testing.T) {
	scanner := newFixtureScanner(t, historyRecords("10.0.0.1", "8.0.0.4"))
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		for _, ip := range q.IPs {
			if ip.IsPrivate() {
				t.Errorf("private IP passed to fetch: %s", ip)
			}
		}
		return fixtureResponse(q, "application content", "Application")
	}
	result := scanner.Scan(context.Background(), "api.example.com")
	if result.Candidates[0].Classification != "skipped_non_public" || len(result.Candidates[0].Checks) != 0 || result.Candidates[0].OriginCandidate {
		t.Fatalf("private IP was tested: %+v", result.Candidates[0])
	}
	if result.History.TestedIPs != 1 {
		t.Fatalf("skipped address counted as tested: %+v", result.History)
	}
}

func TestCurrentAddressDeduplicationAndPublicFiltering(t *testing.T) {
	scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
	scanner.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.0.0.1"), netip.MustParseAddr("::ffff:8.0.0.1"), netip.MustParseAddr("10.0.0.1")}, nil
	}
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		if len(q.IPs) != 1 || q.IPs[0].IsPrivate() {
			t.Errorf("unfiltered/duplicate IPs reached fetch: %v", q.IPs)
		}
		return fixtureResponse(q, "application content", "Application")
	}
	result := scanner.Scan(context.Background(), "api.example.com")
	if len(result.CurrentIPs) != 2 || len(result.Errors) != 0 {
		t.Fatalf("DNS filtering failed: %+v", result)
	}
}

func TestNoHistoryOrNoUsableBaselineDoesNotProbeCandidates(t *testing.T) {
	t.Run("empty-history", func(t *testing.T) {
		scanner := newFixtureScanner(t, nil)
		scanner.Resolve = func(context.Context, string) ([]netip.Addr, error) {
			t.Error("empty history triggered DNS")
			return nil, nil
		}
		scanner.Fetch = func(context.Context, probe.Request) probe.Response {
			t.Error("empty history triggered probe")
			return probe.Response{}
		}
		result := scanner.Scan(context.Background(), "api.example.com")
		if len(result.Candidates) != 0 || !result.History.Complete {
			t.Fatalf("empty history misrepresented: %+v", result)
		}
	})
	t.Run("bad-baseline", func(t *testing.T) {
		scanner := newFixtureScanner(t, historyRecords("8.0.0.4"))
		scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
			if q.IPs[0].String() != "8.0.0.1" {
				t.Error("candidate fetched without comparable baseline")
			}
			return probe.Response{Error: "timeout", ErrorKind: "timeout"}
		}
		result := scanner.Scan(context.Background(), "api.example.com")
		if len(result.Candidates) != 0 || len(result.Errors) == 0 {
			t.Fatalf("missing baseline accepted: %+v", result)
		}
	})
}

func TestCandidateConcurrencyIsBoundedAndResultsStayInOrder(t *testing.T) {
	var ips []string
	for i := 10; i < 30; i++ {
		ips = append(ips, fmt.Sprintf("8.0.0.%d", i))
	}
	scanner := newFixtureScanner(t, historyRecords(ips...))
	scanner.Options.Concurrency = 3
	var active, peak atomic.Int32
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		if q.IPs[0].String() != "8.0.0.1" {
			current := active.Add(1)
			for {
				old := peak.Load()
				if old >= current || peak.CompareAndSwap(old, current) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			active.Add(-1)
		}
		return fixtureResponse(q, "application content", "Application")
	}
	result := scanner.Scan(context.Background(), "api.example.com")
	if peak.Load() > 3 || peak.Load() < 2 || result.History.TestedIPs != len(ips) {
		t.Fatalf("worker bound/count failed: peak=%d, history=%+v", peak.Load(), result.History)
	}
	for i, candidate := range result.Candidates {
		if candidate.IP != ips[i] || !candidate.OriginCandidate || len(candidate.Checks) != 2 {
			t.Errorf("concurrent result mixed at %d: %+v", i, candidate)
		}
	}
}

func TestCancellationStopsRemainingCandidates(t *testing.T) {
	scanner := newFixtureScanner(t, historyRecords("8.0.0.4", "8.0.0.5", "8.0.0.6", "8.0.0.7"))
	scanner.Options.Concurrency = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	var candidateCalls atomic.Int32
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		if q.IPs[0].String() != "8.0.0.1" {
			candidateCalls.Add(1)
			once.Do(cancel)
			return probe.Response{Error: context.Canceled.Error(), ErrorKind: "canceled"}
		}
		return fixtureResponse(q, "application content", "Application")
	}
	result := scanner.Scan(ctx, "api.example.com")
	if !hasWarning(result.Errors, "context canceled") || candidateCalls.Load() != 1 {
		t.Fatalf("cancellation not propagated: calls=%d errors=%v", candidateCalls.Load(), result.Errors)
	}
	for _, c := range result.Candidates {
		if c.OriginCandidate {
			t.Fatalf("cancelled candidate promoted: %+v", c)
		}
	}
}

func TestExportHistorySourceMetadataDatesAndWarnings(t *testing.T) {
	scanner := newFixtureScanner(t, nil)
	scanner.API = exporthistory.New(map[string][]exportstats.Record{
		"api.example.com": {{Address: "8.0.0.4", Date: "2026-09-01"}},
	})
	result := scanner.Scan(context.Background(), "api.example.com")
	if len(result.Errors) != 0 || result.History.Source != rapiddns.SourceExport || result.History.Pages != 0 ||
		result.History.Records != 1 || result.History.UniqueIPs != 1 || result.History.TestedIPs != 1 ||
		!result.History.Complete || result.History.Limited || !hasWarning(result.Warnings, "export_history") {
		t.Fatalf("export history metadata lost: %+v", result)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].IP != "8.0.0.4" || !result.Candidates[0].OriginCandidate {
		t.Fatalf("export address was not probed: %+v", result.Candidates)
	}
	if dates := result.Candidates[0].RecordedDates; len(dates) != 1 || dates[0] != "2026-09-01" {
		t.Fatalf("export record date lost: %v", dates)
	}
	scanner.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		t.Error("host absent from the export triggered DNS")
		return nil, nil
	}
	missing := scanner.Scan(context.Background(), "missing.example.com")
	if len(missing.Candidates) != 0 || missing.History.Source != rapiddns.SourceExport ||
		!hasWarning(missing.Warnings, "no_export_records") || !hasWarning(missing.Warnings, "export_history") {
		t.Fatalf("absent export host misrepresented: %+v", missing)
	}
}

func hasWarning(values []string, part string) bool {
	for _, value := range values {
		if strings.Contains(value, part) {
			return true
		}
	}
	return false
}
