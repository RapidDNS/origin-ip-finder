package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RapidDNS/origin-ip-finder/data"
	"github.com/RapidDNS/origin-ip-finder/internal/exporthistory"
	"github.com/RapidDNS/origin-ip-finder/internal/exportstats"
	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/output"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/rapiddns"
)

// Every test that could load a credential isolates both platform home variables.
func isolatedHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("RAPIDDNS_API_KEY", "")
	return home
}

func invoke(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	var out, err bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(input), &out, &err)
	return code, out.String(), err.String()
}

func TestHelpAndVersion(t *testing.T) {
	isolatedHome(t)
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}, {"networks"}, {"networks", "--help"}, {"scan", "--help"}} {
		code, out, err := invoke(t, "", args...)
		if code != 0 || len(out)+len(err) == 0 {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, out, err)
		}
	}
	for _, arg := range []string{"version", "--version"} {
		code, out, err := invoke(t, "", arg)
		want := fmt.Sprintf("origin-ip-finder %s (commit %s, built %s)\n", version, commit, buildDate)
		if code != 0 || out != want || err != "" {
			t.Fatalf("version output: code=%d stdout=%q stderr=%q", code, out, err)
		}
	}
}

func TestInvalidScanArguments(t *testing.T) {
	isolatedHome(t)
	t.Setenv("RAPIDDNS_API_KEY", "fake-validation-key")
	for _, domain := range []string{"https://example.com", "example.com:443", "192.0.2.1", "a..example", "-bad.example", "*.example.com", "example.com/path", "例子.com"} {
		t.Run(domain, func(t *testing.T) {
			code, out, err := invoke(t, "", "scan", "-d", domain)
			if code != 2 || out != "" || err == "" {
				t.Fatalf("invalid hostname accepted: code=%d stdout=%q stderr=%q", code, out, err)
			}
		})
	}
	cases := [][]string{
		{}, {"--unknown"}, {"--timeout", "0"}, {"--api-timeout", "-1s"},
		{"--format", "yaml"}, {"--max-body-bytes", "0"}, {"--max-redirects", "11"},
		{"--api-interval", "-1s"}, {"--concurrency", "0", "-d", "example.com"},
		{"--max-ips", "0", "-d", "example.com"}, {"--baseline-samples", "6", "-d", "example.com"},
		{"--max-pages", "101", "-d", "example.com"}, {"--api-retries", "11", "-d", "example.com"},
		{"--path", "//other.example/", "-d", "example.com"},
		{"--api-base-url", "http://example.com", "-d", "example.com"},
		{"--json", "report.txt", "--csv", "./report.txt", "-d", "example.com"},
	}
	for _, args := range cases {
		code, out, err := invoke(t, "", append([]string{"scan"}, args...)...)
		if code != 2 || out != "" || err == "" {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out, err)
		}
		if strings.Contains(err, "fake-validation-key") {
			t.Fatal("credential leaked in argument error")
		}
	}
}

func TestAPIKeySourcesAndPrecedence(t *testing.T) {
	home := isolatedHome(t)
	config := filepath.Join(home, ".rapiddns.yaml")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"fake-yaml-key", `"fake-yaml-key"`, `'fake-yaml-key'`} {
		write(config, "# Existing RapidDNS CLI configuration\nother: ignored\napi_key: "+value+"\n")
		key, err := loadAPIKey("")
		if err != nil || key != "fake-yaml-key" {
			t.Fatalf("YAML %q: key=%q err=%v", value, key, err)
		}
	}
	t.Setenv("RAPIDDNS_API_KEY", " fake-env-key\n")
	key, err := loadAPIKey("")
	if err != nil || key != "fake-env-key" {
		t.Fatalf("environment should override YAML: key=%q err=%v", key, err)
	}
	keyPath := filepath.Join(home, "key.txt")
	write(keyPath, "fake-file-key\r\n")
	key, err = loadAPIKey(keyPath)
	if err != nil || key != "fake-file-key" {
		t.Fatalf("explicit file should override environment: key=%q err=%v", key, err)
	}
	for _, value := range []string{"", "fake secret with spaces", "fake\nsecond-key", strings.Repeat("x", 16385)} {
		write(keyPath, value)
		key, err = loadAPIKey(keyPath)
		if err == nil || key != "" {
			t.Errorf("invalid key file accepted (length %d)", len(value))
		}
		if err != nil && value != "" && strings.Contains(err.Error(), value) {
			t.Fatal("error disclosed key content")
		}
	}
	if _, err := loadAPIKey(filepath.Join(home, "missing.txt")); err == nil {
		t.Fatal("missing explicit key file must not fall back to environment")
	}
	t.Setenv("RAPIDDNS_API_KEY", "")
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAPIKey(""); err == nil {
		t.Fatal("missing credentials accepted")
	}
}

func TestScanStdinAndCredentialSafeJSON(t *testing.T) {
	isolatedHome(t)
	const key = "fake-local-server-key"
	t.Setenv("RAPIDDNS_API_KEY", key)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("X-API-KEY") != key || r.URL.Query().Get("hostname") != "example.com" || strings.Contains(r.URL.String(), key) {
			t.Error("wrong hostname or credential transport")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"data":{"hostname":"example.com","records":[],"page":1,"page_size":100,"available_records":0,"limited":false,"has_next":false,"timestamp_meaning":"stored_record_date"}}`)
	}))
	defer server.Close()
	// Empty history avoids DNS and target requests entirely; only this local API is contacted.
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("NO_COLOR", "")
	code, out, err := invoke(t, "\ufeff# input list\n Example.COM. \nexample.com\n\n", "scan", "-l", "-", "--format", "json", "--api-base-url", server.URL, "--api-interval", "0", "--api-retries", "0", "--log", logPath, "--color", "always")
	if code != 0 || requests.Load() != 1 {
		t.Fatalf("scan failed or duplicate hostname requested: code=%d count=%d stderr=%q", code, requests.Load(), err)
	}
	if strings.Contains(out+err, key) {
		t.Fatal("credential leaked to output")
	}
	journal, readErr := os.ReadFile(logPath)
	if readErr != nil || !strings.Contains(string(journal), `"kind":"run_complete"`) || strings.Contains(string(journal), key) || strings.Contains(string(journal), `\u001b`) || strings.Contains(out, "\x1b[") || !strings.Contains(err, "\x1b[") {
		t.Fatalf("journal/color separation failed: %v", readErr)
	}
	var report output.Report
	if e := json.Unmarshal([]byte(out), &report); e != nil {
		t.Fatalf("stdout is not one valid JSON report: %v", e)
	}
	if len(report.Results) != 1 || report.Results[0].Hostname != "example.com" || !report.Results[0].History.Complete {
		t.Fatalf("incorrect normalized result: %+v", report.Results)
	}
	if report.SchemaVersion != 3 || report.Results[0].History.Source != "rapiddns_api" {
		t.Fatalf("expected report schema 3 with API source: %+v", report)
	}
}

func TestExportStatsCommand(t *testing.T) {
	isolatedHome(t)
	// Only non-address rows here: the command still saves its statistics, but
	// there is nothing to probe, so the test makes no DNS or HTTP requests.
	export := filepath.Join(t.TempDir(), "names.csv")
	data := "Domain,Address,Type,Date\n" +
		"example.com,target.example,CNAME,2026-01-01\n" +
		"www.example.com,target.example,CNAME,2026-01-02\n" +
		"outside.example.org,target.example,TXT,2026-01-03\n" +
		"*.example.com,target.example,TXT,2026-01-04\n" +
		"example.com,Unavailable,RESTRICTED,2026-01-05\n"
	if err := os.WriteFile(export, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "stats-out")
	code, out, errText := invoke(t, "", "export-stats", "--root", "example.com", "--out", dest, "--log", "none", "--color", "never", export)
	if code != 0 {
		t.Fatalf("export-stats failed: code=%d stdout=%q stderr=%q", code, out, errText)
	}
	if !strings.Contains(errText, "probing skipped") {
		t.Fatalf("empty probe set not reported: %s", errText)
	}
	for _, want := range []string{"Input rows", "Subdomains", "Distinct IPs", "Reports: " + dest, "HOSTNAME"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q: %s", want, out)
		}
	}
	txt, err := os.ReadFile(filepath.Join(dest, "report.txt"))
	if err != nil || !strings.HasPrefix(out, string(txt)) {
		t.Fatalf("stdout summary differs from report.txt: %v", err)
	}
	var saved exportstats.Report
	raw, err := os.ReadFile(filepath.Join(dest, "report.json"))
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Rows != 5 || saved.Accepted != 3 || saved.ExcludedTotal != 2 ||
		saved.Distinct.Subdomains == nil || *saved.Distinct.Subdomains != 1 || saved.Distinct.Wildcards != 1 ||
		saved.Distinct.IPs != 0 || saved.Scope != "Root and descendants" {
		t.Fatalf("invalid saved report: %+v err=%v", saved, err)
	}
	for _, name := range []string{"report.html", "report.csv"} {
		if _, err := os.Stat(filepath.Join(dest, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	code, out, errText = invoke(t, "", "export-stats", "--out", dest, export)
	if code != 1 || out != "" || !strings.Contains(errText, "already exists") {
		t.Fatalf("existing report directory accepted: code=%d stdout=%q stderr=%q", code, out, errText)
	}
	if code, _, errText := invoke(t, "", "export-stats"); code != 2 || !strings.Contains(errText, "Usage:") {
		t.Fatalf("missing inputs: code=%d stderr=%q", code, errText)
	}
	if code, out, _ := invoke(t, "", "export-stats", "--help"); code != 0 || out != "" {
		t.Fatalf("help: code=%d stdout=%q", code, out)
	}
	if code, _, _ := invoke(t, "", "export-stats", "--root", "*.example.com", export); code != 2 {
		t.Fatal("invalid root accepted")
	}
	if code, _, _ := invoke(t, "", "export-stats", filepath.Join(t.TempDir(), "missing.csv")); code != 1 {
		t.Fatal("missing input accepted")
	}
	for _, args := range [][]string{
		{"export-stats", "--format", "yaml", export},
		{"export-stats", "--timeout", "0", export},
		{"export-stats", "--max-redirects", "11", export},
	} {
		if code, _, _ := invoke(t, "", args...); code != 2 {
			t.Errorf("probe validation accepted: %v", args)
		}
	}
}

func TestExportStatsDefaultFlowProbesDiscoveredHostnames(t *testing.T) {
	isolatedHome(t)
	export := filepath.Join(t.TempDir(), "export.csv")
	data := "Domain,Address,Type,Date\n" +
		"app.example.com,8.0.0.4,A,2026-01-01\n" +
		"api.example.com,8.0.0.4,A,2026-01-01\n" +
		"*.example.com,8.0.0.4,A,2026-01-01\n" +
		"_dmarc.example.com,8.0.0.4,A,2026-01-01\n"
	if err := os.WriteFile(export, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	index, err := exportstats.Observe([]string{export}, "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	targets := discoverExportHosts(index.Records)
	if want := []string{"api.example.com", "app.example.com"}; !reflect.DeepEqual(targets, want) {
		t.Fatalf("discovered hostnames: got %v want %v", targets, want)
	}
	db, err := netclass.Load("")
	if err != nil {
		t.Fatal(err)
	}
	pf := probeFlags{format: "json", logFile: "none", color: "never", workers: 2, maxIPs: 10, samples: 2, timeout: time.Second, maxBody: 1 << 20, redirects: 2, path: "/"}
	scanner, err := newProbeScanner(exporthistory.New(index.Records), db, pf)
	if err != nil {
		t.Fatal(err)
	}
	scanner.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.0.0.1")}, nil
	}
	scanner.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		return fixtureProbeResponse(q)
	}
	var out, errOut bytes.Buffer
	recorder, err := output.OpenRecorder(pf.logFile, &errOut, false)
	if err != nil {
		t.Fatal(err)
	}
	code := runProbes(probeRun{
		ctx: context.Background(), scanner: scanner, recorder: recorder, targets: targets, meta: db.Metadata(),
		flags: pf, historySource: rapiddns.SourceExport, exportReport: &index.Report, stdout: &out, stderr: &errOut,
	})
	if code != 0 {
		t.Fatalf("runProbes failed: code=%d stderr=%s", code, errOut.String())
	}
	var report output.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.SchemaVersion != 3 || report.ExportStats == nil || len(report.Results) != 2 {
		t.Fatalf("report missing export stats or results: %+v", report)
	}
	for i, hostname := range targets {
		result := report.Results[i]
		if result.Hostname != hostname || result.History.Source != "local_export" || len(result.Errors) != 0 || len(result.Candidates) != 1 {
			t.Fatalf("result %d: %+v", i, result)
		}
		candidate := result.Candidates[0]
		if candidate.IP != "8.0.0.4" || !candidate.OriginCandidate || len(candidate.Checks) != 2 {
			t.Fatalf("export address not probed: %+v", candidate)
		}
	}
	text := errOut.String()
	for _, want := range []string{"[EXPORT_STATS]", "[1/2] api.example.com", "[2/2] app.example.com", "export_history"} {
		if !strings.Contains(text, want) {
			t.Errorf("stderr missing %q: %s", want, text)
		}
	}
}

func fixtureProbeResponse(q probe.Request) probe.Response {
	body := "application-specific content"
	digest := sha256.Sum256([]byte(body))
	url := q.Scheme + "://" + q.Hostname + q.Path
	return probe.Response{Scheme: q.Scheme, URL: url, FinalURL: url, RemoteIP: q.IPs[0].String(),
		Status: 200, ContentType: "text/html", Title: "Example application", Bytes: int64(len(body)),
		SHA256: hex.EncodeToString(digest[:]), TLSVerified: q.Scheme == "https"}
}

// useLocalProbeFixtures replaces DNS lookups and HTTP/HTTPS requests for the
// duration of a test, so command-level tests exercise the full probing flow
// without contacting real systems. Fixture addresses are never connected to.
func useLocalProbeFixtures(t *testing.T) {
	t.Helper()
	oldResolve, oldFetch := testResolve, testFetch
	testResolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.0.0.1")}, nil
	}
	testFetch = func(_ context.Context, q probe.Request) probe.Response {
		return fixtureProbeResponse(q)
	}
	t.Cleanup(func() {
		testResolve, testFetch = oldResolve, oldFetch
	})
}

func TestExportStatsEndToEndAutoProbesExportedHosts(t *testing.T) {
	isolatedHome(t)
	useLocalProbeFixtures(t)
	dir := t.TempDir()
	export := filepath.Join(dir, "export.csv")
	data := "Domain,Address,Type,Date\n" +
		"app.example.com,8.0.0.4,A,2026-01-01\n" +
		"api.example.com,8.0.0.4,A,2026-01-01\n" +
		"*.example.com,8.0.0.4,A,2026-01-01\n" +
		"cdn.example.com,target.example,CNAME,2026-01-01\n"
	if err := os.WriteFile(export, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	statsDir := filepath.Join(dir, "stats")
	jsonPath := filepath.Join(dir, "results.json")
	code, out, errText := invoke(t, "", "export-stats", "--root", "example.com", "--out", statsDir,
		"--json", jsonPath, "--log", "none", "--color", "never", export)
	if code != 0 {
		t.Fatalf("export-stats failed: code=%d stdout=%q stderr=%q", code, out, errText)
	}
	for _, want := range []string{"Input rows", "Reports: " + statsDir, "HOSTNAME", "api.example.com", "app.example.com", "200=match", "matched_unclassified_ip"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q: %s", want, out)
		}
	}
	if strings.Contains(out, "cdn.example.com") {
		t.Errorf("CNAME-only hostname was probed: %s", out)
	}
	for _, want := range []string{"[1/2] api.example.com", "[2/2] app.example.com", "[EXPORT_STATS]", "[RUN_COMPLETE]"} {
		if !strings.Contains(errText, want) {
			t.Errorf("stderr missing %q: %s", want, errText)
		}
	}
	for _, name := range []string{"report.html", "report.txt", "report.json", "report.csv"} {
		if _, err := os.Stat(filepath.Join(statsDir, name)); err != nil {
			t.Errorf("missing stats file %s: %v", name, err)
		}
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var report output.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.SchemaVersion != 3 || report.ExportStats == nil || report.ExportStats.Rows != 4 ||
		report.ExportStats.Accepted != 4 || report.ExportStats.Distinct.IPs != 1 || report.ExportStats.Distinct.Subdomains == nil || *report.ExportStats.Distinct.Subdomains != 3 {
		t.Fatalf("unexpected export stats: %+v", report.ExportStats)
	}
	if len(report.Results) != 2 {
		t.Fatalf("unexpected results: %+v", report.Results)
	}
	for i, hostname := range []string{"api.example.com", "app.example.com"} {
		result := report.Results[i]
		if result.Hostname != hostname || result.History.Source != "local_export" || result.History.Records != 1 ||
			len(result.Errors) != 0 || len(result.Candidates) != 1 {
			t.Fatalf("result %d: %+v", i, result)
		}
		candidate := result.Candidates[0]
		if candidate.IP != "8.0.0.4" || !candidate.OriginCandidate || len(candidate.Checks) != 2 || len(candidate.RecordedDates) != 1 || candidate.RecordedDates[0] != "2026-01-01" {
			t.Fatalf("export address not probed: %+v", candidate)
		}
	}
}

func TestScanExportWithoutTargetsDiscoversAndProbes(t *testing.T) {
	isolatedHome(t)
	useLocalProbeFixtures(t)
	dir := t.TempDir()
	export := filepath.Join(dir, "export.csv")
	data := "Domain,Address,Type,Date\n" +
		"app.example.com,8.0.0.4,A,2026-01-01\n" +
		"api.example.com,8.0.0.4,A,2026-01-01\n" +
		"*.example.com,8.0.0.4,A,2026-01-01\n"
	if err := os.WriteFile(export, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := invoke(t, "", "scan", "--export", export, "--format", "json", "--log", "none", "--color", "never")
	if code != 0 {
		t.Fatalf("scan failed: code=%d stdout=%q stderr=%q", code, out, errText)
	}
	var report output.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.SchemaVersion != 3 || report.ExportStats == nil || report.ExportStats.Scope != "Entire export" || len(report.Results) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	for i, hostname := range []string{"api.example.com", "app.example.com"} {
		result := report.Results[i]
		if result.Hostname != hostname || result.History.Source != "local_export" || len(result.Errors) != 0 ||
			len(result.Candidates) != 1 || !result.Candidates[0].OriginCandidate || result.Candidates[0].IP != "8.0.0.4" {
			t.Fatalf("result %d: %+v", i, result)
		}
	}
	for _, want := range []string{"[1/2] api.example.com", "[2/2] app.example.com"} {
		if !strings.Contains(errText, want) {
			t.Errorf("stderr missing %q: %s", want, errText)
		}
	}
}

func TestScanAPISingleAndBatchEndToEnd(t *testing.T) {
	isolatedHome(t)
	useLocalProbeFixtures(t)
	const key = "fake-e2e-key"
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		host := r.URL.Query().Get("hostname")
		if r.Header.Get("X-API-KEY") != key || r.URL.Query().Get("page") != "1" ||
			(host != "app.example.com" && host != "api.example.com") {
			t.Errorf("unexpected API request: host=%q", host)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"data":{"hostname":%q,"records":[{"ip":"8.0.0.4","type":"A","recorded_date":"2026-01-01"}],"page":1,"page_size":100,"available_records":1,"limited":false,"has_next":false,"timestamp_meaning":"stored_record_date"}}`, host)
	}))
	defer server.Close()
	keyPath := filepath.Join(t.TempDir(), "key.txt")
	if err := os.WriteFile(keyPath, []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := invoke(t, "app.example.com\napi.example.com\n", "scan", "-l", "-",
		"--api-base-url", server.URL, "--api-key-file", keyPath, "--api-interval", "0",
		"--format", "json", "--log", "none", "--color", "never")
	if code != 0 || requests.Load() != 2 {
		t.Fatalf("batch API scan failed: code=%d requests=%d stdout=%q stderr=%q", code, requests.Load(), out, errText)
	}
	if strings.Contains(out+errText, key) {
		t.Fatal("credential leaked to output")
	}
	var report output.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.SchemaVersion != 3 || report.ExportStats != nil || len(report.Results) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	for i, hostname := range []string{"app.example.com", "api.example.com"} {
		result := report.Results[i]
		if result.Hostname != hostname || result.History.Source != "rapiddns_api" || len(result.Errors) != 0 ||
			len(result.Candidates) != 1 || !result.Candidates[0].OriginCandidate || result.Candidates[0].IP != "8.0.0.4" {
			t.Fatalf("API result %d: %+v", i, result)
		}
	}
	code, out, errText = invoke(t, "", "scan", "-d", "app.example.com",
		"--api-base-url", server.URL, "--api-key-file", keyPath, "--api-interval", "0",
		"--format", "json", "--log", "none", "--color", "never")
	if code != 0 || requests.Load() != 3 {
		t.Fatalf("single API scan failed: code=%d requests=%d stderr=%q", code, requests.Load(), errText)
	}
	var single output.Report
	if err := json.Unmarshal([]byte(out), &single); err != nil || len(single.Results) != 1 || single.Results[0].History.Source != "rapiddns_api" {
		t.Fatalf("single API result: %+v err=%v", single, err)
	}
}

func TestScanExportModeValidation(t *testing.T) {
	isolatedHome(t)
	sample := filepath.Join("..", "..", "internal", "exportstats", "testdata", "example.csv")
	cases := [][]string{
		{"scan", "--export", sample, "--root", "*.example.com", "-d", "example.com"},
		{"scan", "--export", sample, "--root", "example.com", "-d", "other.example.org"},
		{"scan", "--export", sample, "--api-base-url", "https://example.com", "-d", "example.com"},
		{"scan", "--export", sample, "--api-key-file", "key.txt", "-d", "example.com"},
		{"scan", "--export", sample, "--max-pages", "5", "-d", "example.com"},
		{"scan", "--export", sample, "--api-retries", "0", "-d", "example.com"},
		{"scan", "--root", "example.com", "-d", "example.com"},
		{"scan", "--stats-out", filepath.Join(t.TempDir(), "out"), "-d", "example.com"},
		{"scan", "--export", filepath.Join(t.TempDir(), "missing.csv"), "-d", "example.com"},
	}
	for _, args := range cases {
		code, out, errText := invoke(t, "", args...)
		if code != 2 || out != "" || errText == "" {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out, errText)
		}
	}
}

func TestScanFromExportNeedsNoAPIKeyAndReportsStats(t *testing.T) {
	isolatedHome(t)
	dir := t.TempDir()
	export := filepath.Join(dir, "export.csv")
	data := "Domain,Address,Type,Date\n" +
		"example.com,192.0.2.10,A,2026-01-01\n" +
		"www.example.com,192.0.2.11,A,2026-01-01\n" +
		"outside.example.org,192.0.2.55,A,2026-01-01\n"
	if err := os.WriteFile(export, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	statsDir := filepath.Join(dir, "stats")
	logPath := filepath.Join(dir, "events.jsonl")
	// missing.example.com has no records in the export, so the scan returns
	// after reading local files without resolving or contacting any site.
	code, out, errText := invoke(t, "", "scan", "--export", export, "--root", "example.com", "--stats-out", statsDir,
		"-d", "missing.example.com", "--format", "json", "--log", logPath)
	if code != 0 {
		t.Fatalf("export scan failed: code=%d stdout=%q stderr=%q", code, out, errText)
	}
	var report output.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.SchemaVersion != 3 || report.ExportStats == nil || report.ExportStats.Scope != "Root and descendants" ||
		report.ExportStats.Rows != 3 || report.ExportStats.Accepted != 2 || report.ExportStats.Distinct.IPs != 2 {
		t.Fatalf("export stats missing from report: %+v", report)
	}
	if len(report.Results) != 1 {
		t.Fatalf("unexpected results: %+v", report.Results)
	}
	result := report.Results[0]
	if result.History.Source != "local_export" || result.History.Records != 0 || len(result.Candidates) != 0 || !result.History.Complete {
		t.Fatalf("history source or counts wrong: %+v", result)
	}
	joined := strings.Join(result.Warnings, " ")
	if !strings.Contains(joined, "no_export_records") || !strings.Contains(joined, "export_history") {
		t.Fatalf("export warnings missing: %v", result.Warnings)
	}
	for _, name := range []string{"report.html", "report.txt", "report.json", "report.csv"} {
		if _, err := os.Stat(filepath.Join(statsDir, name)); err != nil {
			t.Errorf("missing stats file %s: %v", name, err)
		}
	}
	journal, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(journal), `"kind":"export_stats"`) || !strings.Contains(string(journal), `"history_source":"local_export"`) {
		t.Fatalf("event journal lacks export stats: %v %s", err, journal)
	}
}

func TestScanExportDiscoverySkipsWildcardAndUnsupportedNames(t *testing.T) {
	isolatedHome(t)
	export := filepath.Join(t.TempDir(), "export.csv")
	data := "Domain,Address,Type,Date\n" +
		"*.example.com,192.0.2.10,A,2026-01-01\n" +
		"_dmarc.example.com,192.0.2.11,A,2026-01-01\n" +
		"example.com,target.example,CNAME,2026-01-01\n"
	if err := os.WriteFile(export, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := invoke(t, "", "scan", "--export", export, "--root", "example.com", "--format", "json", "--log", "none")
	if code != 2 || out != "" || !strings.Contains(errText, "no exact hostnames") {
		t.Fatalf("unsupported discovered names: code=%d stdout=%q stderr=%q", code, out, errText)
	}
}

func TestNetworksExportInfoAndLookup(t *testing.T) {
	isolatedHome(t)
	path := filepath.Join(t.TempDir(), "snapshot.json")
	code, _, errText := invoke(t, "", "networks", "export", "--output", path)
	if code != 0 {
		t.Fatalf("export failed: %s", errText)
	}
	exported, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(exported, data.DefaultJSON) {
		t.Fatalf("export does not match embedded snapshot: %v", err)
	}
	code, out, errText := invoke(t, "", "networks", "info", "--db", path)
	var meta netclass.Metadata
	if code != 0 || json.Unmarshal([]byte(out), &meta) != nil || meta.Prefixes == 0 || meta.Version == "" {
		t.Fatalf("invalid metadata: code=%d out=%q err=%q", code, out, errText)
	}
	code, out, errText = invoke(t, "", "networks", "lookup", "--db", path, "--ip", "104.16.0.1", "--ip", "192.0.2.1")
	if code != 0 {
		t.Fatalf("lookup failed: %s", errText)
	}
	decoder := json.NewDecoder(strings.NewReader(out))
	for i, ip := range []string{"104.16.0.1", "192.0.2.1"} {
		var result struct {
			IP      string           `json:"ip"`
			Matches []netclass.Match `json:"matches"`
			Unknown bool             `json:"unknown"`
		}
		if err := decoder.Decode(&result); err != nil || result.IP != ip || result.Unknown != (i == 1) {
			t.Fatalf("incorrect lookup: %+v err=%v", result, err)
		}
		if i == 0 && (len(result.Matches) == 0 || result.Matches[0].Provider != "Cloudflare") {
			t.Fatalf("known Cloudflare range absent: %+v", result.Matches)
		}
	}
	for _, args := range [][]string{{"lookup"}, {"lookup", "--ip", "not-an-ip"}, {"unknown"}, {"info", "extra"}, {"update", "--url", "http://example.com/data"}} {
		code, _, errText := invoke(t, "", append([]string{"networks"}, args...)...)
		if code == 0 || errText == "" {
			t.Errorf("invalid networks request accepted: %v", args)
		}
	}
}
