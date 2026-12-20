package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/RapidDNS/origin-ip-finder/data"
	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/output"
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
	if report.SchemaVersion != 2 {
		t.Fatal("expected report schema 2")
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
