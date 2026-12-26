package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(args ...string) (int, string, string) {
	var out, err bytes.Buffer
	code := run(args, &out, &err)
	return code, out.String(), err.String()
}

func TestEndToEndReports(t *testing.T) {
	const raw = currentHeader +
		"private-name.example,192.0.2.150,A,2025-06-30\n" +
		"private-name.example,192.0.2.150,A,2025-06-30\n" +
		"other.example,secret-value,TXT,\n" +
		"bad.example,not-an-address,A,2025-06-30\n" +
		"test.example,=formula,ArbitraryLabel,2025-06-30\n"
	input := localFile(t, "local-user-file.zip", zipData(t, map[string]string{"sensitive.csv": raw}))
	dir := filepath.Join(t.TempDir(), "summaries", "offline report")
	status, out, stderr := invoke("--root", "example", "--out", dir, input)
	if status != 0 || stderr != "" || !strings.Contains(out, "Review the exclusions") {
		t.Fatalf("CLI status %d %s %s", status, stderr, out)
	}
	reports := map[string]string{}
	for _, ext := range []string{"html", "csv", "json", "txt"} {
		b, err := os.ReadFile(filepath.Join(dir, "report."+ext))
		if err != nil {
			t.Fatal(err)
		}
		reports[ext] = string(b)
		for _, s := range []string{"private-name", "192.0.2.", "other.example", "secret-value", "not-an-address", "=formula", "ARBITRARYLABEL", "local-user-file.zip", "sensitive.csv"} {
			if strings.Contains(out+string(b), s) {
				t.Errorf("private data in %s output", ext)
			}
		}
	}
	var r Report
	if err := json.Unmarshal([]byte(reports["json"]), &r); err != nil {
		t.Fatal(err)
	}
	assertBalanced(t, r)
	if r.Distinct.IPs != 1 || *r.Distinct.Subdomains != 3 || r.Rows != 5 || r.Accepted != 4 || r.ExcludedTotal != 1 ||
		r.Repeated != 1 || r.Distinct.Records != 3 || r.Dates.Missing != 1 {
		t.Fatalf("wrong totals: %+v", r)
	}
	if !strings.HasPrefix(out, reports["txt"]) || !strings.Contains(reports["html"], "<span>Accepted rows</span><b>4</b>") ||
		!strings.Contains(reports["html"], "class=\"review\"") || strings.Contains(reports["html"], "<script") {
		t.Fatal("summary and report disagree")
	}
	rows, err := csv.NewReader(strings.NewReader(reports["csv"])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	metrics := map[string]string{}
	for _, row := range rows {
		if len(row) != 3 {
			t.Fatalf("CSV width %d", len(row))
		}
		metrics[row[1]] = row[2]
	}
	for name, want := range map[string]string{"Input rows": "5", "Accepted rows": "4", "Distinct IPs": "1", "Repeated rows": "1", "Excluded rows": "1", "OTHER": "1"} {
		if metrics[name] != want {
			t.Errorf("csv %s: %s", name, metrics[name])
		}
	}
	status, _, stderr = invoke("--out", dir, input)
	if status == 0 || !strings.Contains(stderr, "already exists") {
		t.Fatal("existing directory accepted")
	}
	before, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil || string(before) != reports["json"] {
		t.Fatal("previous output changed")
	}
}

func TestErrorsAndEmptyStates(t *testing.T) {
	if code, out, stderr := invoke("--version"); code != 0 || out != "export-stats "+version+"\n" || stderr != "" {
		t.Fatalf("unexpected version response: %d %q %q", code, out, stderr)
	}
	if code := run([]string{"--version"}, brokenWriter{}, io.Discard); code != 1 {
		t.Fatal("version output failure was ignored")
	}
	if status, _, _ := invoke("--help"); status != 0 {
		t.Fatal("help failed")
	}
	if status, _, _ := invoke(); status != 2 {
		t.Fatal("no inputs should be a usage error")
	}
	dir := filepath.Join(t.TempDir(), "results")
	good := localFile(t, "first.csv", []byte(currentHeader))
	broken := localFile(t, "second.csv", []byte("invalid\n"))
	if status, out, stderr := invoke("--out", dir, good, broken); status == 0 || out != "" || !strings.Contains(stderr, "input 2") {
		t.Fatal("partial output on invalid batch")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote files after a parse failure")
	}
	if status, out, _ := invoke("--out", dir, good); status != 0 || !strings.Contains(out, "Header only") {
		t.Fatal("header-only status missing")
	}
	if status, out, _ := invoke("--root", "unrelated.invalid", "--out", dir+"-other", "testdata/example.csv"); status != 0 || !strings.Contains(out, "No rows accepted") {
		t.Fatal("empty filter result not identified")
	}
}

func TestReportStagingCleanup(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "result")
	_, err := save(dest, []document{{"first", []byte("ok")}, {filepath.Join("missing", "second"), nil}})
	if err == nil {
		t.Fatal("expected staging failure")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("partial output left behind")
	}
}

func TestLargeInputAndFormatting(t *testing.T) {
	const n = 10001
	input := currentHeader + strings.Repeat("a.example,192.0.2.1,A,2026-04-15\n", n)
	r := readData(t, "example", input)
	v := overview(r)
	if r.Accepted != n || r.Repeated != n-1 || r.Distinct.Records != 1 || !strings.Contains(string(v.text()), "10,001") {
		t.Fatal("large input truncated or counted incorrectly")
	}
	if status := run([]string{"--out", filepath.Join(t.TempDir(), "report"), "testdata/example.csv"}, brokenWriter{}, io.Discard); status != 1 {
		t.Fatal("ignored console write failure")
	}
}

func TestLongHistoryPreviewAndCompleteReports(t *testing.T) {
	input := currentHeader
	for _, month := range []string{"2025-12", "2025-04", "2025-06", "2025-07", "2025-11", "2025-03", "2025-08", "2026-01"} {
		input += "a.example,192.0.2.9,A," + month + "-01T00:00:00+09:00\n"
	}
	r := readData(t, "", input)
	if len(r.Months) != 8 || r.Months[0].Month != "2026-01" || r.Months[7].Month != "2025-03" {
		t.Fatalf("month boundaries: %+v", r.Months)
	}
	docs, err := documents(overview(r))
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range docs {
		s := string(doc.data)
		if doc.name == "report.txt" {
			if !strings.Contains(s, "Latest 6 of 8") || !strings.Contains(s, "2025-06") || strings.Contains(s, "2025-04") {
				t.Fatal("incorrect monthly preview")
			}
		} else if !strings.Contains(s, "2025-04") {
			t.Fatalf("%s omitted an older month", doc.name)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }
