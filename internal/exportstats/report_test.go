package exportstats

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func summary(t *testing.T, r Report) string {
	t.Helper()
	var out bytes.Buffer
	if err := r.WriteSummary(&out); err != nil {
		t.Fatal(err)
	}
	return out.String()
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
	result, err := Analyze([]string{input}, "example")
	if err != nil {
		t.Fatal(err)
	}
	out := summary(t, result)
	if !strings.Contains(out, "Review the exclusions") {
		t.Fatalf("missing data quality warning: %s", out)
	}
	if err := result.Save(dir); err != nil {
		t.Fatal(err)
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
	if !reflect.DeepEqual(result, r) {
		t.Fatal("saved JSON differs from the in-memory report")
	}
	assertBalanced(t, r)
	if r.Distinct.IPs != 1 || *r.Distinct.Subdomains != 3 || r.Rows != 5 || r.Accepted != 4 || r.ExcludedTotal != 1 ||
		r.Repeated != 1 || r.Distinct.Records != 3 || r.Dates.Missing != 1 {
		t.Fatalf("wrong totals: %+v", r)
	}
	if out != reports["txt"] || !strings.Contains(reports["html"], "<span>Accepted rows</span><b>4</b>") ||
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
	if err := result.Save(dir); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("existing directory accepted")
	}
	before, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil || string(before) != reports["json"] {
		t.Fatal("previous output changed")
	}
}

func TestErrorsAndEmptyStates(t *testing.T) {
	if _, err := Analyze(nil, ""); err == nil {
		t.Fatal("expected an error for missing input")
	}
	good := localFile(t, "first.csv", []byte(currentHeader))
	broken := localFile(t, "second.csv", []byte("invalid\n"))
	result, err := Analyze([]string{good, broken}, "")
	if err == nil || !strings.Contains(err.Error(), "input 2") || !reflect.DeepEqual(result, Report{}) {
		t.Fatal("partial output on invalid batch")
	}
	if _, err := Analyze([]string{good}, "*.example.com"); err == nil {
		t.Fatal("accepted invalid root")
	}
	result, err = Analyze([]string{good}, "")
	if err != nil || !strings.Contains(summary(t, result), "Header only") {
		t.Fatal("header-only status missing")
	}
	if err := result.Save(""); err == nil {
		t.Fatal("expected an explicit output directory")
	}
	result, err = Analyze([]string{"testdata/example.csv"}, "unrelated.invalid")
	if err != nil || !strings.Contains(summary(t, result), "No rows accepted") {
		t.Fatal("empty filter result not identified")
	}
}

func TestReportStagingCleanup(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "result")
	err := save(dest, []document{{"first", []byte("ok")}, {filepath.Join("missing", "second"), nil}})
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
	if err := r.WriteSummary(brokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected summary write error, got %v", err)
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
