package exportstats

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestObserveMatchesAnalyzeAndReturnsAddressRecords(t *testing.T) {
	paths := []string{"testdata/example.csv"}
	cases := []struct {
		root string
		want map[string][]Record
	}{
		{"example.com", map[string][]Record{
			"example.com":       {{Address: "192.0.2.10", Date: "2026-01-01"}},
			"www.example.com":   {{Address: "192.0.2.10", Date: "2026-01-01"}, {Address: "192.0.2.10", Date: "2026-02-01"}},
			"files.example.com": {{Address: "2001:db8::1", Date: "2026-03-05"}},
		}},
		{"", map[string][]Record{
			"example.com":         {{Address: "192.0.2.10", Date: "2026-01-01"}},
			"www.example.com":     {{Address: "192.0.2.10", Date: "2026-01-01"}, {Address: "192.0.2.10", Date: "2026-02-01"}},
			"files.example.com":   {{Address: "2001:db8::1", Date: "2026-03-05"}},
			"outside.example.org": {{Address: "192.0.2.55", Date: "2026-02-01"}},
		}},
	}
	for _, test := range cases {
		t.Run("root="+test.root, func(t *testing.T) {
			idx, err := Observe(paths, test.root, nil)
			if err != nil {
				t.Fatal(err)
			}
			analyzed, err := Analyze(paths, test.root)
			if err != nil {
				t.Fatal(err)
			}
			idx.Report.GeneratedAt, analyzed.GeneratedAt = "", ""
			assertBalanced(t, idx.Report)
			if !reflect.DeepEqual(idx.Report, analyzed) {
				t.Fatalf("statistics changed by Observe:\n got %+v\nwant %+v", idx.Report, analyzed)
			}
			if !reflect.DeepEqual(idx.Records, test.want) {
				t.Fatalf("records:\n got %#v\nwant %#v", idx.Records, test.want)
			}
		})
	}
}

func TestObserveHostFilterAndInputErrors(t *testing.T) {
	paths := []string{"testdata/example.csv"}
	idx, err := Observe(paths, "", []string{"WWW.example.com."})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]Record{
		"www.example.com": {{Address: "192.0.2.10", Date: "2026-01-01"}, {Address: "192.0.2.10", Date: "2026-02-01"}},
	}
	if !reflect.DeepEqual(idx.Records, want) {
		t.Fatalf("host filter: %#v", idx.Records)
	}
	if idx.Report.Rows != 11 || idx.Report.Accepted != 9 || idx.Report.Distinct.IPs != 3 {
		t.Fatalf("host filter changed the aggregate scope: %+v", idx.Report)
	}
	idx, err = Observe(paths, "example.com", []string{"outside.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Records) != 0 || idx.Records == nil || idx.Report.Accepted != 8 {
		t.Fatalf("root filter must exclude records outside the root: %+v %#v", idx.Report, idx.Records)
	}
	for _, bad := range []string{"", "*", "*.example.com", "192.0.2.1", "two words.example", "http://example.com"} {
		if _, err := Observe(paths, "", []string{bad}); err == nil {
			t.Errorf("invalid hostname accepted: %q", bad)
		}
	}
	if _, err := Observe(nil, "", nil); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("missing input: %v", err)
	}
	if _, err := Observe([]string{filepath.Join(t.TempDir(), "missing.csv")}, "", nil); err == nil || !strings.Contains(err.Error(), "input 1") {
		t.Fatalf("missing file: %v", err)
	}
	broken := localFile(t, "broken.csv", []byte("Domain,Timestamp\n"))
	if _, err := Observe([]string{broken}, "", nil); err == nil || !strings.Contains(err.Error(), "input 1") {
		t.Fatalf("malformed file: %v", err)
	}
}

func TestObserveNormalizesDatesAndDeduplicates(t *testing.T) {
	input := currentHeader +
		"a.example,192.0.2.7,A,2025-01-01T00:15:00+09:00\n" +
		"a.example,192.0.2.7,A,2025-01-01\n" +
		"a.example,192.0.2.7,A,2025-02-29\n" +
		"a.example,192.0.2.7,A,\n" +
		"a.example,2001:0db8:0:0:0:0:0:7,AAAA,2024-02-29\n" +
		"a.example,2001:db8::7,AAAA,2024-02-29\n" +
		"a.example,target.example,CNAME,2024-02-29\n"
	path := localFile(t, "dates.csv", []byte(input))
	idx, err := Observe([]string{path}, "a.example", []string{"A.EXAMPLE."})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]Record{"a.example": {
		{Address: "192.0.2.7", Date: "2025-01-01"},
		{Address: "192.0.2.7"},
		{Address: "2001:db8::7", Date: "2024-02-29"},
	}}
	if !reflect.DeepEqual(idx.Records, want) {
		t.Fatalf("normalized records: %#v", idx.Records)
	}
	if idx.Report.Rows != 7 || idx.Report.Accepted != 7 || idx.Report.Dates.Valid != 5 ||
		idx.Report.Dates.Invalid != 1 || idx.Report.Dates.Missing != 1 || idx.Report.Distinct.IPs != 2 {
		t.Fatalf("unexpected statistics: %+v", idx.Report)
	}
	assertBalanced(t, idx.Report)
}

func TestNormalizeRoot(t *testing.T) {
	for input, want := range map[string]string{
		"": "", " Example.COM. ": "example.com", "app.example.com": "app.example.com",
	} {
		got, err := NormalizeRoot(input)
		if err != nil || got != want {
			t.Errorf("NormalizeRoot(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, bad := range []string{"*.example.com", "a_b.example", "http://example.com", "192.0.2.1", "a..example.com", "."} {
		if _, err := NormalizeRoot(bad); err == nil {
			t.Errorf("invalid root accepted: %q", bad)
		}
	}
}

func TestObservedAtExportHeader(t *testing.T) {
	input := "Hostname,Type,Value,Observed at\n" +
		"www.example.com,A,192.0.2.1,2026-12-26\n" +
		"www.example.com,AAAA,2001:db8::1,2026-11-02\n" +
		"example.com,TXT,verification,2026-12-26\n"
	path := localFile(t, "rapiddns-mcp.csv", []byte(input))
	idx, err := Observe([]string{path}, "example.com", []string{"www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	report := idx.Report
	if report.Rows != 3 || report.Accepted != 3 || report.Dates.Valid != 3 ||
		report.Dates.Missing != 0 || report.Dates.Invalid != 0 ||
		report.Dates.First != "2026-11-02" || report.Dates.Last != "2026-12-26" ||
		reflect.DeepEqual(report.Months, []MonthCount{{Month: "2026-12", Count: 2}, {Month: "2026-11", Count: 1}}) == false {
		t.Fatalf("observed-at dates not counted: %+v", report)
	}
	want := map[string][]Record{"www.example.com": {
		{Address: "192.0.2.1", Date: "2026-12-26"},
		{Address: "2001:db8::1", Date: "2026-11-02"},
	}}
	if !reflect.DeepEqual(idx.Records, want) {
		t.Fatalf("observed-at records: %#v", idx.Records)
	}
	assertBalanced(t, report)
}
