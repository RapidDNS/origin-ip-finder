package exportstats

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const currentHeader = "Domain,Address,Type,Date\n"

func assertBalanced(t *testing.T, r Report) {
	t.Helper()
	e := r.Excluded
	excluded := e.InvalidOwner + e.InvalidRecord + e.Outside + e.WrongWidth + e.Restricted
	var typed int64
	for _, kind := range r.Types {
		typed += kind.Count
	}
	var dated int64
	for i, m := range r.Months {
		if i > 0 && r.Months[i-1].Month <= m.Month {
			t.Fatal("months must be unique and newest first")
		}
		dated += m.Count
	}
	if excluded+r.Accepted != r.Rows || typed != r.Accepted || r.Dates.Valid+r.Dates.Invalid+r.Dates.Missing != r.Accepted ||
		dated != r.Dates.Valid || r.Distinct.Records+r.Repeated != r.Accepted || r.Distinct.IPs != r.Distinct.IPv4+r.Distinct.IPv6 {
		t.Fatalf("unbalanced totals: %+v", r)
	}
}

func readData(t *testing.T, root, content string) Report {
	t.Helper()
	c, err := newCounter(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.readTable(strings.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	r := c.finish()
	assertBalanced(t, r)
	return r
}

func TestCountsAndScope(t *testing.T) {
	r, err := Analyze([]string{"testdata/example.csv"}, "Example.COM.")
	if err != nil {
		t.Fatal(err)
	}
	assertBalanced(t, r)
	d := r.Distinct
	if r.Rows != 11 || r.Accepted != 8 || d.Records != 6 || r.Repeated != 2 ||
		d.Names != 4 || *d.Subdomains != 3 || *r.ApexRows != 1 || d.Wildcards != 1 ||
		d.IPv4 != 1 || d.IPv6 != 1 || r.Dates.Missing != 1 || r.Dates.Invalid != 1 ||
		r.Dates.First != "2026-01-01" || r.Dates.Last != "2026-03-05" ||
		r.Excluded != (Exclusions{Restricted: 1, Outside: 1, InvalidRecord: 1}) {
		t.Fatalf("unexpected scope counts: %+v", r)
	}
	want := []TypeCount{{"A", 4}, {"AAAA", 2}, {"CNAME", 1}, {"TXT", 1}}
	if !reflect.DeepEqual(r.Types, want) {
		t.Fatalf("type counts: %+v", r.Types)
	}
	if !reflect.DeepEqual(r.Months, []MonthCount{{"2026-03", 2}, {"2026-02", 1}, {"2026-01", 3}}) {
		t.Fatalf("monthly counts: %+v", r.Months)
	}
}

func TestEntireFileAndScopedReportsAreIndependent(t *testing.T) {
	paths := []string{"testdata/example.csv"}
	whole, err := Analyze(paths, "")
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := Analyze(paths, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	assertBalanced(t, whole)
	assertBalanced(t, filtered)
	if whole.Schema != 1 || whole.Rows != 11 || whole.Accepted != 9 || whole.ExcludedTotal != 2 ||
		whole.Repeated != 2 || whole.Distinct.Records != 7 || whole.Distinct.IPs != 3 ||
		whole.Distinct.Names != 5 || whole.Distinct.Subdomains != nil || whole.ApexRows != nil {
		t.Fatalf("unexpected whole-file counts: %+v", whole)
	}
	if filtered.Rows != whole.Rows || filtered.Accepted != whole.Accepted-1 ||
		filtered.Distinct.IPs != 2 || filtered.Excluded.Outside != 1 {
		t.Fatalf("unexpected root filter result: %+v", filtered)
	}
}

func TestLabelBoundariesAndInvalidRows(t *testing.T) {
	r := readData(t, "example.com", currentHeader+
		"notexample.com,192.0.2.1,A,\n"+
		"example.com.invalid,192.0.2.1,A,\n"+
		"a.b.example.com,2001:db8::2,AAAA,\n"+
		"_dmarc.example.com,abc,TXT,\n"+
		"x..example.com,192.0.2.2,A,\n"+
		"x.example.com,2001:db8::1,A,\n"+
		"x.example.com,192.0.2.1,AAAA,\n"+
		"x.example.com,fe80::1%eth0,AAAA,\n"+
		"x.example.com,,CNAME,\n"+
		"x.example.com,value,=TOKEN,\n"+
		"too,few\n"+
		"ignored,notice,RESTRICTED,\n")
	if r.Excluded != (Exclusions{InvalidOwner: 1, InvalidRecord: 5, WrongWidth: 1, Restricted: 1, Outside: 2}) ||
		r.Accepted != 2 || *r.Distinct.Subdomains != 2 || r.Distinct.IPs != 1 {
		t.Fatalf("incorrect filters: %+v", r)
	}
	for _, bad := range []string{"*.example.com", "a..example.com", "192.0.2.1", "http://example.com", "_label.example", "."} {
		if _, err := newCounter(bad); err == nil {
			t.Errorf("invalid scope accepted: %s", bad)
		}
	}
}

func TestBOMAliasesQuotedRowsAndDateHandling(t *testing.T) {
	r := readData(t, "", "\ufeff\"TYPE\",Subdomain,Date,Value,Timestamp\r\n"+
		"TXT,x.example,2024-02-29,\"quoted, text\r\nnext line\",ignored\r\n"+
		"A,x.example,2025-01-01T00:15:00+09:00,192.0.2.4,ignored\r\n"+
		"MX,x.example,2025-02-29,192.0.2.7,ignored\r\n"+
		"TYPE65001,x.example,,text,ignored\r\n")
	if r.Rows != 4 || r.Distinct.Subdomains != nil || r.Distinct.Names != 1 || r.Distinct.IPs != 1 ||
		r.Dates != (Dates{First: "2024-02-29", Last: "2025-01-01", Valid: 2, Invalid: 1, Missing: 1}) ||
		r.Types[2].Type != "OTHER" {
		t.Fatalf("unexpected legacy report: %+v", r)
	}
	noDate := readData(t, "", "Hostname,Record Type,Address\nx.example,A,192.0.2.5\n")
	if noDate.Dates.Missing != 1 || noDate.Accepted != 1 || noDate.Months == nil || len(noDate.Months) != 0 {
		t.Fatalf("no date: %+v", noDate)
	}
	empty := readData(t, "", currentHeader)
	if empty.Rows != 0 || empty.Types == nil {
		t.Fatal("header-only table handling")
	}
}

func TestFatalInputErrors(t *testing.T) {
	for name, input := range map[string]string{
		"empty": "", "missing columns": "Domain,Timestamp\n",
		"duplicate alias":  "Domain,Address,Value,Type\n",
		"broken quotes":    currentHeader + "name,\"open,TXT,\n",
		"wrong encoding":   currentHeader + "n.example,\xff,TXT,\n",
		"oversized record": currentHeader + "n.example," + strings.Repeat("a", maxRowBytes) + ",TXT,\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newCounter("")
			if err := c.readTable(strings.NewReader(input)); err == nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
}

func zipData(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, s := range entries {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func localFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestZipMultipleTablesAndCrossFileDuplicates(t *testing.T) {
	a := currentHeader + "abc.example,192.0.2.9,A,2024-01-01\n"
	z := localFile(t, "test.ZIP", zipData(t, map[string]string{
		"one.csv":           a,
		"nested/second.CSV": "Subdomain,Type,Value,Date,Timestamp\nABC.EXAMPLE.,a,192.0.2.9,2024-01-01,55\nabc.example,A,192.0.2.9,2025-05-01,66\n",
		"info.txt":          "ignored",
	}))
	plain := localFile(t, "extra.csv", []byte(a))
	r, err := Analyze([]string{z, plain}, "")
	if err != nil {
		t.Fatal(err)
	}
	assertBalanced(t, r)
	if r.InputFiles != 2 || r.CSVTables != 3 || r.Distinct.Records != 2 || r.Repeated != 2 ||
		r.Rows != 4 || r.Distinct.Names != 1 || r.Distinct.IPs != 1 {
		t.Fatalf("totals: %+v", r)
	}
	files, err := os.ReadDir(filepath.Dir(z))
	if err != nil || len(files) != 1 {
		t.Fatal("zip members must never be extracted")
	}
	c, _ := newCounter("")
	budget := int64(1)
	if err := c.readFile(z, &budget); err == nil {
		t.Fatal("ZIP size budget ignored")
	}
	if err := c.readFile(plain, &budget); err == nil {
		t.Fatal("CSV size budget ignored")
	}
}

func TestZIPIntegrity(t *testing.T) {
	badCRC := zipData(t, map[string]string{"data.csv": currentHeader})
	offset := bytes.LastIndex(badCRC, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(badCRC[offset+16:], 42)
	for name, data := range map[string][]byte{
		"damaged": []byte("abc"), "corrupt": badCRC,
		"no csv":              zipData(t, map[string]string{"file.txt": currentHeader}),
		"one malformed table": zipData(t, map[string]string{"ok.csv": currentHeader, "bad.csv": "no-data\n"}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Analyze([]string{localFile(t, "invalid.zip", data)}, ""); err == nil {
				t.Fatal("corrupt ZIP accepted")
			}
		})
	}
}
