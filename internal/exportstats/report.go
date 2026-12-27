package exportstats

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strconv"
)

type metric struct {
	Label string
	Value string
}
type section struct {
	Heading string
	Items   []metric
}

const monthHeading = "Accepted rows by month"
const previewMonths = 6

func (s section) LongHistory() bool {
	return s.Heading == monthHeading && len(s.Items) > previewMonths
}

type view struct {
	Report
	Cards    []metric
	Sections []section
	Period   string
	Note     string
}

func number(v int64) string              { return strconv.FormatInt(v, 10) }
func count(label string, n int64) metric { return metric{label, number(n)} }
func grouped(s string) string {
	if _, err := strconv.ParseInt(s, 10, 64); err != nil {
		return s
	}
	for pos := len(s) - 3; pos > 0; pos -= 3 {
		s = s[:pos] + "," + s[pos:]
	}
	return s
}

func overview(r Report) view {
	d := r.Distinct
	e := r.Excluded
	date := r.Dates
	v := view{Report: r, Period: "No valid dates"}
	if date.Valid > 0 {
		v.Period = date.First + " to " + date.Last
	}
	names := count("Distinct names", d.Names)
	if d.Subdomains != nil {
		names = count("Subdomains", *d.Subdomains)
	}
	v.Cards = []metric{count("Input rows", r.Rows), count("Accepted rows", r.Accepted), names, count("Distinct IPs", d.IPs)}
	switch {
	case r.Rows == 0:
		v.Note = "Header only. The input contains no data rows."
	case r.Accepted == 0:
		v.Note = "No rows accepted. See exclusions before interpreting the totals."
	case r.Rows > r.Accepted || date.Invalid+date.Missing > 0:
		v.Note = "Review the exclusions and date counts below."
	default:
		v.Note = "All rows passed the file checks."
	}
	details := []metric{count("Distinct names", d.Names), count("Wildcard patterns", d.Wildcards)}
	if d.Subdomains != nil {
		details = append(details, count("Subdomains", *d.Subdomains))
	}
	if r.ApexRows != nil {
		details = append(details, count("Root rows", *r.ApexRows))
	}
	details = append(details, count("Distinct IPs", d.IPs), count("Distinct IPv4", d.IPv4), count("Distinct IPv6", d.IPv6))
	v.Sections = []section{
		{"Row accounting", []metric{
			count("Input files", r.InputFiles), count("CSV tables", r.CSVTables), count("Input rows", r.Rows),
			count("Accepted rows", r.Accepted), count("Distinct records", d.Records), count("Repeated rows", r.Repeated),
			count("Excluded rows", r.ExcludedTotal),
		}},
		{"Names and addresses", details},
		{"Excluded rows by reason", []metric{
			count("Wrong column count", e.WrongWidth), count("Restricted", e.Restricted),
			count("Invalid name", e.InvalidOwner), count("Outside root", e.Outside), count("Invalid type or value", e.InvalidRecord),
		}},
		{"Record dates", []metric{
			count("Valid", date.Valid), count("Missing", date.Missing), count("Invalid", date.Invalid),
			{"Date range", v.Period},
		}},
	}
	kinds := section{Heading: "Record types (accepted rows)"}
	for _, t := range r.Types {
		kinds.Items = append(kinds.Items, count(t.Type, t.Count))
	}
	v.Sections = append(v.Sections, kinds)
	if len(r.Months) > 0 {
		months := section{Heading: monthHeading}
		for _, m := range r.Months {
			months.Items = append(months.Items, count(m.Month, m.Count))
		}
		v.Sections = append(v.Sections, months)
	}
	return v
}

const usageNote = "Counts describe the supplied files only. Accepted rows include repeats."

// WriteSummary writes the same text as report.txt without creating any files.
func (r Report) WriteSummary(w io.Writer) error {
	_, err := bytes.NewReader(overview(r).text()).WriteTo(w)
	return err
}

func (v view) text() []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "RapidDNS  /  Offline export statistics\n%s  |  %s\n\n", v.Scope, v.GeneratedAt)
	for _, m := range v.Cards {
		fmt.Fprintf(&buf, "  %-23s %14s\n", m.Label, grouped(m.Value))
	}
	fmt.Fprintf(&buf, "\n%s\n", v.Note)
	for _, g := range v.Sections {
		fmt.Fprintf(&buf, "\n%s\n", g.Heading)
		if len(g.Items) == 0 {
			fmt.Fprintln(&buf, "  (none)")
		}
		items := g.Items
		if g.LongHistory() {
			fmt.Fprintf(&buf, "  Latest %d of %d months with records. See HTML, CSV or JSON for all.\n", previewMonths, len(items))
			items = items[:previewMonths]
		}
		for _, m := range items {
			fmt.Fprintf(&buf, "  %-23s %14s\n", m.Label, grouped(m.Value))
		}
	}
	fmt.Fprintf(&buf, "\n%s\n", usageNote)
	return buf.Bytes()
}

func (v view) csv() ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	cw.UseCRLF = true
	rows := [][]string{
		{"section", "metric", "value"},
		{"Report", "Generated UTC", v.GeneratedAt}, {"Report", "Scope", v.Scope},
		{"Report", "Schema version", strconv.Itoa(v.Schema)},
	}
	for _, g := range v.Sections {
		for _, m := range g.Items {
			rows = append(rows, []string{g.Heading, m.Label, m.Value})
		}
	}
	err := cw.WriteAll(rows)
	return buf.Bytes(), err
}

//go:embed report.html.tmpl
var markup string

var page = template.Must(template.New("report").Funcs(template.FuncMap{"num": grouped}).Parse(markup))

type document struct {
	name string
	data []byte
}

func documents(v view) ([]document, error) {
	data, err := json.MarshalIndent(v.Report, "", "  ")
	if err != nil {
		return nil, err
	}
	tab, err := v.csv()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := page.Execute(&buf, v); err != nil {
		return nil, err
	}
	return []document{
		{"report.txt", v.text()},
		{"report.html", buf.Bytes()},
		{"report.json", append(data, '\n')},
		{"report.csv", tab},
	}, nil
}
