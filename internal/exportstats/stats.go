// Package exportstats summarizes local RapidDNS CSV and ZIP exports.
// It reports aggregate counts only and makes no network requests.
package exportstats

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Report holds aggregate statistics without individual records or input names.
type Report struct {
	Schema        int          `json:"schema_version"`
	GeneratedAt   string       `json:"generated_at_utc"`
	Scope         string       `json:"scope"`
	InputFiles    int64        `json:"input_files"`
	CSVTables     int64        `json:"csv_tables"`
	Rows          int64        `json:"rows"`
	Accepted      int64        `json:"accepted"`
	ExcludedTotal int64        `json:"excluded_rows"`
	Excluded      Exclusions   `json:"excluded"`
	Distinct      Distinct     `json:"distinct"`
	Repeated      int64        `json:"repeated_rows"`
	ApexRows      *int64       `json:"apex_rows"`
	Dates         Dates        `json:"record_dates"`
	Months        []MonthCount `json:"record_months"`
	Types         []TypeCount  `json:"record_types"`
}

type Exclusions struct {
	WrongWidth    int64 `json:"wrong_column_count"`
	Restricted    int64 `json:"restricted"`
	InvalidOwner  int64 `json:"invalid_name"`
	Outside       int64 `json:"outside_root"`
	InvalidRecord int64 `json:"invalid_type_or_value"`
}

type Distinct struct {
	Records    int64  `json:"records"`
	Names      int64  `json:"names"`
	Subdomains *int64 `json:"subdomains"`
	Wildcards  int64  `json:"wildcard_patterns"`
	IPs        int64  `json:"ips"`
	IPv4       int64  `json:"ipv4"`
	IPv6       int64  `json:"ipv6"`
}

type Dates struct {
	First   string `json:"earliest,omitempty"`
	Last    string `json:"latest,omitempty"`
	Valid   int64  `json:"valid"`
	Missing int64  `json:"missing"`
	Invalid int64  `json:"invalid"`
}

type TypeCount struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

type MonthCount struct {
	Month string `json:"month"`
	Count int64  `json:"count"`
}

type counter struct {
	root   string
	report Report
	// Store fixed-size digests for exact distinct counts without retaining
	// full strings, CSV buffers or a reusable list of identities.
	names, records, ips map[[32]byte]struct{}
	types               map[string]int64
	months              map[string]int64
	// onRecord, when set, receives each new distinct accepted record after
	// normalization. Analysis alone leaves it nil and retains nothing.
	onRecord func(name, kind, value, day string)
}

// NormalizeRoot validates an optional root domain filter and returns its
// normalized form. An empty root applies no domain filter.
func NormalizeRoot(root string) (string, error) {
	if root == "" {
		return "", nil
	}
	normalized := normalize(root)
	if !validName(normalized) || strings.ContainsAny(normalized, "*_") {
		return "", fmt.Errorf("invalid root: expected a DNS name in ASCII or punycode")
	}
	return normalized, nil
}

func newCounter(root string) (*counter, error) {
	c := &counter{
		names:   make(map[[32]byte]struct{}),
		records: make(map[[32]byte]struct{}),
		ips:     make(map[[32]byte]struct{}),
		types:   make(map[string]int64),
		months:  make(map[string]int64),
	}
	c.report.Schema = 1
	c.report.Scope = "Entire export"
	c.report.Types = []TypeCount{}
	c.report.Months = []MonthCount{}
	normalized, err := NormalizeRoot(root)
	if err != nil {
		return nil, err
	}
	if normalized != "" {
		c.root = normalized
		c.report.Scope = "Root and descendants"
		c.report.Distinct.Subdomains = new(int64)
		c.report.ApexRows = new(int64)
	}
	return c, nil
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func validName(name string) bool {
	if name == "" || len(name) > 253 || strings.HasSuffix(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for i, label := range strings.Split(name, ".") {
		if label == "*" && i == 0 && name != "*" {
			continue
		}
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// Unknown but well-formed type labels share one bucket. Never turn arbitrary
// input strings into report labels, HTML or spreadsheet cells.
func typeBucket(kind string) string {
	switch kind {
	case "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "CAA", "SRV", "SVCB", "HTTPS", "DNSKEY", "DS", "NAPTR", "DNAME", "TLSA", "SPF", "RRSIG", "SSHFP", "LOC", "HINFO":
		return kind
	}
	if len(kind) == 0 || len(kind) > 32 || kind[0] < 'A' || kind[0] > 'Z' {
		return ""
	}
	for _, ch := range kind {
		if !(ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
			return ""
		}
	}
	return "OTHER"
}

// parseRecordDate accepts a calendar date or RFC 3339 timestamp and returns the
// date as written, without adjusting for timezone.
func parseRecordDate(raw string) (string, bool) {
	stamp, err := time.Parse(time.DateOnly, raw)
	if err != nil {
		stamp, err = time.Parse(time.RFC3339, raw)
	}
	if err != nil || stamp.Year() == 0 {
		return "", false
	}
	return stamp.Format(time.DateOnly), true
}

func (c *counter) addDate(raw string) string {
	d := &c.report.Dates
	if raw == "" {
		d.Missing++
		return ""
	}
	day, ok := parseRecordDate(raw)
	if !ok {
		d.Invalid++
		return ""
	}
	c.months[day[:7]]++
	if d.First == "" || day < d.First {
		d.First = day
	}
	if day > d.Last {
		d.Last = day
	}
	d.Valid++
	return day
}

func first(seen map[[32]byte]struct{}, key [32]byte) bool {
	if _, ok := seen[key]; ok {
		return false
	}
	seen[key] = struct{}{}
	return true
}

func (c *counter) add(name, kind, value, day string) {
	r := &c.report
	kind = strings.ToUpper(strings.TrimSpace(kind))
	if kind == "RESTRICTED" {
		r.Excluded.Restricted++
		return
	}
	name = normalize(name)
	if !validName(name) {
		r.Excluded.InvalidOwner++
		return
	}
	if c.root != "" && name != c.root && !strings.HasSuffix(name, "."+c.root) {
		r.Excluded.Outside++
		return
	}
	bucket := typeBucket(kind)
	value = strings.TrimSpace(value)
	day = strings.TrimSpace(day)
	if bucket == "" || value == "" || strings.IndexByte(value, 0) >= 0 || strings.IndexByte(day, 0) >= 0 {
		r.Excluded.InvalidRecord++
		return
	}
	if kind == "A" || kind == "AAAA" {
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" || (kind == "A") != ip.Is4() {
			r.Excluded.InvalidRecord++
			return
		}
		value = ip.String()
		if first(c.ips, sha256.Sum256([]byte(value))) {
			if ip.Is4() {
				r.Distinct.IPv4++
			} else {
				r.Distinct.IPv6++
			}
		}
	}
	r.Accepted++
	c.types[bucket]++
	normalizedDay := c.addDate(day)
	if name == c.root {
		(*r.ApexRows)++
	}
	if first(c.names, sha256.Sum256([]byte(name))) {
		if strings.HasPrefix(name, "*.") {
			r.Distinct.Wildcards++
		} else {
			r.Distinct.Names++
			if c.root != "" && name != c.root {
				(*r.Distinct.Subdomains)++
			}
		}
	}
	// NUL is excluded from all four fields. Dates distinguish observations
	// of the same record on different days, even across input tables.
	key := sha256.Sum256([]byte(name + "\x00" + kind + "\x00" + value + "\x00" + day))
	if first(c.records, key) {
		if c.onRecord != nil {
			c.onRecord(name, kind, value, normalizedDay)
		}
	} else {
		r.Repeated++
	}
}

func (c *counter) finish() Report {
	r := c.report
	r.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	r.Distinct.Records = r.Accepted - r.Repeated
	r.ExcludedTotal = r.Rows - r.Accepted
	r.Distinct.IPs = r.Distinct.IPv4 + r.Distinct.IPv6
	for month, count := range c.months {
		r.Months = append(r.Months, MonthCount{month, count})
	}
	sort.Slice(r.Months, func(i, j int) bool { return r.Months[i].Month > r.Months[j].Month })
	for kind, count := range c.types {
		r.Types = append(r.Types, TypeCount{kind, count})
	}
	sort.Slice(r.Types, func(i, j int) bool {
		a, b := r.Types[i], r.Types[j]
		if a.Count == b.Count {
			return a.Type < b.Type
		}
		return a.Count > b.Count
	})
	return r
}
