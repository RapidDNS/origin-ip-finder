package exportstats

import (
	"fmt"
	"strings"
)

// Record is one accepted A or AAAA observation for an exact hostname.
// Address is the normalized IP address. Date is the calendar date written in
// the export (YYYY-MM-DD), or empty when the row had no usable date.
type Record struct {
	Address string `json:"address"`
	Date    string `json:"date,omitempty"`
}

// Index pairs aggregate statistics with the accepted address records that
// produced them. Callers receive record data and must not publish it in
// aggregate reports.
type Index struct {
	Report  Report
	Records map[string][]Record
}

// Observe reads the same local exports as Analyze and also returns accepted
// A/AAAA records grouped by normalized hostname. A nonempty root limits both
// counts and records to that root and its descendants. A nonempty hosts slice
// limits the returned records to those exact hostnames; an empty slice retains
// every hostname with accepted address records. Returned records are unique by
// hostname, normalized address and normalized date. A read error discards the
// entire batch.
func Observe(paths []string, root string, hosts []string) (Index, error) {
	wanted := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		name := normalize(host)
		if strings.Contains(name, "*") || !validName(name) {
			return Index{}, fmt.Errorf("invalid hostname %q", host)
		}
		wanted[name] = struct{}{}
	}
	records := make(map[string][]Record)
	seen := make(map[string]map[string]struct{})
	report, err := readAll(paths, root, func(name, kind, value, day string) {
		if kind != "A" && kind != "AAAA" {
			return
		}
		if len(wanted) > 0 {
			if _, ok := wanted[name]; !ok {
				return
			}
		}
		key := value + "\x00" + day
		if _, ok := seen[name][key]; ok {
			return
		}
		if seen[name] == nil {
			seen[name] = make(map[string]struct{})
		}
		seen[name][key] = struct{}{}
		records[name] = append(records[name], Record{Address: value, Date: day})
	})
	if err != nil {
		return Index{}, err
	}
	return Index{Report: report, Records: records}, nil
}
