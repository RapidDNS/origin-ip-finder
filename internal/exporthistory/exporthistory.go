// Package exporthistory serves exact-host historical address records from
// local RapidDNS CSV and ZIP exports.
package exporthistory

import (
	"context"
	"net/netip"
	"strings"

	"github.com/RapidDNS/origin-ip-finder/internal/exportstats"
	"github.com/RapidDNS/origin-ip-finder/internal/rapiddns"
)

// Source implements scan.HistorySource over records read from local exports.
type Source struct {
	records map[string][]rapiddns.Record
}

// New builds a source from address records returned by exportstats.Observe.
func New(records map[string][]exportstats.Record) *Source {
	s := &Source{records: make(map[string][]rapiddns.Record, len(records))}
	for name, rows := range records {
		out := make([]rapiddns.Record, 0, len(rows))
		for _, row := range rows {
			ip, err := netip.ParseAddr(row.Address)
			if err != nil {
				continue
			}
			kind := "AAAA"
			if ip.Is4() {
				kind = "A"
			}
			out = append(out, rapiddns.Record{IP: ip.String(), Type: kind, RecordedDate: row.Date})
		}
		s.records[normalizeHost(name)] = out
	}
	return s
}

func normalizeHost(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

// History returns the stored address observations for an exact hostname.
// Complete describes the supplied exports only; it makes no claim about DNS
// history outside those files.
func (s *Source) History(ctx context.Context, hostname string) (rapiddns.History, error) {
	host := normalizeHost(hostname)
	history := rapiddns.History{
		Hostname:         host,
		Records:          []rapiddns.Record{},
		Complete:         true,
		TimestampMeaning: "stored_record_date",
		Source:           rapiddns.SourceExport,
	}
	if err := ctx.Err(); err != nil {
		return history, err
	}
	history.Records = append(history.Records, s.records[host]...)
	return history, nil
}
