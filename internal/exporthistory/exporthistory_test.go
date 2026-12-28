package exporthistory

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/RapidDNS/origin-ip-finder/internal/exportstats"
	"github.com/RapidDNS/origin-ip-finder/internal/rapiddns"
)

func TestHistoryReturnsExportRecordsForExactHost(t *testing.T) {
	source := New(map[string][]exportstats.Record{
		"app.example.com": {
			{Address: "192.0.2.10", Date: "2026-01-01"},
			{Address: "2001:db8::10"},
		},
	})
	history, err := source.History(context.Background(), " APP.Example.COM. ")
	if err != nil {
		t.Fatal(err)
	}
	want := []rapiddns.Record{
		{IP: "192.0.2.10", Type: "A", RecordedDate: "2026-01-01"},
		{IP: "2001:db8::10", Type: "AAAA"},
	}
	if !reflect.DeepEqual(history.Records, want) || history.Hostname != "app.example.com" ||
		history.Source != rapiddns.SourceExport || !history.Complete || history.Limited || history.Pages != 0 ||
		history.TimestampMeaning != "stored_record_date" {
		t.Fatalf("unexpected history: %+v", history)
	}
}

func TestHistoryIsolatesHostsAndHonoursCancellation(t *testing.T) {
	source := New(map[string][]exportstats.Record{
		"app.example.com": {{Address: "192.0.2.10", Date: "2026-01-01"}},
		"api.example.com": {{Address: "192.0.2.11", Date: "2026-02-01"}},
	})
	other, err := source.History(context.Background(), "api.example.com")
	if err != nil || len(other.Records) != 1 || other.Records[0].IP != "192.0.2.11" {
		t.Fatalf("wrong host records: %+v err=%v", other, err)
	}
	empty, err := source.History(context.Background(), "missing.example.com")
	if err != nil || len(empty.Records) != 0 || empty.Records == nil || empty.Source != rapiddns.SourceExport {
		t.Fatalf("missing host: %+v err=%v", empty, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.History(ctx, "app.example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	if history, err := source.History(ctx, "app.example.com"); err == nil || history.Source != rapiddns.SourceExport {
		t.Fatalf("cancelled history lost metadata: %+v err=%v", history, err)
	}
}

func TestNewSkipsInvalidAddressesAndNormalizesNames(t *testing.T) {
	source := New(map[string][]exportstats.Record{
		"APP.example.com.": {
			{Address: "192.0.2.10", Date: "2026-01-01"},
			{Address: "not-an-ip"},
		},
	})
	history, err := source.History(context.Background(), "app.example.com")
	if err != nil || len(history.Records) != 1 || history.Records[0].IP != "192.0.2.10" {
		t.Fatalf("invalid address retained: %+v err=%v", history, err)
	}
}
