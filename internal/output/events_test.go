package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/scan"
)

func TestConcurrentJournalIsCompleteAndColorFree(t *testing.T) {
	var console bytes.Buffer
	path := filepath.Join(t.TempDir(), "events.jsonl")
	r, err := OpenRecorder(path, &console, true)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Observe(scan.Event{Kind: "probe", Hostname: "fixture.example", Check: &scan.Check{Response: probe.Response{Status: 200, Body: []byte("secret body")}}})
		}()
	}
	wg.Wait()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 20 || strings.Contains(string(b), "secret body") || strings.Contains(string(b), "\\u001b") {
		t.Fatalf("invalid journal: %s", b)
	}
	for _, line := range lines {
		var e scan.Event
		if json.Unmarshal([]byte(line), &e) != nil || e.Time == "" {
			t.Fatal("invalid event")
		}
	}
	if !strings.Contains(console.String(), "\x1b[") {
		t.Fatal("requested console color missing")
	}
	if _, err := OpenRecorder(path, &console, false); err == nil {
		t.Fatal("existing log overwritten")
	}
}

func TestColorAndWriteFailure(t *testing.T) {
	var out bytes.Buffer
	t.Setenv("NO_COLOR", "")
	if ColorEnabled("auto", &out) || !ColorEnabled("always", &out) || ColorEnabled("never", &out) {
		t.Fatal("color mode mismatch")
	}
	t.Setenv("NO_COLOR", "1")
	if ColorEnabled("always", &out) {
		t.Fatal("NO_COLOR ignored")
	}
	r, err := OpenRecorder("none", failedWriter{}, false)
	if err != nil {
		t.Fatal(err)
	}
	r.Observe(scan.Event{Kind: "error", Message: "fixture failure"})
	if r.Close() == nil {
		t.Fatal("console failure hidden")
	}
}
