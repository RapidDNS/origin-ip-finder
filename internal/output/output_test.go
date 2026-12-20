package output

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/scan"
)

func TestJSONExcludesResponseBodiesAndCredentials(t *testing.T) {
	const key = "fake-never-output-api-key"
	t.Setenv("RAPIDDNS_API_KEY", key)
	body := []byte("private response body with " + key)
	response := probe.Response{Scheme: "https", Status: 200, RemoteIP: "192.0.2.1", SHA256: "example-digest", Bytes: int64(len(body)), Body: body}
	report := Report{SchemaVersion: 1, ToolVersion: "test", Results: []scan.Result{{
		Hostname: "example.com", Baselines: []scan.Baseline{{Scheme: "https", Samples: []probe.Response{response}}},
		Candidates: []scan.Candidate{{IP: "192.0.2.1", Checks: []scan.Check{{Response: response, Matched: true}}}},
	}}}
	var out bytes.Buffer
	if err := JSON(&out, report); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{key, string(body), base64.StdEncoding.EncodeToString(body), `"Body"`, `"body"`, `"api_key"`, `"authorization"`} {
		if strings.Contains(out.String(), forbidden) {
			t.Fatalf("JSON leaked forbidden content %q", forbidden)
		}
	}
	var decoded Report
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	check := decoded.Results[0].Candidates[0].Checks[0]
	if !check.Matched || check.Response.SHA256 != response.SHA256 || check.Response.Bytes != response.Bytes || len(check.Response.Body) != 0 {
		t.Fatalf("public response evidence did not survive JSON: %+v", check)
	}
}

func TestCSVFormulaSafety(t *testing.T) {
	for _, payload := range []string{"=SUM(1,2)", "+1+1", "-1+2", "@SUM(A1)", "\t=1+1", "\r=1+1", "\n=1+1"} {
		t.Run(payload, func(t *testing.T) {
			report := Report{Results: []scan.Result{{Hostname: "example.com", Candidates: []scan.Candidate{{
				IP: "192.0.2.1", Classification: payload,
				Networks: []netclass.Match{{Provider: payload, Category: "cdn", Scope: "edge"}},
				Checks:   []scan.Check{{Response: probe.Response{Scheme: "https", Status: 200, Error: payload}}},
			}}}}}
			var out bytes.Buffer
			if err := CSV(&out, report); err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil || len(rows) != 2 || len(rows[1]) != 14 {
				t.Fatalf("bad CSV: rows=%v err=%v", rows, err)
			}
			for _, column := range []int{6, 9, 13} {
				if !strings.HasPrefix(rows[1][column], "'"+payload) {
					t.Errorf("formula was not neutralized in column %d: %q", column, rows[1][column])
				}
			}
			if rows[1][0] != "example.com" || rows[1][4] != "200" {
				t.Fatal("ordinary values were changed")
			}
		})
	}
	var out bytes.Buffer
	if err := CSV(&out, Report{Results: []scan.Result{{Hostname: "=untrusted", Candidates: []scan.Candidate{{IP: "192.0.2.1", Classification: "not_checked"}}}}}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][0] != "'=untrusted" || rows[1][6] != "not_checked" {
		t.Fatalf("candidate without checks was dropped or unsafe: rows=%v err=%v", rows, err)
	}
}

var errWrite = errors.New("simulated writer failure")

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errWrite }

func TestOutputWriterErrors(t *testing.T) {
	for name, write := range map[string]func(io.Writer, Report) error{"json": JSON, "csv": CSV, "table": Table} {
		t.Run(name, func(t *testing.T) {
			if err := write(failedWriter{}, Report{}); !errors.Is(err, errWrite) {
				t.Fatalf("write failure not propagated: %v", err)
			}
		})
	}
}

func TestAtomicFilePreservesOldContentOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	old := []byte("previous complete report\n")
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	err := AtomicFile(path, func(w io.Writer) error {
		if _, err := io.WriteString(w, "incomplete replacement"); err != nil {
			return err
		}
		return errWrite
	})
	if !errors.Is(err, errWrite) {
		t.Fatalf("callback error not preserved: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, old) {
		t.Fatalf("failed write damaged old report: %q %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "report.json" {
		t.Fatalf("temporary output leaked: entries=%v err=%v", entries, err)
	}
	if err := AtomicFile(path, func(w io.Writer) error { _, err := io.WriteString(w, "new complete report"); return err }); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(path)
	if err != nil || string(got) != "new complete report" {
		t.Fatalf("successful replacement failed: %q %v", got, err)
	}
}

func TestAtomicFileRenameFailureCleansTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "existing-directory")
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatal(err)
	}
	err := AtomicFile(destination, func(w io.Writer) error { _, err := io.WriteString(w, "report"); return err })
	if err == nil {
		t.Fatal("rename over a directory should fail")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("rename failure damaged destination or leaked temporary file: %v %v", entries, err)
	}
}
