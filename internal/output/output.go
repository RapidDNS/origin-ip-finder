package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/RapidDNS/origin-ip-finder/internal/exportstats"
	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/scan"
)

type Report struct {
	SchemaVersion int                 `json:"schema_version"`
	ToolVersion   string              `json:"tool_version"`
	GeneratedAt   string              `json:"generated_at"`
	Networks      netclass.Metadata   `json:"network_database"`
	ExportStats   *exportstats.Report `json:"export_stats,omitempty"`
	Results       []scan.Result       `json:"results"`
}

func JSON(w io.Writer, report Report) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(report)
}

func CSV(w io.Writer, report Report) error {
	cw := csv.NewWriter(w)
	header := []string{"hostname", "ip", "scheme", "remote_ip", "status", "matched", "classification", "origin_candidate", "current_address", "providers", "sha256", "bytes", "tls_verified", "error"}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, result := range report.Results {
		for _, c := range result.Candidates {
			providers := providerNames(c.Networks)
			if len(c.Checks) == 0 {
				if err := cw.Write(csvSafe([]string{result.Hostname, c.IP, "", "", "", "false", c.Classification, "false", strconv.FormatBool(c.CurrentAddress), providers, "", "", "", ""})); err != nil {
					return err
				}
			}
			for _, check := range c.Checks {
				r := check.Response
				row := []string{result.Hostname, c.IP, r.Scheme, r.RemoteIP, strconv.Itoa(r.Status), strconv.FormatBool(check.Matched), c.Classification, strconv.FormatBool(c.OriginCandidate), strconv.FormatBool(c.CurrentAddress), providers, r.SHA256, strconv.FormatInt(r.Bytes, 10), strconv.FormatBool(r.TLSVerified), r.Error}
				if err := cw.Write(csvSafe(row)); err != nil {
					return err
				}
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// Avoid interpreting untrusted remote strings as spreadsheet formulas.
func csvSafe(row []string) []string {
	for i, value := range row {
		if len(value) > 0 && strings.ContainsRune("=+-@\t\r\n", rune(value[0])) {
			row[i] = "'" + value
		}
	}
	return row
}

func Table(w io.Writer, report Report) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOSTNAME\tIP\tHTTP\tHTTPS\tRESULT\tPROXY\tPROVIDER")
	for _, result := range report.Results {
		for _, c := range result.Candidates {
			httpResult, httpsResult := "-", "-"
			for _, check := range c.Checks {
				value := strconv.Itoa(check.Response.Status)
				if check.Response.ErrorKind != "" {
					value = check.Response.ErrorKind
				}
				if check.Matched {
					value += "=match"
				}
				if check.Response.Scheme == "http" {
					httpResult = value
				} else {
					httpsResult = value
				}
			}
			var states []string
			for _, check := range c.Checks {
				state := check.Proxy.State
				if state != "" && !strings.Contains(";"+strings.Join(states, ";")+";", ";"+state+";") {
					states = append(states, state)
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", result.Hostname, c.IP, httpResult, httpsResult, c.Classification, strings.Join(states, ";"), providerNames(c.Networks))
		}
	}
	return tw.Flush()
}

func providerNames(matches []netclass.Match) string {
	var names []string
	seen := map[string]bool{}
	for _, m := range matches {
		name := m.Provider + ":" + m.Category + ":" + m.Scope
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	if len(names) == 0 {
		return "unknown"
	}
	return strings.Join(names, ";")
}

// AtomicFile never replaces an existing report until its new content is closed
// and synced successfully. The temporary file is created in the same directory.
func AtomicFile(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".origin-ip-finder-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
