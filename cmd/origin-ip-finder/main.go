package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RapidDNS/origin-ip-finder/data"
	"github.com/RapidDNS/origin-ip-finder/internal/exporthistory"
	"github.com/RapidDNS/origin-ip-finder/internal/exportstats"
	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/output"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/rapiddns"
	"github.com/RapidDNS/origin-ip-finder/internal/scan"
)

var version = "dev"
var commit = "unknown"
var buildDate = "unknown"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		help(stdout)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		help(stdout)
		return 0
	case "version", "--version":
		fmt.Fprintf(stdout, "origin-ip-finder %s (commit %s, built %s)\n", version, commit, buildDate)
		return 0
	case "networks":
		return networks(ctx, args[1:], stdout, stderr)
	case "export-stats":
		return exportStatsCommand(ctx, args[1:], stdout, stderr)
	case "scan":
		return scanCommand(ctx, args[1:], stdin, stdout, stderr)
	default:
		return scanCommand(ctx, args, stdin, stdout, stderr)
	}
}

func help(w io.Writer) {
	fmt.Fprint(w, `origin-ip-finder: historical DNS + pinned HTTP verification

Usage:
  origin-ip-finder scan -d example.com
  origin-ip-finder scan -l domains.txt --json results.json --csv results.csv
  origin-ip-finder scan --export export.csv -d app.example.com
  origin-ip-finder export-stats --root example.com export.zip --json results.json
  origin-ip-finder networks info
  origin-ip-finder networks lookup --ip 104.16.0.1
  origin-ip-finder networks export --output providers.json
  origin-ip-finder networks update --output providers.json
  origin-ip-finder version

Set RAPIDDNS_API_KEY, use --api-key-file, or reuse ~/.rapiddns.yaml.
scan uses the API or --export files; export-stats probes hostnames from local
exports automatically and needs no API key. Use scan --help, export-stats --help
or networks --help for options. Only HTTP/80 and HTTPS/443 are tested.
API credentials are never sent to target hosts.
`)
}

type stringList []string

func (v *stringList) String() string     { return strings.Join(*v, ",") }
func (v *stringList) Set(s string) error { *v = append(*v, s); return nil }

// probeFlags holds options shared by scan and export-stats for baseline
// sampling, pinned HTTP/HTTPS checks and result output.
type probeFlags struct {
	dbFile       string
	doh          string
	jsonFile     string
	csvFile      string
	format       string
	logFile      string
	color        string
	workers      int
	maxIPs       int
	samples      int
	timeout      time.Duration
	maxBody      int64
	redirects    int
	path         string
	allowPrivate bool
}

func addProbeFlags(fs *flag.FlagSet, f *probeFlags) {
	fs.StringVar(&f.dbFile, "networks", "", "custom network JSON (default: embedded verified snapshot)")
	fs.StringVar(&f.doh, "doh", "", "optional HTTPS JSON DNS endpoint, e.g. https://cloudflare-dns.com/dns-query")
	fs.StringVar(&f.jsonFile, "json", "", "also write the full JSON report")
	fs.StringVar(&f.csvFile, "csv", "", "also write CSV rows for all probes")
	fs.StringVar(&f.format, "format", "table", "stdout format: table, json, jsonl or csv")
	fs.StringVar(&f.logFile, "log", "", "JSONL event journal (default: unique file in logs/; none disables)")
	fs.StringVar(&f.color, "color", "auto", "progress colors: auto, always, never; NO_COLOR disables")
	fs.IntVar(&f.workers, "concurrency", 8, "maximum simultaneous historical-IP checks per hostname")
	fs.IntVar(&f.maxIPs, "max-ips", 100, "maximum unique historical IPs tested per hostname")
	fs.IntVar(&f.samples, "baseline-samples", 2, "current responses per scheme, 1-5; 2+ can establish stability")
	fs.DurationVar(&f.timeout, "timeout", 12*time.Second, "timeout per page request and DNS lookup")
	fs.Int64Var(&f.maxBody, "max-body-bytes", 2<<20, "maximum decoded response body; larger pages never match")
	fs.IntVar(&f.redirects, "max-redirects", 5, "maximum same-host redirects per request")
	fs.StringVar(&f.path, "path", "/", "same request path and optional query for every target")
	fs.BoolVar(&f.allowPrivate, "allow-private", false, "allow private/special addresses for a controlled local environment")
}

func (f probeFlags) validate() error {
	if f.color != "auto" && f.color != "always" && f.color != "never" {
		return errors.New("color must be auto, always or never")
	}
	if f.logFile != "" && f.logFile != "none" && ((f.jsonFile != "" && samePath(f.logFile, f.jsonFile)) || (f.csvFile != "" && samePath(f.logFile, f.csvFile))) {
		return errors.New("event log and report paths must be different")
	}
	if f.timeout <= 0 || f.timeout > 5*time.Minute || f.maxBody < 1 || f.maxBody > 64<<20 || f.redirects < 0 || f.redirects > 10 {
		return errors.New("invalid time, body-size or redirect limit")
	}
	if f.format != "table" && f.format != "json" && f.format != "jsonl" && f.format != "csv" {
		return errors.New("format must be table, json, jsonl or csv")
	}
	if f.jsonFile != "" && f.csvFile != "" && samePath(f.jsonFile, f.csvFile) {
		return errors.New("JSON and CSV paths must be different")
	}
	return nil
}

// Test seams: package tests replace network access with local fixtures by
// setting these before invoking a command. Normal runs leave them nil and use
// scan's real resolver and fetcher.
var (
	testResolve func(context.Context, string) ([]netip.Addr, error)
	testFetch   func(context.Context, probe.Request) probe.Response
)

func newProbeScanner(history scan.HistorySource, db *netclass.Database, f probeFlags) (*scan.Scanner, error) {
	scanner, err := scan.New(history, db, scan.Options{
		Concurrency: f.workers, MaxIPs: f.maxIPs, BaselineSamples: f.samples, Path: f.path,
		Probe: probe.Config{Timeout: f.timeout, MaxBodyBytes: f.maxBody, MaxRedirects: f.redirects, AllowPrivate: f.allowPrivate},
	})
	if err != nil {
		return nil, err
	}
	if f.doh != "" {
		scanner.Resolve, err = scan.DoHResolver(f.doh, f.timeout)
		if err != nil {
			return nil, err
		}
	}
	if testResolve != nil {
		scanner.Resolve = testResolve
	}
	if testFetch != nil {
		scanner.Fetch = testFetch
	}
	return scanner, nil
}

// discoverExportHosts returns sorted exact hostnames that have accepted
// A/AAAA records. Wildcard patterns and names the scanner cannot request are
// skipped.
func discoverExportHosts(records map[string][]exportstats.Record) []string {
	hosts := make([]string, 0, len(records))
	for name := range records {
		normalized, err := scan.NormalizeHostname(name)
		if err != nil || normalized != name {
			continue
		}
		hosts = append(hosts, normalized)
	}
	sort.Strings(hosts)
	return hosts
}

type probeRun struct {
	ctx           context.Context
	scanner       *scan.Scanner
	recorder      *output.Recorder
	targets       []string
	meta          netclass.Metadata
	flags         probeFlags
	historySource string
	exportReport  *exportstats.Report
	reportsDir    string
	extraSettings map[string]string
	stdout        io.Writer
	stderr        io.Writer
}

func runProbes(r probeRun) int {
	recorder := r.recorder
	defer recorder.Close()
	r.scanner.Observe = recorder.Observe
	settings := map[string]string{
		"tool_version": version, "network_version": r.meta.Version, "targets": strconv.Itoa(len(r.targets)),
		"concurrency": strconv.Itoa(r.flags.workers), "max_ips": strconv.Itoa(r.flags.maxIPs),
		"baseline_samples": strconv.Itoa(r.flags.samples), "timeout": r.flags.timeout.String(),
		"max_body_bytes": strconv.FormatInt(r.flags.maxBody, 10), "max_redirects": strconv.Itoa(r.flags.redirects),
		"path": r.flags.path, "allow_private": strconv.FormatBool(r.flags.allowPrivate),
		"history_source": r.historySource,
	}
	for name, value := range r.extraSettings {
		settings[name] = value
	}
	if r.exportReport != nil {
		settings["export_scope"] = r.exportReport.Scope
		settings["export_inputs"] = strconv.FormatInt(r.exportReport.InputFiles, 10)
	}
	recorder.Observe(scan.Event{Kind: "run_start", Message: fmt.Sprintf("origin-ip-finder %s; network database %s; log=%s", version, r.meta.Version, recorder.Path), Settings: settings})
	if r.exportReport != nil {
		message := fmt.Sprintf("scope=%s rows=%d accepted=%d excluded=%d distinct_records=%d distinct_ips=%d",
			r.exportReport.Scope, r.exportReport.Rows, r.exportReport.Accepted, r.exportReport.ExcludedTotal, r.exportReport.Distinct.Records, r.exportReport.Distinct.IPs)
		if r.reportsDir != "" {
			message += "; reports=" + r.reportsDir
		}
		recorder.Observe(scan.Event{Kind: "export_stats", Message: message})
	}
	report := output.Report{SchemaVersion: 3, ToolVersion: version, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Networks: r.meta, ExportStats: r.exportReport, Results: []scan.Result{}}
	failed := false
	for i, hostname := range r.targets {
		if r.ctx.Err() != nil {
			failed = true
			break
		}
		fmt.Fprintf(r.stderr, "[%d/%d] %s\n", i+1, len(r.targets), hostname)
		result := r.scanner.Scan(r.ctx, hostname)
		report.Results = append(report.Results, result)
		failed = failed || len(result.Errors) > 0
		if r.flags.format == "jsonl" {
			if err := json.NewEncoder(r.stdout).Encode(result); err != nil {
				fmt.Fprintln(r.stderr, err)
				return 1
			}
		}
	}
	if r.flags.jsonFile != "" {
		if err := output.AtomicFile(r.flags.jsonFile, func(w io.Writer) error { return output.JSON(w, report) }); err != nil {
			fmt.Fprintln(r.stderr, "write JSON:", err)
			recorder.Observe(scan.Event{Kind: "error", Message: "write JSON: " + err.Error()})
			return 1
		}
	}
	if r.flags.csvFile != "" {
		if err := output.AtomicFile(r.flags.csvFile, func(w io.Writer) error { return output.CSV(w, report) }); err != nil {
			fmt.Fprintln(r.stderr, "write CSV:", err)
			recorder.Observe(scan.Event{Kind: "error", Message: "write CSV: " + err.Error()})
			return 1
		}
	}
	var err error
	switch r.flags.format {
	case "json":
		err = output.JSON(r.stdout, report)
	case "csv":
		err = output.CSV(r.stdout, report)
	case "table":
		err = output.Table(r.stdout, report)
	}
	if err != nil {
		fmt.Fprintln(r.stderr, err)
		return 1
	}
	recorder.Observe(scan.Event{Kind: "run_complete", Message: fmt.Sprintf("targets=%d operational_errors=%t", len(report.Results), failed)})
	if err := recorder.Close(); err != nil {
		fmt.Fprintln(r.stderr, "write event log or console:", err)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

func scanCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var domains stringList
	fs.Var(&domains, "d", "hostname to check (repeatable)")
	fs.Var(&domains, "domain", "hostname to check (repeatable)")
	var list string
	fs.StringVar(&list, "l", "", "file with one hostname per line; - reads stdin")
	fs.StringVar(&list, "list", "", "file with one hostname per line; - reads stdin")
	apiBase := fs.String("api-base-url", "https://rapiddns.io", "RapidDNS API origin (HTTPS)")
	keyFile := fs.String("api-key-file", "", "file containing an API key; never put keys in command arguments")
	maxPages := fs.Int("max-pages", 10, "maximum API history pages per hostname (up to 100)")
	apiTimeout := fs.Duration("api-timeout", 30*time.Second, "timeout per API request")
	apiInterval := fs.Duration("api-interval", time.Second, "minimum interval between API requests")
	retries := fs.Int("api-retries", 2, "retries for transient API failures, 0-10")
	var exports stringList
	fs.Var(&exports, "export", "local RapidDNS CSV/ZIP export used as the history source instead of the API (repeatable)")
	root := fs.String("root", "", "with --export: limit records, statistics and discovered hostnames to this root and its descendants")
	statsOut := fs.String("stats-out", "", "with --export: write export-stats HTML, TXT, JSON and CSV reports to this new directory")
	var pf probeFlags
	addProbeFlags(fs, &pf)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	domains = append(domains, fs.Args()...)
	apiOnly := map[string]bool{"api-base-url": true, "api-key-file": true, "api-timeout": true, "api-interval": true, "api-retries": true, "max-pages": true}
	conflict := ""
	if len(exports) > 0 {
		fs.Visit(func(f *flag.Flag) {
			if apiOnly[f.Name] && conflict == "" {
				conflict = f.Name
			}
		})
	}
	if conflict != "" {
		fmt.Fprintf(stderr, "--%s cannot be combined with --export; local exports replace the RapidDNS API\n", conflict)
		return 2
	}
	if len(exports) == 0 {
		if *root != "" {
			fmt.Fprintln(stderr, "--root is only used with --export")
			return 2
		}
		if *statsOut != "" {
			fmt.Fprintln(stderr, "--stats-out requires --export")
			return 2
		}
	}
	if err := pf.validate(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *apiTimeout <= 0 || *apiInterval < 0 {
		fmt.Fprintln(stderr, "invalid API timeout or interval limit")
		return 2
	}
	if list != "" {
		reader := stdin
		if list != "-" {
			f, err := os.Open(list)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			defer f.Close()
			reader = f
		}
		s := bufio.NewScanner(reader)
		for s.Scan() {
			line := strings.TrimSpace(strings.TrimPrefix(s.Text(), "\ufeff"))
			if line != "" && !strings.HasPrefix(line, "#") {
				domains = append(domains, line)
			}
			if len(domains) > 10000 {
				fmt.Fprintln(stderr, "at most 10000 hostnames per run")
				return 2
			}
		}
		if err := s.Err(); err != nil {
			fmt.Fprintln(stderr, "read hostnames:", err)
			return 2
		}
	}
	var targets []string
	seen := map[string]bool{}
	for _, domain := range domains {
		h, err := scan.NormalizeHostname(domain)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		if !seen[h] {
			seen[h] = true
			targets = append(targets, h)
		}
	}
	var exportReport *exportstats.Report
	var history scan.HistorySource
	historySource := rapiddns.SourceAPI
	if len(exports) > 0 {
		rootName, err := exportstats.NormalizeRoot(*root)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		for _, hostname := range targets {
			if rootName != "" && hostname != rootName && !strings.HasSuffix(hostname, "."+rootName) {
				fmt.Fprintf(stderr, "target %s is outside --root %s\n", hostname, rootName)
				return 2
			}
		}
		index, err := exportstats.Observe(exports, rootName, targets)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		exportReport = &index.Report
		if len(targets) == 0 {
			targets = discoverExportHosts(index.Records)
			if len(targets) == 0 {
				fmt.Fprintln(stderr, "no exact hostnames with accepted A/AAAA records were found in the export")
				return 2
			}
			if len(targets) > 10000 {
				fmt.Fprintf(stderr, "export contains %d hostnames with A/AAAA records; narrow --root or supply a list with -l\n", len(targets))
				return 2
			}
		}
		history = exporthistory.New(index.Records)
		historySource = rapiddns.SourceExport
	} else {
		if len(targets) == 0 || len(targets) > 10000 {
			fmt.Fprintln(stderr, "supply 1-10000 hostnames with -d or -l")
			return 2
		}
		key, err := loadAPIKey(*keyFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		client, err := rapiddns.NewClient(rapiddns.Options{BaseURL: *apiBase, APIKey: key, Timeout: *apiTimeout, MaxPages: *maxPages, Retries: *retries, MinInterval: *apiInterval})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		history = client
	}
	db, err := netclass.Load(pf.dbFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	scanner, err := newProbeScanner(history, db, pf)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	recorder, err := output.OpenRecorder(pf.logFile, stderr, output.ColorEnabled(pf.color, stderr))
	if err != nil {
		fmt.Fprintln(stderr, "open event log:", err)
		return 1
	}
	if exportReport != nil && *statsOut != "" {
		if err := exportReport.Save(*statsOut); err != nil {
			fmt.Fprintln(stderr, "write export stats:", err)
			recorder.Observe(scan.Event{Kind: "error", Message: "write export stats: " + err.Error()})
			recorder.Close()
			return 1
		}
	}
	extra := map[string]string{}
	if len(exports) == 0 {
		extra["max_pages"] = strconv.Itoa(*maxPages)
	}
	return runProbes(probeRun{
		ctx: ctx, scanner: scanner, recorder: recorder, targets: targets, meta: db.Metadata(), flags: pf,
		historySource: historySource, exportReport: exportReport, reportsDir: *statsOut,
		extraSettings: extra, stdout: stdout, stderr: stderr,
	})
}

func samePath(a, b string) bool {
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	return strings.EqualFold(aa, bb)
}

func exportStatsCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "optional root domain; counts, records and probed hostnames are limited to it and its descendants")
	out := fs.String("out", "", "new directory for report.html, report.txt, report.json and report.csv")
	var pf probeFlags
	addProbeFlags(fs, &pf)
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: origin-ip-finder export-stats [--root example.com] [--out NEW_DIRECTORY] [options] FILE [FILE...]
Reads local UTF-8 CSV and ZIP exports, prints aggregate statistics, then automatically
probes every exact hostname with accepted A/AAAA records in those files. Probing uses
the same current-page baseline and pinned HTTP/HTTPS checks as scan and needs no API key.
--root limits statistics, records and probed hostnames to one root and its descendants.
--out creates a new directory containing report.html, report.txt, report.json and report.csv.
The default is a unique subdirectory of reports/. No aggregate report contains raw records.

Options:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	rootName, err := exportstats.NormalizeRoot(*root)
	if err != nil {
		fmt.Fprintln(stderr, "Cannot summarize:", err)
		return 2
	}
	if err := pf.validate(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	index, err := exportstats.Observe(fs.Args(), rootName, nil)
	if err != nil {
		fmt.Fprintln(stderr, "Cannot summarize:", err)
		return 1
	}
	dest := *out
	if dest == "" {
		dest = filepath.Join("reports", "export-stats-"+time.Now().UTC().Format("20060102T150405.000000000Z"))
	}
	if err := index.Report.Save(dest); err != nil {
		fmt.Fprintln(stderr, "Cannot save report:", err)
		return 1
	}
	targets := discoverExportHosts(index.Records)
	if len(targets) > 10000 {
		fmt.Fprintf(stderr, "export contains %d hostnames with A/AAAA records; narrow --root or supply explicit hostnames with scan --export\n", len(targets))
		return 2
	}
	if pf.format == "table" {
		if err := index.Report.WriteSummary(stdout); err != nil {
			fmt.Fprintln(stderr, "Cannot write summary:", err)
			return 1
		}
		if _, err := fmt.Fprintf(stdout, "\nReports: %s\n  report.html   report.txt   report.json   report.csv\n\n", dest); err != nil {
			fmt.Fprintln(stderr, "Cannot write summary:", err)
			return 1
		}
	} else {
		fmt.Fprintf(stderr, "Reports: %s\n", dest)
	}
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "no exact hostnames with accepted A/AAAA records were found; probing skipped")
	}
	db, err := netclass.Load(pf.dbFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	scanner, err := newProbeScanner(exporthistory.New(index.Records), db, pf)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	recorder, err := output.OpenRecorder(pf.logFile, stderr, output.ColorEnabled(pf.color, stderr))
	if err != nil {
		fmt.Fprintln(stderr, "open event log:", err)
		return 1
	}
	return runProbes(probeRun{
		ctx: ctx, scanner: scanner, recorder: recorder, targets: targets, meta: db.Metadata(), flags: pf,
		historySource: rapiddns.SourceExport, exportReport: &index.Report, reportsDir: dest,
		stdout: stdout, stderr: stderr,
	})
}

func loadAPIKey(path string) (string, error) {
	var key string
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("open API key file: %w", err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 16385))
		if err != nil || len(b) > 16384 {
			return "", errors.New("could not read API key file (maximum 16 KiB)")
		}
		key = strings.TrimSpace(string(b))
	} else {
		key = strings.TrimSpace(os.Getenv("RAPIDDNS_API_KEY"))
		if key == "" {
			dir, err := os.UserHomeDir()
			if err == nil {
				f, e := os.Open(filepath.Join(dir, ".rapiddns.yaml"))
				if e == nil {
					defer f.Close()
					s := bufio.NewScanner(io.LimitReader(f, 65536))
					for s.Scan() {
						line := strings.TrimSpace(s.Text())
						if !strings.HasPrefix(line, "api_key:") {
							continue
						}
						key = strings.TrimSpace(strings.TrimPrefix(line, "api_key:"))
						if strings.HasPrefix(key, "\"") {
							key, _ = strconv.Unquote(key)
						} else if len(key) >= 2 && key[0] == '\'' && key[len(key)-1] == '\'' {
							key = strings.ReplaceAll(key[1:len(key)-1], "''", "'")
						}
						break
					}
				}
			}
		}
	}
	if key == "" {
		return "", errors.New("set RAPIDDNS_API_KEY, use --api-key-file, or configure ~/.rapiddns.yaml with an api_key")
	}
	if len(key) > 16384 || strings.ContainsAny(key, "\r\n\t ") {
		return "", errors.New("API key must be a single value without whitespace")
	}
	return key, nil
}

func networks(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "networks info [--db FILE]\nnetworks lookup --ip ADDRESS [--db FILE]\nnetworks export --output FILE\nnetworks update --output FILE [--url HTTPS_URL]")
		return 0
	}
	action := args[0]
	fs := flag.NewFlagSet("networks "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "JSON database; empty uses embedded snapshot")
	outPath := fs.String("output", "providers.json", "output database path")
	source := fs.String("url", "https://raw.githubusercontent.com/RapidDNS/origin-ip-finder/main/data/providers.json", "verified JSON database HTTPS URL")
	var ips stringList
	fs.Var(&ips, "ip", "IP to classify (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintln(stderr, "unexpected network command argument")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, err); return 1 }
	switch action {
	case "info", "lookup":
		db, err := netclass.Load(*dbPath)
		if err != nil {
			return fail(err)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if action == "info" {
			if err := enc.Encode(db.Metadata()); err != nil {
				return fail(err)
			}
			return 0
		}
		if len(ips) == 0 {
			fmt.Fprintln(stderr, "lookup requires --ip")
			return 2
		}
		for _, s := range ips {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return fail(err)
			}
			matches := db.Lookup(ip)
			if err := enc.Encode(struct {
				IP      string           `json:"ip"`
				Matches []netclass.Match `json:"matches"`
				Unknown bool             `json:"unknown"`
			}{ip.Unmap().String(), matches, len(matches) == 0}); err != nil {
				return fail(err)
			}
		}
	case "export":
		if err := output.AtomicFile(*outPath, func(w io.Writer) error { _, err := w.Write(data.DefaultJSON); return err }); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "Wrote", *outPath)
	case "update":
		u, err := url.Parse(*source)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return fail(errors.New("database URL must be HTTPS without credentials"))
		}
		client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || r.URL.Host != u.Host || len(via) > 3 {
				return errors.New("database redirect outside its HTTPS origin stopped")
			}
			return nil
		}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return fail(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fail(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fail(fmt.Errorf("database download returned HTTP %d", resp.StatusCode))
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
		if err != nil {
			return fail(err)
		}
		db, err := netclass.Parse(b)
		if err != nil {
			return fail(err)
		}
		if _, err := os.Stat(*outPath); err == nil {
			old, e := netclass.Load(*outPath)
			if e != nil {
				return fail(fmt.Errorf("existing database is invalid; choose a new output path: %w", e))
			}
			if db.Metadata().VerifiedAt < old.Metadata().VerifiedAt {
				return fail(errors.New("refusing a database older than the existing snapshot"))
			}
		}
		if err := output.AtomicFile(*outPath, func(w io.Writer) error { _, e := w.Write(b); return e }); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Updated %s: %s, %d prefixes\n", *outPath, db.Metadata().Version, db.Metadata().Prefixes)
	default:
		fmt.Fprintln(stderr, "unknown networks command:", action)
		return 2
	}
	return 0
}
