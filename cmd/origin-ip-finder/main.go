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
	"strconv"
	"strings"
	"time"

	"github.com/RapidDNS/origin-ip-finder/data"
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
  origin-ip-finder networks info
  origin-ip-finder networks lookup --ip 104.16.0.1
  origin-ip-finder networks export --output providers.json
  origin-ip-finder networks update --output providers.json
  origin-ip-finder version

Set RAPIDDNS_API_KEY, use --api-key-file, or reuse ~/.rapiddns.yaml.
Use scan --help or networks --help for options. Only HTTP/80 and HTTPS/443
are tested. API credentials are never sent to target hosts.
`)
}

type stringList []string

func (v *stringList) String() string     { return strings.Join(*v, ",") }
func (v *stringList) Set(s string) error { *v = append(*v, s); return nil }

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
	dbFile := fs.String("networks", "", "custom network JSON (default: embedded verified snapshot)")
	doh := fs.String("doh", "", "optional HTTPS JSON DNS endpoint, e.g. https://cloudflare-dns.com/dns-query")
	jsonFile := fs.String("json", "", "also write the full JSON report")
	csvFile := fs.String("csv", "", "also write CSV rows for all probes")
	format := fs.String("format", "table", "stdout format: table, json, jsonl, csv")
	logFile := fs.String("log", "", "JSONL event journal (default: unique file in logs/; none disables)")
	color := fs.String("color", "auto", "progress colors: auto, always, never; NO_COLOR disables")
	workers := fs.Int("concurrency", 8, "maximum simultaneous historical-IP checks per hostname")
	maxIPs := fs.Int("max-ips", 100, "maximum unique historical IPs tested per hostname")
	maxPages := fs.Int("max-pages", 10, "maximum API history pages per hostname (up to 100)")
	samples := fs.Int("baseline-samples", 2, "current responses per scheme, 1-5; 2+ can establish stability")
	timeout := fs.Duration("timeout", 12*time.Second, "timeout per page request and DNS lookup")
	apiTimeout := fs.Duration("api-timeout", 30*time.Second, "timeout per API request")
	apiInterval := fs.Duration("api-interval", time.Second, "minimum interval between API requests")
	retries := fs.Int("api-retries", 2, "retries for transient API failures, 0-10")
	maxBody := fs.Int64("max-body-bytes", 2<<20, "maximum decoded response body; larger pages never match")
	redirects := fs.Int("max-redirects", 5, "maximum same-host redirects per request")
	path := fs.String("path", "/", "same request path and optional query for every target")
	allowPrivate := fs.Bool("allow-private", false, "allow private/special addresses for a controlled local environment")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	domains = append(domains, fs.Args()...)
	if *color != "auto" && *color != "always" && *color != "never" {
		fmt.Fprintln(stderr, "color must be auto, always or never")
		return 2
	}
	if *logFile != "" && *logFile != "none" && ((*jsonFile != "" && samePath(*logFile, *jsonFile)) || (*csvFile != "" && samePath(*logFile, *csvFile))) {
		fmt.Fprintln(stderr, "event log and report paths must be different")
		return 2
	}
	if *timeout <= 0 || *timeout > 5*time.Minute || *apiTimeout <= 0 || *maxBody < 1 || *maxBody > 64<<20 || *redirects < 0 || *redirects > 10 || *apiInterval < 0 {
		fmt.Fprintln(stderr, "invalid time, body-size, redirect, or API interval limit")
		return 2
	}
	if *format != "table" && *format != "json" && *format != "jsonl" && *format != "csv" {
		fmt.Fprintln(stderr, "format must be table, json, jsonl or csv")
		return 2
	}
	if *jsonFile != "" && *csvFile != "" && samePath(*jsonFile, *csvFile) {
		fmt.Fprintln(stderr, "JSON and CSV paths must be different")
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
	if len(targets) == 0 || len(targets) > 10000 {
		fmt.Fprintln(stderr, "supply 1-10000 hostnames with -d or -l")
		return 2
	}
	key, err := loadAPIKey(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	db, err := netclass.Load(*dbFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client, err := rapiddns.NewClient(rapiddns.Options{BaseURL: *apiBase, APIKey: key, Timeout: *apiTimeout, MaxPages: *maxPages, Retries: *retries, MinInterval: *apiInterval})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	scanner, err := scan.New(client, db, scan.Options{Concurrency: *workers, MaxIPs: *maxIPs, BaselineSamples: *samples, Path: *path, Probe: probe.Config{Timeout: *timeout, MaxBodyBytes: *maxBody, MaxRedirects: *redirects, AllowPrivate: *allowPrivate}})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *doh != "" {
		scanner.Resolve, err = scan.DoHResolver(*doh, *timeout)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	recorder, err := output.OpenRecorder(*logFile, stderr, output.ColorEnabled(*color, stderr))
	if err != nil {
		fmt.Fprintln(stderr, "open event log:", err)
		return 1
	}
	defer recorder.Close()
	scanner.Observe = recorder.Observe
	recorder.Observe(scan.Event{Kind: "run_start", Message: fmt.Sprintf("origin-ip-finder %s; network database %s; log=%s", version, db.Metadata().Version, recorder.Path), Settings: map[string]string{
		"tool_version": version, "network_version": db.Metadata().Version, "targets": strconv.Itoa(len(targets)),
		"concurrency": strconv.Itoa(*workers), "max_ips": strconv.Itoa(*maxIPs), "max_pages": strconv.Itoa(*maxPages),
		"baseline_samples": strconv.Itoa(*samples), "timeout": timeout.String(), "max_body_bytes": strconv.FormatInt(*maxBody, 10),
		"max_redirects": strconv.Itoa(*redirects), "path": *path, "allow_private": strconv.FormatBool(*allowPrivate),
	}})
	report := output.Report{SchemaVersion: 2, ToolVersion: version, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Networks: db.Metadata(), Results: []scan.Result{}}
	failed := false
	for i, hostname := range targets {
		if ctx.Err() != nil {
			failed = true
			break
		}
		fmt.Fprintf(stderr, "[%d/%d] %s\n", i+1, len(targets), hostname)
		result := scanner.Scan(ctx, hostname)
		report.Results = append(report.Results, result)
		failed = failed || len(result.Errors) > 0
		if *format == "jsonl" {
			if err := json.NewEncoder(stdout).Encode(result); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
	}
	if *jsonFile != "" {
		if err := output.AtomicFile(*jsonFile, func(w io.Writer) error { return output.JSON(w, report) }); err != nil {
			fmt.Fprintln(stderr, "write JSON:", err)
			recorder.Observe(scan.Event{Kind: "error", Message: "write JSON: " + err.Error()})
			return 1
		}
	}
	if *csvFile != "" {
		if err := output.AtomicFile(*csvFile, func(w io.Writer) error { return output.CSV(w, report) }); err != nil {
			fmt.Fprintln(stderr, "write CSV:", err)
			recorder.Observe(scan.Event{Kind: "error", Message: "write CSV: " + err.Error()})
			return 1
		}
	}
	switch *format {
	case "json":
		err = output.JSON(stdout, report)
	case "csv":
		err = output.CSV(stdout, report)
	case "table":
		err = output.Table(stdout, report)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	recorder.Observe(scan.Event{Kind: "run_complete", Message: fmt.Sprintf("targets=%d operational_errors=%t", len(report.Results), failed)})
	if err := recorder.Close(); err != nil {
		fmt.Fprintln(stderr, "write event log or console:", err)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

func samePath(a, b string) bool {
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	return strings.EqualFold(aa, bb)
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
