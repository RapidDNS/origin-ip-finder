// Command export-stats summarizes local RapidDNS files. It uses no network
// client, credentials, external services or other binaries.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Official packages set version at build time.
var version = "dev"

const help = `RapidDNS · Offline export statistics
Usage: export-stats [--root example.com] [--out NEW_DIRECTORY] FILE [FILE...]
       export-stats --version
Reads local UTF-8 CSV and ZIP exports. All CSV tables form a single report.
--root limits the counts to one root and its descendants.
--out creates a new directory containing HTML, text, JSON and CSV summaries.
The default is a unique subdirectory of reports/. No report contains raw records.
`

// Publish a complete group of files together. Never write into an existing
// report directory, even when the input is empty or malformed.
func save(dest string, docs []document) (string, error) {
	if dest == "" {
		dest = filepath.Join("reports", "export-stats-"+time.Now().UTC().Format("20060102T150405.000000000Z"))
	}
	dest = filepath.Clean(dest)
	if _, err := os.Lstat(dest); err == nil {
		return "", fmt.Errorf("output path %q already exists, choose a new directory", dest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent := filepath.Dir(dest)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(parent, ".export-stats-")
	if err != nil {
		return "", err
	}
	published := false
	defer func() {
		if published {
			return
		}
		for _, doc := range docs {
			_ = os.Remove(filepath.Join(tmp, doc.name))
		}
		_ = os.Remove(tmp)
	}()
	for _, doc := range docs {
		if err := os.WriteFile(filepath.Join(tmp, doc.name), doc.data, 0600); err != nil {
			return "", err
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", err
	}
	published = true
	return dest, nil
}

func run(args []string, out, errs io.Writer) int {
	flags := flag.NewFlagSet("export-stats", flag.ContinueOnError)
	flags.SetOutput(errs)
	root := flags.String("root", "", "optional root for counting")
	dest := flags.String("out", "", "new report directory")
	showVersion := flags.Bool("version", false, "print the export-stats version")
	flags.Usage = func() { fmt.Fprint(errs, help) }
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		if _, err := fmt.Fprintln(out, "export-stats", version); err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	report, err := analyze(flags.Args(), *root)
	if err != nil {
		fmt.Fprintln(errs, "Cannot summarize:", err)
		return 1
	}
	v := overview(report)
	docs, err := documents(v)
	if err != nil {
		fmt.Fprintln(errs, "Cannot format report:", err)
		return 1
	}
	dir, err := save(*dest, docs)
	if err != nil {
		fmt.Fprintln(errs, "Cannot save report:", err)
		return 1
	}
	if _, err = out.Write(v.text()); err == nil {
		_, err = fmt.Fprintf(out, "\nReports: %s\n  report.html   report.txt   report.json   report.csv\n", dir)
	}
	if err != nil {
		fmt.Fprintln(errs, "Cannot write summary:", err)
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
