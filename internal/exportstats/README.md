# Offline export statistics

[中文说明](README_zh.md)

`internal/exportstats` is a Go package in the repository's main module. It reads local RapidDNS exports and returns aggregate counts. The main binary exposes it through the `export-stats` subcommand, which analyzes exports and then probes their hostnames by default, and uses its address records for `scan --export`. The package itself has no standalone release, API client or network activity.

## Inputs and results

- `Analyze(paths, root)` reads one or more UTF-8 CSV files or ZIP archives. An empty root includes all domains. A root filter includes the exact name and its descendants. It only filters records already in the files.
- The returned `Report` contains counts, date ranges, monthly totals and reasons for excluded rows. It omits raw names, addresses, record values and filenames. A malformed file fails the batch and returns no partial counts.
- `Report.WriteSummary(w)` writes the same text as `report.txt` to the supplied writer. It shows up to six months.
- `Report.Save(dir)` requires a new directory. It writes `report.html`, `report.txt`, `report.json` (schema 1) and `report.csv` together. HTML, JSON and CSV include all months. Analysis itself writes no files.
- `Observe(paths, root, hosts)` performs the same read and also returns accepted A/AAAA records grouped by normalized exact hostname. A nonempty `hosts` slice limits the returned records to those names; an empty slice retains every hostname with address records, so memory scales with the retained records. Returned records are unique by hostname, normalized address and normalized date, and use the same validated/normalized addresses as the counts. These records are for local-export probing and must not be written into the aggregate reports. `NormalizeRoot` validates and normalizes an optional root for callers.

## Check the counts

The [sample CSV](testdata/example.csv) contains 11 rows. One valid row falls outside the example root. The other two exclusions are a restricted entry and an invalid address.

| Scope | Accepted | Excluded | Repeats | Distinct records | Distinct IPs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Entire file | 9 | 2 | 2 | 7 | 3 |
| `example.com` | 8 | 3 | 2 | 6 | 2 |

Records are deduplicated across files using name, type, value and date. Accepted rows include repeats. The root and wildcard are counted separately from the three subdomains. Without a root, the subdomain count is undefined. Only valid A and AAAA rows contribute to distinct IPs. These counts describe the files alone.

The reader supports `Domain,Address,Type,Date`, `Subdomain,Type,Value,Date,Timestamp` and the RapidDNS API export layout `Hostname,Type,Value,Observed at` headers. The date column is optional. ZIP members are read in place. The combined uncompressed CSV size limit is 1 GiB and the per-record limit is 8 MiB.

From the repository root, run `go test -count=1 -cover ./internal/exportstats` and `go vet ./internal/exportstats`.

[Archived v0.1.0 screenshots](../../tools/export-stats/docs/example.md) show the earlier standalone command.
