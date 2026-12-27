# RapidDNS export statistics

[中文说明](README_zh.md)

`export-stats` v0.1.0 is a standalone program in the Origin IP Finder repository. It reads one or more local RapidDNS CSV or ZIP exports, counts distinct records across files and reports data quality issues. It requires no API key.

**The run ends after the reports and console summary are written.** The program never fetches DNS records or sends HTTP or HTTPS requests on ports 80 or 443. A count of two distinct IPs means the file contains two different valid addresses in accepted A and AAAA rows. It tells you nothing about their reachability or role.

## Download and run

Choose the **export-stats** entry on the [releases page](https://github.com/RapidDNS/origin-ip-finder/releases). Select Windows, Linux or macOS (`darwin`), then `amd64` for x86-64 or `arm64` for Apple silicon and other 64-bit ARM processors. Compare your archive with `SHA256SUMS` before extracting it. You can run the included executable without installing Go.

In the extracted directory, use `export-stats.exe --version` on Windows or `./export-stats --version` on macOS and Linux to check your version. Then run the sample command for your system.

```bat
export-stats.exe --root example.com testdata\example.csv
```

```sh
./export-stats --root example.com testdata/example.csv
```

## Sample output

The bundled CSV contains 11 data rows. One belongs to a different domain. The `--root` option filters the rows already in the file. It cannot retrieve missing records.

| Scope for the same CSV | Accepted rows | Excluded rows | Repeats | Distinct records | Distinct IPs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Entire file, without `--root` | 9 | 2 | 2 | 7 | 3 |
| `--root example.com` | 8 | 3 | 2 | 6 | 2 |

With the filter, the report counts 3 subdomains. It lists the root row and wildcard separately. Without the filter, the console shows the number of distinct names and `distinct.subdomains` in JSON is `null`.

[See the Windows Terminal output and HTML report from v0.1.0](https://github.com/RapidDNS/origin-ip-finder/blob/main/tools/export-stats/docs/example.md)

## Build from source

Build from this directory using a supported Go compiler (module language version 1.22). On Windows, use `go build -trimpath -o export-stats.exe .` and run `export-stats.exe` in Command Prompt. On Linux or macOS:

```sh
go build -trimpath -o export-stats .
./export-stats --root example.com --out reports/example testdata/example.csv
```

## Use local files

Place flags **before** the filenames. Quote paths containing spaces.

```sh
./export-stats "download.csv"
./export-stats --root example.com --out reports/review "first.zip" "second.csv"
```

- Omit `--root` to count the entire input. The report leaves the subdomain count undefined because a file can contain more than one root.
- With `--root`, the filter uses the exact root and its descendants at DNS label boundaries. Root rows are separate from the distinct subdomain count. Use ASCII or punycode.
- Each run creates a new directory under `reports/` unless `--out` names a new directory. An existing path is never reused.
- The console and `report.txt` show a summary. Open `report.html` locally for the printable version. `report.json` has typed counts, and `report.csv` contains one aggregate metric per row.
- Exit code 0 means the report was saved. Input and output failures return 1, and missing arguments or unknown flags return 2. A report with zero accepted rows explains why.

## What counts

The reader accepts UTF-8 CSV with an optional BOM, quoted fields, embedded line breaks and reordered headers. Current exports use `Domain,Address,Type,Date`. The older `Subdomain,Type,Value,Date,Timestamp` layout also works. The optional Date column takes precedence over any extra columns. If it is absent, dates count as missing. The Timestamp column is ignored.

All regular CSV members of a ZIP file are read in place, excluding macOS metadata under `__MACOSX/`. Nested ZIP files are ignored. Multiple input files and CSV tables contribute to the same totals. Supplying both a ZIP and its extracted CSV increases the repeat count.

| Measure | Definition |
| --- | --- |
| Input rows | CSV records excluding headers and empty lines. A quoted value spanning lines still belongs to one record. |
| Accepted rows | Includes repetitions. Each excluded row has one reason, in this order: wrong field count, restricted marker, invalid name, outside the requested root, or invalid type/value. |
| Distinct records | Unique combinations of normalized owner, type, value and trimmed date field. Owner case and the trailing dot are normalized. IP spelling is canonicalized. Text values retain case after trimming surrounding whitespace. |
| Names | Counted once, including service labels. Wildcards are counted separately. No names or addresses are printed or written to reports. |
| IPs | Only valid IPv4 values of A records and IPv6 values of AAAA records. No addresses are inferred from other types. |
| Other types | Nonempty values with well-formed type labels count as records. Unknown labels are pooled under OTHER. No semantic validation of their contents is implied. |
| Dates | YYYY-MM-DD or RFC 3339, using the date as written. Missing or invalid dates are reported without dropping an otherwise valid row. Dates describe observations in the export. |
| Accepted rows by month | Counts accepted rows with valid dates, including repeats. Months without records are omitted. The console and text report show up to six months, newest first. HTML, JSON and CSV include all observed months. |

Accepted plus excluded equals input rows. Distinct records plus repeats equals accepted rows. Type totals and the three date categories each sum to accepted rows. Monthly counts sum to the number of valid dates.

The report covers only the supplied export. It cannot establish completeness, current deployment, ownership, or server count. Memory scales with the number of distinct entries. Inputs above 1 GiB of combined uncompressed CSV data, records above 8 MiB, invalid UTF-8, malformed CSV quoting, unreadable archives and ambiguous required columns fail the run. No partial report is published.

## Development

Run `go test -count=1 -cover ./...`, `go vet ./...` and `go build -trimpath .` from this directory. This directory is a separate module. Its CI workflow tests Windows, Linux and macOS, including the race detector on Linux. The project fixtures only contain reserved example names and documentation IPs.
