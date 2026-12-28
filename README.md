# origin-ip-finder

![Origin IP Finder — trace history, compare evidence](docs/assets/origin-ip-finder.png)

Find **possible origin IPs** from RapidDNS history, then check whether they still serve the current website.

The tool fetches the current page, connects directly to each historical IPv4/IPv6 address on **80 and 443**, and compares complete responses. It keeps the original hostname in the HTTP Host header and TLS SNI. A sourced CIDR database and documented response-header clues label proxy evidence. Live colored diagnostics explain each comparison, with a JSONL event journal saved by default. History can come from the RapidDNS API or from local CSV/ZIP exports. Both paths continue automatically into the current-page baseline and pinned HTTP/HTTPS checks; `export-stats` analyzes exported root-domain batches and probes their hostnames by default.

[中文说明](README_zh.md) · [Releases](https://github.com/RapidDNS/origin-ip-finder/releases) · [Network sources and coverage](docs/networks.md) · [RapidDNS API](docs/api.md)

## Install

Download the archive for Linux, macOS or Windows and your CPU architecture from [Releases](https://github.com/RapidDNS/origin-ip-finder/releases). AMD64 and ARM64 are available for all three systems. Each archive includes the binary, documentation and `data/providers.json`; `sha256sums.txt` covers the release assets.

Or build with a currently supported Go version:

```sh
go install github.com/RapidDNS/origin-ip-finder/cmd/origin-ip-finder@latest
```

## Quick start

IP history requires an active **Pro, Pro Plus or Max** RapidDNS plan and an API key. The tool uses the documented `/api/subdomain-ip-history` endpoint; it does not scrape logged-in pages or use browser cookies.

On Linux/macOS:

```sh
export RAPIDDNS_API_KEY='your-api-key'
origin-ip-finder scan -d app.example.com
```

In a Windows Terminal **Command Prompt** tab:

```bat
set RAPIDDNS_API_KEY=your-api-key
origin-ip-finder.exe scan -d app.example.com
```

You can also use `--api-key-file /path/to/key.txt`. If neither is provided, the existing RapidDNS CLI `api_key` in `~/.rapiddns.yaml` is reused. API keys are sent only to the API, never to the websites being checked. Use the tool on systems you own or have permission to assess.

### Multiple hostnames

```sh
origin-ip-finder scan -d app.example.com -d api.example.com --json results.json
origin-ip-finder scan -l domains.txt --json results.json --csv results.csv
cat domains.txt | origin-ip-finder scan -l - --format jsonl
```

`domains.txt` contains one exact hostname per line. Blank lines and lines starting with `#` are ignored. Duplicates are removed. Supply hostnames without URL schemes or ports; international names must use punycode.

Hostnames are processed in input order. Historical IP checks run concurrently within each hostname. Progress and warnings go to stderr; stdout remains usable for the selected output format.

### Root-domain export batches

There are two ways to provide the historical-IP step: the RapidDNS API (one hostname or a list) and local RapidDNS CSV/ZIP exports. Both continue into the shared probing flow below automatically.

For a root-domain export containing all subdomains, `export-stats` analyzes the file and then probes every exact hostname in it by default:

```sh
origin-ip-finder export-stats --root example.com export.zip --json results.json
```

There is no extra probing switch. After the statistics summary and the four report files (`report.html`, `report.txt`, `report.json`, `report.csv` under `--out` or `reports/export-stats-*`), the command resolves current DNS and probes HTTP/HTTPS for each discovered hostname. `--root` limits statistics, records and probed hostnames to that root and its descendants; without it the scope is the whole export. Wildcard patterns and names the scanner cannot request are skipped, and at most 10,000 hostnames are selected. The command needs no API key. Its probe options match `scan` (see Controls).

For selected hostnames from the same export, use `scan --export`:

```sh
origin-ip-finder scan --export export.zip -d app.example.com --json results.json
```

`scan --export` without `-d`/`-l` also discovers and probes every exact hostname with accepted A/AAAA records in the exports (limited by `--root` when given). Export history covers only the supplied files, and only accepted A/AAAA rows for the exact hostname are used; CNAME targets are not followed. API-only options cannot be combined with `--export`. The JSON report includes an `export_stats` object and `history.source: "local_export"`; `--stats-out DIR` also saves the four export-stats files to a new directory.

### Controls

```sh
origin-ip-finder scan -d app.example.com \
  --path /login --concurrency 8 --timeout 12s \
  --max-ips 100 --max-pages 10 --baseline-samples 2 \
  --networks providers.json --json results.json
```

| Option | Default | Purpose |
| --- | --- | --- |
| `--concurrency` | `8` | Maximum simultaneous historical-IP checks |
| `--timeout` | `12s` | Per page request and DNS lookup timeout |
| `--doh` | unset | Optional HTTPS JSON DNS endpoint when local DNS returns proxy-generated addresses |
| `--max-ips` | `100` | Maximum unique historical IPs tested per hostname |
| `--max-pages` | `10` | Maximum API pages per hostname; API maximum is 100 |
| `--api-interval` | `1s` | Minimum spacing between API requests |
| `--api-retries` | `2` | Bounded retries for transient API failures |
| `--export FILE` | unset | Read history from local CSV/ZIP exports instead of the API; repeatable |
| `--root DOMAIN` | unset | With `--export`: limit records, statistics and discovered hostnames to this root and its descendants |
| `--stats-out DIR` | unset | With `--export`: write export-stats reports to this new directory |
| `--baseline-samples` | `2` | Current-page samples per scheme; detects changing content |
| `--max-body-bytes` | `2097152` | Maximum decoded body; truncated responses cannot match |
| `--max-redirects` | `5` | Same-host redirects, pinned to the selected IPs |
| `--color` | `auto` | Progress colors: `auto`, `always`, `never`; honors `NO_COLOR` |
| `--log` | unique file in `logs/` | JSONL event journal; `none` disables it |
| `--format` | `table` | `table`, `json`, `jsonl` or `csv` on stdout |
| `--json` / `--csv` | unset | Additional report files |
| `--allow-private` | off | Allow non-public IPs for controlled local testing |

`export-stats` accepts the same probe options (`--json`, `--csv`, `--format`, `--concurrency`, `--timeout`, `--path`, `--baseline-samples`, `--max-ips`, `--max-body-bytes`, `--max-redirects`, `--networks`, `--doh`, `--log`, `--color`, `--allow-private`) and adds `--out DIR` for the statistics reports. It always continues to probing the discovered hostnames; API-only options and `-d`/`-l` are not part of it.

## What is checked

1. Read and deduplicate exact-hostname A/AAAA observations from the RapidDNS API or from local exports (`--export` or `export-stats`). Keep record dates and expose plan/page limits.
2. Resolve the hostname now and fetch its HTTP and HTTPS page twice. Record the actual connection IP, final URL, status, title, content type, body size and SHA256.
3. Request each historical IP on ports 80 and 443, preserving the hostname. Every redirect stays pinned to the selected IP; redirects to other hosts or unexpected ports stop. Environment HTTP proxies are not used for these checks.
4. Compare complete, nonempty **2xx** responses with the same status, media type, body hash/size and final hostname/path/query. A title or a status code alone never establishes a match.
5. Label matched addresses using the CIDR database and retain the network source, date and scope in the JSON report.

TLS uses normal hostname and certificate-chain verification. A certificate error is reported as `tls_verification_failed`; it is not treated as evidence of matching content. Pages requiring login, JavaScript, challenges or frequently changing HTML can prevent an exact comparison. Bodies are not saved in reports.

## Read the results

| Result | Meaning |
| --- | --- |
| `matched_probable_proxy` | Content matches, but a provider header combination suggests a proxy. |
| `matched_proxy_hint` | Content matches, but a provider header clue needs verification. |
| `matched_unclassified_ip` | Exact stable-page match; no known proxy range matched. **Possible origin**, not proof that no CDN/WAF is present. |
| `matched_cloud_host` | Exact stable-page match in an ordinary cloud range. **Possible origin**; cloud hosting itself is not a CDN classification. |
| `matched_known_proxy` | Match in a published visitor-facing CDN/WAF range. |
| `matched_proxy_egress_range` | Match in a published CDN/WAF **origin-egress** range. This is not a claim that the address is a visitor-facing edge. |
| `matched_current_address` | The matching address is already in current DNS; no new historical endpoint was discovered. |
| `matched_unstable_baseline` | Content matched a sample, but the current page did not establish a stable baseline. |
| `matched_generic_page` | A generic default/error/challenge page matched; insufficient evidence for an origin candidate. |
| `no_content_match` | No eligible exact match, including failed requests; inspect each probe's status/error. |
| `skipped_non_public` | Private or special-purpose address skipped. |

`origin_candidate: true` is reserved for historical addresses matching a stable, nongeneric current response, outside current DNS and without known proxy-range evidence. A shared host or another reverse proxy can still return identical content. This tool does not prove a vulnerability, ownership, or a protection bypass.

Exit code `0` means the run completed (including no matches), `1` indicates an operational or target-level error, and `2` indicates invalid configuration/input, including invalid or unreadable local export files. Partial results are written when possible. `export-stats` follows the same codes: zero probe-able hostnames still completes with `0` after the statistics. `history.complete` refers to API traversal or, for exports, to reading the supplied files; neither is complete worldwide DNS history. A separate warning reports the local `--max-ips` limit.

## Network database

The default snapshot is embedded in the executable. The same editable JSON is kept in **`data/providers.json`** and included in releases.

```sh
origin-ip-finder networks info
origin-ip-finder networks lookup --ip 104.16.0.1
origin-ip-finder networks export --output providers.json
origin-ip-finder networks update --output providers.json
origin-ip-finder scan -d app.example.com --networks providers.json
```

`networks update` downloads the project's published snapshot, validates the complete schema and prefixes, refuses an older verification date when replacing an existing snapshot, and writes a validated temporary file before replacing the destination. It does **not** refresh vendors' feeds itself or silently change the embedded data. `--url` can select another HTTPS snapshot you maintain. A failed download or validation leaves the existing file intact.

To add a provider, edit the JSON with its documented source, verification date, category and scope, then validate it with `networks info --db providers.json`. A custom file replaces the default snapshot. Never label a provider's entire ASN or ordinary cloud ranges as CDN/WAF simply because that provider also offers those services.

The bundled data covers official public sources such as Cloudflare, CloudFront, Azure Front Door, Fastly, Bunny, Gcore, Imperva and Sucuri, plus ordinary AWS, Azure, Google Cloud and Oracle Cloud ranges. Scope matters: several vendors publish only origin-egress addresses. Domestic providers without a verified global public list are documented as **coverage gaps**, not guessed. See [sources, boundaries and update notes](docs/networks.md).

## Export statistics and automatic probing

```sh
origin-ip-finder export-stats --root example.com --out reports/example "first.zip" "second.csv"
```

`export-stats` reads local UTF-8 RapidDNS CSV and ZIP exports, prints the aggregate summary and writes `report.html`, `report.txt`, `report.json` and `report.csv` to a new directory (default: a unique directory under `reports/`). Accepted headers are `Domain,Address,Type,Date`, `Subdomain,Type,Value,Date,Timestamp` and `Hostname,Type,Value,Observed at`; the date column is optional. It then probes every exact hostname with accepted A/AAAA records from the same files, using the shared baseline, pinned HTTP/HTTPS checks and output formats described on this page; `--json` and `--csv` also save the combined report. The statistics themselves are computed locally without network requests; the following probes contact current public DNS and the target sites. `--root` limits counts and probed hostnames to that root and its descendants; without it the scope is the entire input. Reports contain aggregate counts only, never names, addresses, record values or input filenames. The earlier standalone v0.1.0 command only wrote statistics; see the [package notes](internal/exportstats/README.md) and the [archived sample](tools/export-stats/docs/example.md).

## Development and releases

```sh
go test ./...
go vet ./...
go test -race ./...    # requires a supported C compiler/platform
go run ./scripts/release.go -version v0.1.0 -out dist
```

CI tests Linux, Windows and macOS. Tagging a semantic version triggers tested six-platform builds and a GitHub Release. See [release instructions](docs/releasing.md). The application uses the Go standard library and has no runtime service dependency beyond DNS, the RapidDNS API and the target websites.

Application code is [MIT licensed](LICENSE). Published network data retains its documented third-party provenance; the project does not claim to relicense the source services or their documentation.

## Detection accuracy and provider coverage

The 12 database entries are products/providers, not 12 independent CDN/WAF vendors: three have visitor-facing edge evidence, five are conservatively scoped to origin egress, and four identify ordinary cloud networks. No mainland-China provider edge ranges are currently bundled. A CIDR miss never establishes that a host has no CDN or WAF. v0.2.0 adds selected response-header rules and network/header corroboration. Official provider lookup APIs and CNAME fingerprints remain future work. See the [provider inventory and evidence boundaries](docs/detection.md).

## Diagnostics and logs

```sh
origin-ip-finder scan -d app.example.com --color auto --log scan-events.jsonl --json results.json
```

Progress goes to stderr and includes connection IP, status, body length/SHA256, TLS verification, selected headers, redirect evidence, header differences and the reason for each conclusion. Green marks exact matches and possible origins, cyan marks progress/known proxy evidence, yellow marks uncertainty, and red marks request errors. Text labels remain authoritative; color never means a confirmed origin.

`--color auto` avoids ANSI in redirected output; `NO_COLOR` disables color even with `always`. JSON/JSONL/CSV stdout is always color-free. Event logs are enabled by default, have unique names, and do not store credentials, cookies or response bodies. Explicit log paths must not already exist. URLs and query strings are recorded: do not put secrets in `--path`.

JSON report schema 3 keeps the schema 2 evidence fields (`headers`, per-check `proxy` and `comparison`, candidate `conclusion`) and adds `history.source` plus the top-level `export_stats` object for local-export scans. CSV retains the compact v0.1 columns; use JSON for full evidence. See [output rules and official header references](docs/output.md).

English is the primary language for documentation, CLI output, code comments, commits and release notes. Chinese documentation is maintained separately.
