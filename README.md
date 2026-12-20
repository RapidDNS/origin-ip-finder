# origin-ip-finder

Find **possible origin IPs** from RapidDNS history, then check whether they still serve the current website.

The tool fetches the current page, connects directly to each historical IPv4/IPv6 address on **80 and 443**, and compares complete responses. It keeps the original hostname in the HTTP Host header and TLS SNI. A separate, sourced CIDR database labels known CDN, WAF and cloud networks.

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
| `--baseline-samples` | `2` | Current-page samples per scheme; detects changing content |
| `--max-body-bytes` | `2097152` | Maximum decoded body; truncated responses cannot match |
| `--max-redirects` | `5` | Same-host redirects, pinned to the selected IPs |
| `--format` | `table` | `table`, `json`, `jsonl` or `csv` on stdout |
| `--json` / `--csv` | unset | Additional report files |
| `--allow-private` | off | Allow non-public IPs for controlled local testing |

## What is checked

1. Read and deduplicate exact-hostname A/AAAA observations from the RapidDNS API. Keep record dates and expose plan/page limits.
2. Resolve the hostname now and fetch its HTTP and HTTPS page twice. Record the actual connection IP, final URL, status, title, content type, body size and SHA256.
3. Request each historical IP on ports 80 and 443, preserving the hostname. Every redirect stays pinned to the selected IP; redirects to other hosts or unexpected ports stop. Environment HTTP proxies are not used for these checks.
4. Compare complete, nonempty **2xx** responses with the same status, media type, body hash/size and final hostname/path/query. A title or a status code alone never establishes a match.
5. Label matched addresses using the CIDR database and retain the network source, date and scope in the JSON report.

TLS uses normal hostname and certificate-chain verification. A certificate error is reported as `tls_verification_failed`; it is not treated as evidence of matching content. Pages requiring login, JavaScript, challenges or frequently changing HTML can prevent an exact comparison. Bodies are not saved in reports.

## Read the results

| Result | Meaning |
| --- | --- |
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

Exit code `0` means the run completed (including no matches), `1` indicates an operational or target-level error, and `2` indicates invalid configuration/input. Partial results are written when possible. `history.complete` refers to API traversal, not complete worldwide DNS history; a separate warning reports the local `--max-ips` limit.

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

The 12 database entries are products/providers, not 12 independent CDN/WAF vendors: three have visitor-facing edge evidence, five are conservatively scoped to origin egress, and four identify ordinary cloud networks. No mainland-China provider edge ranges are currently bundled. A CIDR miss never establishes that a host has no CDN or WAF. Official provider lookup APIs, CNAME chains and HTTP fingerprints are researched next steps, not v0.1.0 features. See the [provider inventory and evidence plan (Chinese)](docs/detection.md).
