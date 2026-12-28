# Response evidence, colors and logs

v0.2.0 records selected diagnostic headers from final responses and redirects, including blocked redirects. It uses GET requests and normal TLS certificate verification. A failed connection has no HTTP headers to compare; this is reported as unavailable, not as removed headers.

## Header rules and sources

Rules were checked against the following official documentation on 2026-12-21. These are limited fingerprints, not complete product inventories.

| Product | Observed fields and rule | Official source |
| --- | --- | --- |
| Cloudflare | `Cf-Ray` plus `Server: cloudflare`, `Cf-Cache-Status`, or `Cf-Mitigated: challenge` produces a combined clue. Individual specific fields remain hints. | [HTTP headers](https://developers.cloudflare.com/fundamentals/reference/http-headers/) |
| CloudFront | `X-Amz-Cf-Id` + `X-Amz-Cf-Pop` gives a combined clue; one gives a hint. | [Response example](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-tutorial.html) |
| Azure Front Door | `X-Azure-Ref` is a hint. Generic `X-Cache` does not upgrade it. | [Protocol headers](https://learn.microsoft.com/azure/frontdoor/front-door-http-headers-protocol) |
| Fastly | `X-Served-By` beginning with `cache-`, together with `X-Cache`, is only a hint because these conventions are not exclusive. | [Shielding and headers](https://www.fastly.com/documentation/guides/concepts/shielding/) |
| Alibaba Cloud CDN | `X-Swift-SaveTime` + `X-Swift-CacheTime` gives a combined clue. Individual Swift fields or `EagleId` remain hints. Related acceleration products can share signals. | [Verify CDN operation](https://www.alibabacloud.com/help/en/cdn/support/is-my-cdn-in-effect) |
| Tencent Cloud CDN | `X-NWS-LOG-UUID` with `Server` beginning `NWS_` gives a combined clue. The UUID alone is a hint; `X-Cache-Lookup` is retained for inspection. | [Official CDN manual and response examples](https://staticintl.cloudcachetci.com/doc/pdf/product/pdf/228_15417_zh.pdf) |
| Huawei Cloud CDN | `X-HCS-Proxy-Type` is a hint; its cache status is not an origin identity. | [Official CDN FAQ](https://support.huaweicloud.com/intl/en-us/cdn_faq/cdn-faq-pdf.pdf) |
| Volcengine CDN | `X-Bdcdn-Cache-Status` is a hint. | [Response header settings](https://docs.volcengine.com/docs/information-delivery-network/http-response-header-settings?lang=en) |

Header-only clues never establish a confirmed proxy, an enabled WAF policy, or server ownership. A same-provider header and a published visitor-facing CIDR produce `corroborated_proxy`. A different provider header does not corroborate the CIDR; both remain visible. Chained proxies and forwarded headers are possible.

## Body comparisons and header differences

Each historical response is compared with the first baseline sample of the same request scheme for diagnostics. `comparison.reference` identifies that sample. `comparison.body_result` explains the first blocking condition: failed request, truncated/non-comparable response, different status, body length/hash, media type, final path, or exact match.

Actual matching still considers all HTTP and HTTPS baseline samples. `matches` lists each successful reference. Thus a diagnostic comparison can differ while another baseline sample matches; the references make this explicit. Stable baseline and generic-page checks still determine whether an endpoint is eligible as an origin candidate.

Header differences include present/absent flags and both values. Request IDs, cache counters/status and timestamps are labeled volatile. They do not change the body-match decision. Different `Server` values or missing CDN headers are useful observations, never standalone proof of an origin.

## Console and journal

The console prints events as requests complete. Concurrent candidate events are serialized, so a single event's lines stay together. stdout remains the chosen report format; diagnostics go to stderr.

| Color | Meaning |
| --- | --- |
| Green | Exact content match or eligible origin candidate; not confirmed ownership |
| Cyan | Progress or known/corroborated proxy evidence |
| Yellow | Uncertainty, clues, incomplete coverage or a non-selected candidate |
| Red | Request/operational error |

Use `--color auto`, `always`, or `never`. Auto enables color on a terminal; redirects remain plain. `NO_COLOR` overrides color selection. All verdicts have text labels.

By default, a unique `logs/scan-<UTC timestamp>-<suffix>.jsonl` stores run start/end, history summary, current addresses, baseline responses, historical checks, candidate conclusions, warnings and errors. `--log PATH` selects a new path and refuses overwrites; `--log none` disables the file. Each event is written immediately; the file is synced and closed at the end. Logging/console write failures cause a nonzero exit status. A hard process termination can leave a partial journal without a completion event.

Only allowlisted diagnostic header values are retained, bounded to 512 Unicode characters. Control and formatting characters are removed from them; console text is sanitized. Cookie/authorization values, arbitrary application headers, API keys and response bodies are excluded. Request URLs and their query strings are retained, so do not pass secrets through `--path`.

JSON report **schema 3** keeps the schema 2 evidence fields (header maps, proxy assessments, comparison references and candidate conclusions) and adds `history.source` (`rapiddns_api` or `local_export`) to each result plus a top-level `export_stats` summary when `scan --export` reads local exports. Export-stats reports use their own schema 1. Event JSONL is a stream of typed events and is distinct from `--format jsonl`, which emits one complete target result per line. CSV retains its compact legacy columns; use JSON or the event journal for full header evidence.
