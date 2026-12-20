# RapidDNS IP history API contract

The client calls `GET https://rapiddns.io/api/subdomain-ip-history?hostname=api.example.com&page=1`, authenticated with the `X-API-KEY` header. Active Pro, Pro Plus or Max access is required. Only exact-hostname A/AAAA observations are returned; sibling names and CNAME-chain addresses are excluded.

The contract was checked against the local service implementation (`rapiddns/views/ip_history.py`, `rapiddns/services/ip_history.py`, authentication/permission decorators, and `templates/help/ip_history.html`). The [official API guide](https://rapiddns.io/help/api) search index confirms this endpoint. The requested [production history guide](https://rapiddns.io/help/subdomain-ip-history) could not be opened by the browsing tool during verification; the indexed [RapidDNS development-host guide](https://devsub01.rapiddns.io/help/subdomain-ip-history) matches the local implementation. No authenticated production request was made and no real API key was accessed.

## Successful response

This example follows the actual service schema; the addresses are documentation-only examples:

```json
{
  "data": {
    "hostname": "api.example.com",
    "records": [
      {"ip": "192.0.2.1", "type": "A", "recorded_date": "2026-09-06"},
      {"ip": "2001:db8::1", "type": "AAAA", "recorded_date": ""}
    ],
    "page": 1,
    "page_size": 100,
    "available_records": 2,
    "limited": false,
    "has_next": false,
    "timestamp_meaning": "stored_record_date"
  }
}
```

Pages start at 1 and contain up to 100 records. `available_records` is capped by the membership limit and the service's 10,000-record window. `limited=true` means additional matching records exist outside that window, even if `has_next=false`. Each page is a separate lookup against account allowances. Updates can move observations between pages; this API does not provide a snapshot token.

`recorded_date` is the stored date, or an empty string when unavailable. It does not establish first-seen, last-seen or DNS-change time. Reimports can overwrite dates or collapse repeated observations. Historical addresses are candidates, not proof of a current origin server. Empty results only mean the available dataset has no matching observations.

## Go client behavior

`NewClient(Options)` creates a concurrency-safe client. Reuse one instance for all hostname queries. `History(ctx, hostname)` returns records plus completeness metadata and preserves successfully fetched pages when a later request fails.

| Option | Meaning |
| --- | --- |
| `BaseURL` | Trusted HTTPS origin; defaults to `https://rapiddns.io`. Paths, credentials, query strings and fragments are rejected. HTTP is allowed only for literal loopback test addresses, such as `127.0.0.1` or `::1`. |
| `APIKey` | Required; visible ASCII header value. Never sent in the URL or included in returned API error messages. |
| `Timeout` | Timeout per HTTP attempt; zero selects 30 seconds. A context deadline bounds the entire lookup, including waits. |
| `MaxPages` | 1–100; zero selects 100. A local page limit sets `Limited=true` and `Complete=false`. |
| `Retries` | Additional attempts after retryable HTTP errors; 0–10. Zero disables retries. |
| `MinInterval` | Minimum spacing between request starts across this client, including concurrent lookups and retries. Zero disables spacing. |

The client rejects all redirects, including same-origin redirects, preventing both cross-origin credential forwarding and redirects bypassing the request gate. HTTPS certificate verification uses Go's default trust settings. API origins must be trusted by the operator; changing the origin also changes where the credential is sent.

`History` contains `Hostname`, `Records`, `Limited`, `Complete`, `Pages` and `TimestampMeaning`, serialized using snake_case JSON names. Records are deduplicated by the complete `(IP, type, recorded_date)` tuple; separate dates for the same IP are retained. Address spelling is normalized. Inputs are lowercase ASCII DNS names with optional underscores; IDNs must use punycode. URLs, IP literals, ports and wildcards are rejected before a request.

`Complete=true` means the available pages were fetched successfully, without a reported server limit or local page limit. It cannot guarantee a complete historical timeline or an unchanged dataset across pages. Missing or inconsistent pagination fields, malformed IP records, invalid JSON and oversized responses produce errors; they cannot become successful empty results. Unknown stored dates remain empty.

## Errors and retries

The service uses HTTP 400 for invalid input, 401 for missing/invalid credentials, 403 for denied access, 429 for exhausted allowance/rate limits, and 503 for unavailable or incomplete search. View errors use `{"error":"..."}`. Permission-limit errors can instead use `{"status":"error","message":"...","daily_limit":1000}`. The documented Cloudflare rate-limit error can include `code: "rate_limit_exceeded"` and `retry_after: 60`.

The client returns `*APIError` with `StatusCode`, a bounded/sanitized `Message`, and `RetryAfter`. It retries only 429 and 5xx responses, up to `Retries`, using 1, 2, 4, 8, 16, then 30-second backoff. A recognized daily-allowance response is returned immediately. Network failures, invalid JSON, authentication errors and redirects are returned without retries.

`Retry-After` accepts integer seconds or an HTTP date; the documented JSON `retry_after` is also honored. The greater server delay or exponential backoff controls the next attempt, and cooldowns apply to the shared client. Delays above five minutes return the API error without an early retry. Context cancellation interrupts waiting and in-flight requests. Independently created clients do not share a limiter; use one client and an appropriate interval for your deployment and shared API allowance.

Unit tests use local `httptest` servers with a placeholder key. They cover the exact response shape, paging and deduplication, local and membership caps, partial results, bounded retries, daily allowance, server cooldowns, cancellation, concurrency, malformed responses and credential-safe redirect rejection.
