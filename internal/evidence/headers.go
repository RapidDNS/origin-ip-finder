// Package evidence interprets diagnostic headers without treating fingerprints
// or a missing fingerprint as proof of a server's identity.
package evidence

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
)

type Signal struct {
	Provider    string   `json:"provider"`
	Strength    string   `json:"strength"`
	Observation string   `json:"observation"`
	Hop         string   `json:"hop"`
	Headers     []string `json:"headers"`
	SourceURL   string   `json:"source_url"`
}

type Assessment struct {
	State      string   `json:"state"`
	Confidence string   `json:"confidence"`
	Conclusion string   `json:"conclusion"`
	Signals    []Signal `json:"signals,omitempty"`
}

// Assess keeps network attribution separate from content identity. Header
// combinations can suggest a proxy even when an address is absent from CIDRs.
func Assess(r probe.Response, networks []netclass.Match) Assessment {
	a := Assessment{State: "unknown", Confidence: "unknown", Conclusion: "No conclusive proxy evidence; missing headers or CIDRs do not establish an origin."}
	a.Signals = fingerprints(r.Headers, "final")
	for i, hop := range r.Redirects {
		a.Signals = append(a.Signals, fingerprints(hop.Headers, "redirect:"+strconv.Itoa(i+1))...)
	}
	known, corroborated := false, false
	for _, n := range networks {
		if !n.IsEdgeProxy() {
			continue
		}
		known = true
		for _, signal := range a.Signals {
			if signal.Provider == n.Provider {
				corroborated = true
			}
		}
	}
	switch {
	case corroborated:
		a.State, a.Confidence = "corroborated_proxy", "high"
		a.Conclusion = "A published edge range and matching provider headers support a proxy endpoint; WAF enforcement is not established."
	case known:
		a.State, a.Confidence = "known_proxy_network", "high"
		a.Conclusion = "The address belongs to a published CDN/WAF edge range; response headers do not corroborate the same provider."
	default:
		for _, signal := range a.Signals {
			if signal.Strength == "combined" {
				a.State, a.Confidence = "probable_proxy", "medium"
				a.Conclusion = "A provider header combination suggests a proxy; headers can be copied or forwarded, so this is not confirmation."
				break
			}
			if a.State == "unknown" {
				a.State, a.Confidence = "proxy_hint", "low"
				a.Conclusion = "A provider-specific header is a proxy clue that needs independent verification."
			}
		}
	}
	return a
}

func fingerprints(h map[string]string, hop string) []Signal {
	var out []Signal
	get := func(name string) string { return h[http.CanonicalHeaderKey(name)] }
	add := func(provider, source string, names []string, combined bool) {
		var found []string
		for _, name := range names {
			if get(name) != "" {
				found = append(found, http.CanonicalHeaderKey(name))
			}
		}
		if len(found) == 0 {
			return
		}
		strength := "hint"
		if combined {
			strength = "combined"
		}
		out = append(out, Signal{Provider: provider, Strength: strength, Observation: strings.Join(found, " + "), Hop: hop, Headers: found, SourceURL: source})
	}
	cfNames := []string{"Cf-Ray", "Cf-Cache-Status", "Cf-Mitigated"}
	if get("Cf-Ray") != "" && strings.EqualFold(get("Server"), "cloudflare") {
		cfNames = append(cfNames, "Server")
	}
	add("Cloudflare", "https://developers.cloudflare.com/fundamentals/reference/http-headers/", cfNames, get("Cf-Ray") != "" && (strings.EqualFold(get("Server"), "cloudflare") || get("Cf-Cache-Status") != "" || get("Cf-Mitigated") == "challenge"))
	add("CloudFront", "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-tutorial.html", []string{"X-Amz-Cf-Id", "X-Amz-Cf-Pop"}, get("X-Amz-Cf-Id") != "" && get("X-Amz-Cf-Pop") != "")
	// X-Cache and X-Served-By are shared conventions, so even their combination
	// remains a hint. Do not turn generic cache headers into a vendor verdict.
	if strings.HasPrefix(get("X-Served-By"), "cache-") && get("X-Cache") != "" {
		add("Fastly", "https://www.fastly.com/documentation/guides/concepts/shielding/", []string{"X-Served-By", "X-Cache"}, false)
	}
	add("Azure Front Door", "https://learn.microsoft.com/azure/frontdoor/front-door-http-headers-protocol", []string{"X-Azure-Ref"}, false)
	add("Alibaba Cloud CDN", "https://www.alibabacloud.com/help/en/cdn/support/is-my-cdn-in-effect", []string{"X-Swift-Savetime", "X-Swift-Cachetime", "Ali-Swift-Global-Savetime", "Eagleid"}, get("X-Swift-Savetime") != "" && get("X-Swift-Cachetime") != "")
	tencentNames := []string{"X-Nws-Log-Uuid"}
	if get("X-Nws-Log-Uuid") != "" {
		tencentNames = append(tencentNames, "X-Cache-Lookup")
		if strings.HasPrefix(strings.ToLower(get("Server")), "nws_") {
			tencentNames = append(tencentNames, "Server")
		}
	}
	add("Tencent Cloud CDN", "https://staticintl.cloudcachetci.com/doc/pdf/product/pdf/228_15417_zh.pdf", tencentNames, get("X-Nws-Log-Uuid") != "" && strings.HasPrefix(strings.ToLower(get("Server")), "nws_"))
	add("Huawei Cloud CDN", "https://support.huaweicloud.com/intl/en-us/cdn_faq/cdn-faq-pdf.pdf", []string{"X-Hcs-Proxy-Type"}, false)
	add("Volcengine CDN", "https://docs.volcengine.com/docs/information-delivery-network/http-response-header-settings?lang=en", []string{"X-Bdcdn-Cache-Status"}, false)
	return out
}

type HeaderDifference struct {
	Name             string `json:"name"`
	Baseline         string `json:"baseline"`
	Candidate        string `json:"candidate"`
	BaselinePresent  bool   `json:"baseline_present"`
	CandidatePresent bool   `json:"candidate_present"`
	Volatile         bool   `json:"volatile"`
}

// Differences includes missing fields and labels request/cache metadata that
// naturally changes. None of these differences participates in body matching.
func Differences(a, b map[string]string) []HeaderDifference {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []HeaderDifference
	for _, k := range names {
		av, ap := a[k]
		bv, bp := b[k]
		if av == bv && ap == bp {
			continue
		}
		volatile := false
		switch strings.ToLower(k) {
		case "cf-ray", "x-amz-cf-id", "x-azure-ref", "x-nws-log-uuid", "eagleid", "age", "x-cache", "x-cache-hits", "cf-cache-status", "x-timer", "x-swift-savetime", "ali-swift-global-savetime", "x-cache-lookup", "x-hcs-proxy-type", "x-bdcdn-cache-status":
			volatile = true
		}
		out = append(out, HeaderDifference{Name: k, Baseline: av, Candidate: bv, BaselinePresent: ap, CandidatePresent: bp, Volatile: volatile})
	}
	return out
}
