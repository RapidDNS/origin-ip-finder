package evidence

import (
	"net/http"
	"testing"

	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
)

func headers(values map[string]string) map[string]string {
	h := http.Header{}
	for k, v := range values {
		h.Set(k, v)
	}
	return probe.SelectedHeaders(h)
}

func TestProviderEvidenceNeedsCorroboration(t *testing.T) {
	edge := []netclass.Match{{Provider: "Cloudflare", Category: "cdn", Scope: "edge"}}
	for _, tc := range []struct {
		name     string
		h        map[string]string
		networks []netclass.Match
		want     string
	}{
		{"generic cache", map[string]string{"Server": "nginx", "Via": "1.1 varnish", "X-Cache": "HIT"}, nil, "unknown"},
		{"single marker", map[string]string{"Cf-Ray": "abc-LHR"}, nil, "proxy_hint"},
		{"combined headers", map[string]string{"Cf-Ray": "abc-LHR", "Server": "cloudflare"}, nil, "probable_proxy"},
		{"independent agreement", map[string]string{"Cf-Ray": "abc-LHR"}, edge, "corroborated_proxy"},
		{"network alone", nil, edge, "known_proxy_network"},
		{"different provider", map[string]string{"X-Azure-Ref": "abc"}, edge, "known_proxy_network"},
		{"cloud alone", nil, []netclass.Match{{Provider: "AWS", Category: "cloud", Scope: "cloud"}}, "unknown"},
		{"egress alone", nil, []netclass.Match{{Provider: "Fastly", Category: "cdn", Scope: "origin-egress"}}, "unknown"},
		{"Alibaba pair", map[string]string{"X-Swift-Savetime": "Mon, 21 Dec 2026 00:00:00 GMT", "X-Swift-Cachetime": "60"}, nil, "probable_proxy"},
		{"CloudFront pair", map[string]string{"X-Amz-Cf-Id": "fixture", "X-Amz-Cf-Pop": "LHR50"}, nil, "probable_proxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Assess(probe.Response{Headers: headers(tc.h)}, tc.networks)
			if a.State != tc.want {
				t.Fatalf("got %+v", a)
			}
		})
	}
	redirect := Assess(probe.Response{Redirects: []probe.Hop{{Headers: headers(map[string]string{"Cf-Ray": "abc", "Server": "cloudflare"})}}}, nil)
	if redirect.State != "probable_proxy" || redirect.Signals[0].Hop != "redirect:1" {
		t.Fatalf("redirect evidence lost: %+v", redirect)
	}
}

func TestHeaderDifferencesSeparateVolatileAndMissing(t *testing.T) {
	d := Differences(headers(map[string]string{"Cf-Ray": "a", "Server": "cloudflare", "ETag": "same"}), headers(map[string]string{"Cf-Ray": "b", "Server": "nginx", "ETag": "same", "Age": "0"}))
	if len(d) != 3 {
		t.Fatalf("unexpected differences: %+v", d)
	}
	if d[0].Name != "Age" || d[0].BaselinePresent || !d[0].CandidatePresent || !d[0].Volatile {
		t.Fatalf("missing field: %+v", d[0])
	}
	if d[1].Name != "Cf-Ray" || !d[1].Volatile || d[2].Name != "Server" || d[2].Volatile {
		t.Fatalf("volatile markers: %+v", d)
	}
}
