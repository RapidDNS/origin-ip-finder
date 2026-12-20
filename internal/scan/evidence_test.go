package scan

import (
	"context"
	"testing"

	"github.com/RapidDNS/origin-ip-finder/internal/probe"
)

func TestHeaderProxyPreventsFalseOriginAndShowsDifferences(t *testing.T) {
	s := newFixtureScanner(t, historyRecords("8.0.0.4"))
	s.Fetch = func(ctx context.Context, q probe.Request) probe.Response {
		r := fixtureResponse(q, "unique application content", "Application")
		r.Headers = map[string]string{"Server": "cloudflare", "Cf-Ray": "candidate"}
		if q.IPs[0].String() == "8.0.0.1" {
			r.Headers["Cf-Ray"] = "baseline"
		}
		return r
	}
	r := s.Scan(context.Background(), "app.example.com")
	c := r.Candidates[0]
	if c.OriginCandidate || c.Classification != "matched_probable_proxy" || c.Conclusion == "" {
		t.Fatalf("header proxy became origin: %+v", c)
	}
	for _, check := range c.Checks {
		if !check.Matched || check.Comparison == nil || check.Comparison.BodyResult != "exact_match" || len(check.Comparison.HeaderDifferences) != 1 || !check.Comparison.HeaderDifferences[0].Volatile {
			t.Fatalf("lost evidence: %+v", check)
		}
	}
}

func TestComparisonDoesNotTreatConnectionFailureAsMissingHeaders(t *testing.T) {
	a := probe.Response{Status: 200, Headers: map[string]string{"Server": "nginx"}}
	b := probe.Response{Error: "TLS failed", ErrorKind: "tls_verification_failed"}
	c := compare(a, b, MatchReference{Scheme: "https", Sample: 1})
	if c.HeadersAvailable || len(c.HeaderDifferences) != 0 || c.BodyResult != "request_failed" {
		t.Fatalf("misleading comparison: %+v", c)
	}
}
