package scan

import (
	"time"

	"github.com/RapidDNS/origin-ip-finder/internal/evidence"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
)

type Comparison struct {
	Reference         MatchReference              `json:"reference"`
	BodyResult        string                      `json:"body_result"`
	BaselineStatus    int                         `json:"baseline_status"`
	BaselineBytes     int64                       `json:"baseline_bytes"`
	BaselineSHA256    string                      `json:"baseline_sha256,omitempty"`
	HeadersAvailable  bool                        `json:"headers_available"`
	HeaderDifferences []evidence.HeaderDifference `json:"header_differences,omitempty"`
}

func compare(a, b probe.Response, ref MatchReference) *Comparison {
	c := &Comparison{Reference: ref, BaselineStatus: a.Status, BaselineBytes: a.Bytes, BaselineSHA256: a.SHA256, HeadersAvailable: a.Status != 0 && b.Status != 0}
	if c.HeadersAvailable {
		c.HeaderDifferences = evidence.Differences(a.Headers, b.Headers)
	}
	switch {
	case a.Error != "" || b.Error != "":
		c.BodyResult = "request_failed"
	case a.Truncated || b.Truncated:
		c.BodyResult = "body_truncated"
	case !a.Comparable() || !b.Comparable():
		c.BodyResult = "response_not_comparable"
	case a.Status != b.Status:
		c.BodyResult = "status_differs"
	case a.Bytes != b.Bytes:
		c.BodyResult = "body_length_differs"
	case a.SHA256 != b.SHA256:
		c.BodyResult = "body_hash_differs"
	case a.ContentType != b.ContentType:
		c.BodyResult = "content_type_differs"
	case !probe.ExactMatch(a, b):
		c.BodyResult = "final_path_differs"
	default:
		c.BodyResult = "exact_match"
	}
	return c
}

type Event struct {
	Settings  map[string]string    `json:"settings,omitempty"`
	Time      string               `json:"time"`
	Kind      string               `json:"kind"`
	Hostname  string               `json:"hostname,omitempty"`
	IP        string               `json:"ip,omitempty"`
	Message   string               `json:"message,omitempty"`
	History   *HistorySummary      `json:"history,omitempty"`
	Response  *probe.Response      `json:"response,omitempty"`
	Proxy     *evidence.Assessment `json:"proxy,omitempty"`
	Check     *Check               `json:"check,omitempty"`
	Candidate *Candidate           `json:"candidate,omitempty"`
}

func (s *Scanner) emit(e Event) {
	if s.Observe != nil {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
		s.Observe(e)
	}
}

func conclusion(c Candidate) string {
	switch c.Classification {
	case "matched_known_proxy":
		return "The response matches current content, but the address is in a published edge range."
	case "matched_proxy_egress_range":
		return "Content matches a published proxy egress address; its role as an origin is not established."
	case "matched_probable_proxy":
		return "Content matches, but provider header combinations suggest a proxy."
	case "matched_proxy_hint":
		return "Content matches, but provider header clues require verification before treating this as an origin candidate."
	case "matched_current_address":
		return "Content matches an address already present in current DNS; this is not a newly discovered endpoint."
	case "matched_generic_page":
		return "Only a generic page matched; it cannot identify the application origin."
	case "matched_unstable_baseline":
		return "A response matched, but the current baseline was not stable enough to select an origin candidate."
	case "matched_cloud_host", "matched_unclassified_ip":
		return "Origin candidate: complete content matches a stable baseline, with no identified proxy evidence. This is not proof of origin ownership."
	default:
		return "No eligible exact content match was observed; a failed request or changing page does not rule out an origin."
	}
}
