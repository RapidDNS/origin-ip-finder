package scan

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RapidDNS/origin-ip-finder/internal/evidence"
	"github.com/RapidDNS/origin-ip-finder/internal/netclass"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/rapiddns"
)

type HistorySource interface {
	History(context.Context, string) (rapiddns.History, error)
}

type Options struct {
	Concurrency     int
	MaxIPs          int
	BaselineSamples int
	Path            string
	Probe           probe.Config
}

type HistorySummary struct {
	Records          int    `json:"records"`
	UniqueIPs        int    `json:"unique_ips"`
	TestedIPs        int    `json:"tested_ips"`
	Pages            int    `json:"pages"`
	Complete         bool   `json:"complete"`
	Limited          bool   `json:"limited"`
	TimestampMeaning string `json:"timestamp_meaning"`
	Source           string `json:"source,omitempty"`
}

type Baseline struct {
	Scheme  string           `json:"scheme"`
	Stable  bool             `json:"stable"`
	Samples []probe.Response `json:"samples"`
}

type MatchReference struct {
	Scheme string `json:"scheme"`
	Sample int    `json:"sample"`
}

type Check struct {
	Proxy      evidence.Assessment `json:"proxy"`
	Comparison *Comparison         `json:"comparison,omitempty"`
	Response   probe.Response      `json:"response"`
	Matched    bool                `json:"matched"`
	Matches    []MatchReference    `json:"matches,omitempty"`
}

type Candidate struct {
	Conclusion      string           `json:"conclusion"`
	IP              string           `json:"ip"`
	RecordedDates   []string         `json:"recorded_dates"`
	CurrentAddress  bool             `json:"current_address"`
	Networks        []netclass.Match `json:"networks"`
	Classification  string           `json:"classification"`
	OriginCandidate bool             `json:"origin_candidate"`
	Checks          []Check          `json:"checks"`
	Warnings        []string         `json:"warnings,omitempty"`
}

type Result struct {
	Hostname        string                      `json:"hostname"`
	Path            string                      `json:"path"`
	StartedAt       string                      `json:"started_at"`
	DurationMS      int64                       `json:"duration_ms"`
	CurrentIPs      []string                    `json:"current_ips"`
	CurrentNetworks map[string][]netclass.Match `json:"current_networks"`
	History         HistorySummary              `json:"history"`
	Baselines       []Baseline                  `json:"baselines"`
	Candidates      []Candidate                 `json:"candidates"`
	Warnings        []string                    `json:"warnings,omitempty"`
	Errors          []string                    `json:"errors,omitempty"`
}

type Scanner struct {
	// Observe may be called concurrently by candidate workers.
	Observe  func(Event)
	API      HistorySource
	Networks *netclass.Database
	Options  Options
	// These hooks permit deterministic local integration tests without scanning
	// unrelated public systems or making assumptions about public DNS.
	Resolve func(context.Context, string) ([]netip.Addr, error)
	Fetch   func(context.Context, probe.Request) probe.Response
}

func NormalizeHostname(input string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(input))
	h = strings.TrimSuffix(h, ".")
	if strings.Contains(h, "://") || strings.ContainsAny(h, "/\\:@?#[] \t\r\n") || len(h) > 253 || len(h) == 0 {
		return "", fmt.Errorf("%q is not a hostname; supply a hostname without a scheme, path or port", input)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", fmt.Errorf("%q is an IP address; supply a hostname", input)
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid hostname %q", input)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("invalid hostname %q; use ASCII/punycode for international names", input)
			}
		}
	}
	return h, nil
}

func New(api HistorySource, networks *netclass.Database, opts Options) (*Scanner, error) {
	if api == nil || networks == nil {
		return nil, fmt.Errorf("API client and network database are required")
	}
	if opts.Concurrency < 1 || opts.Concurrency > 128 {
		return nil, fmt.Errorf("concurrency must be between 1 and 128")
	}
	if opts.MaxIPs < 1 || opts.MaxIPs > 10000 {
		return nil, fmt.Errorf("max-ips must be between 1 and 10000")
	}
	if opts.BaselineSamples < 1 || opts.BaselineSamples > 5 {
		return nil, fmt.Errorf("baseline-samples must be between 1 and 5")
	}
	if opts.Path == "" {
		opts.Path = "/"
	}
	u, err := url.ParseRequestURI(opts.Path)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(opts.Path, "/") || strings.HasPrefix(opts.Path, "//") {
		return nil, fmt.Errorf("path must begin with / and cannot include a host or scheme")
	}
	s := &Scanner{API: api, Networks: networks, Options: opts}
	s.Resolve = func(ctx context.Context, h string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	}
	s.Fetch = (probe.Fetcher{Config: opts.Probe}).Fetch
	return s, nil
}

func (s *Scanner) Scan(ctx context.Context, hostname string) (out Result) {
	start := time.Now()
	out = Result{Hostname: hostname, Path: s.Options.Path, StartedAt: start.UTC().Format(time.RFC3339), CurrentNetworks: map[string][]netclass.Match{}, CurrentIPs: []string{}, Baselines: []Baseline{}, Candidates: []Candidate{}}
	defer func() {
		out.DurationMS = time.Since(start).Milliseconds()
		for _, msg := range out.Warnings {
			s.emit(Event{Kind: "warning", Hostname: out.Hostname, Message: msg})
		}
		for _, msg := range out.Errors {
			s.emit(Event{Kind: "error", Hostname: out.Hostname, Message: msg})
		}
		s.emit(Event{Kind: "target_complete", Hostname: out.Hostname, Message: fmt.Sprintf("tested %d of %d historical IPs in %d ms", out.History.TestedIPs, out.History.UniqueIPs, out.DurationMS), History: &out.History})
	}()
	hostname, err := NormalizeHostname(hostname)
	if err != nil {
		out.Errors = append(out.Errors, err.Error())
		return
	}
	out.Hostname = hostname
	s.emit(Event{Kind: "target_start", Hostname: hostname, Message: "Fetching historical DNS records"})
	history, historyErr := s.API.History(ctx, hostname)
	if historyErr != nil {
		out.Errors = append(out.Errors, "history: "+historyErr.Error())
	}
	out.History = HistorySummary{Records: len(history.Records), Pages: history.Pages, Complete: history.Complete, Limited: history.Limited, TimestampMeaning: history.TimestampMeaning, Source: history.Source}
	s.emit(Event{Kind: "history", Hostname: hostname, Message: fmt.Sprintf("%d records, %d pages, complete=%t, limited=%t", len(history.Records), history.Pages, history.Complete, history.Limited), History: &out.History})
	if history.Limited || !history.Complete {
		out.Warnings = append(out.Warnings, "history_incomplete: API plan limits, page limits or request errors may hide additional addresses")
	} else if history.Source == rapiddns.SourceExport {
		out.Warnings = append(out.Warnings, "export_history: addresses come only from the supplied local exports and may be incomplete")
	}
	if len(history.Records) == 0 {
		if history.Source == rapiddns.SourceExport {
			out.Warnings = append(out.Warnings, "no_export_records: the supplied exports contain no accepted A/AAAA records for this hostname")
		}
		return
	}
	resolveTimeout := s.Options.Probe.Timeout
	if resolveTimeout <= 0 {
		resolveTimeout = 15 * time.Second
	}
	dnsCtx, cancel := context.WithTimeout(ctx, resolveTimeout)
	addresses, err := s.Resolve(dnsCtx, hostname)
	cancel()
	if err != nil {
		out.Errors = append(out.Errors, "current DNS: "+err.Error())
		return
	}
	var usable []netip.Addr
	current := map[string]bool{}
	for _, ip := range addresses {
		ip = ip.Unmap()
		if !ip.IsValid() || current[ip.String()] {
			continue
		}
		current[ip.String()] = true
		out.CurrentIPs = append(out.CurrentIPs, ip.String())
		out.CurrentNetworks[ip.String()] = s.Networks.Lookup(ip)
		if s.Options.Probe.AllowPrivate || probe.PublicAddress(ip) {
			usable = append(usable, ip)
		}
	}
	sort.Strings(out.CurrentIPs)
	s.emit(Event{Kind: "current_dns", Hostname: hostname, Message: strings.Join(out.CurrentIPs, ", ")})
	if len(usable) == 0 {
		out.Errors = append(out.Errors, "current DNS has no permitted public address")
		return
	}
	for _, scheme := range []string{"https", "http"} {
		baseline := Baseline{Scheme: scheme, Stable: s.Options.BaselineSamples > 1, Samples: []probe.Response{}}
		for i := 0; i < s.Options.BaselineSamples; i++ {
			r := s.Fetch(ctx, probe.Request{Hostname: hostname, Path: s.Options.Path, Scheme: scheme, IPs: usable})
			// No response bodies are retained in reports or evidence files.
			r.Body = nil
			assessment := evidence.Assess(r, out.CurrentNetworks[r.RemoteIP])
			s.emit(Event{Kind: "baseline", Hostname: hostname, IP: r.RemoteIP, Message: fmt.Sprintf("%s sample %d", scheme, i+1), Response: &r, Proxy: &assessment})
			baseline.Samples = append(baseline.Samples, r)
			if !r.Comparable() || (i > 0 && !probe.ExactMatch(baseline.Samples[0], r)) {
				baseline.Stable = false
			}
			if ctx.Err() != nil {
				break
			}
		}
		out.Baselines = append(out.Baselines, baseline)
		s.emit(Event{Kind: "baseline_complete", Hostname: hostname, Message: fmt.Sprintf("%s stable=%t", scheme, baseline.Stable)})
		if !baseline.Stable {
			out.Warnings = append(out.Warnings, scheme+"_baseline_not_stable: responses changed, failed, were truncated, or stability was not sampled")
		}
	}
	comparable := false
	for _, b := range out.Baselines {
		for _, r := range b.Samples {
			comparable = comparable || r.Comparable()
		}
	}
	if !comparable {
		out.Errors = append(out.Errors, "no complete successful current response is available for comparison")
		return
	}
	index := map[string]int{}
	var candidates []Candidate
	for _, record := range history.Records {
		ip, e := netip.ParseAddr(record.IP)
		if e != nil {
			out.Warnings = append(out.Warnings, "invalid_history_ip: "+record.IP)
			continue
		}
		ip = ip.Unmap()
		key := ip.String()
		i, exists := index[key]
		if !exists {
			i = len(candidates)
			index[key] = i
			candidates = append(candidates, Candidate{IP: key, CurrentAddress: current[key], RecordedDates: []string{}, Networks: s.Networks.Lookup(ip), Checks: []Check{}, Classification: "not_tested"})
		}
		if record.RecordedDate != "" && !contains(candidates[i].RecordedDates, record.RecordedDate) {
			candidates[i].RecordedDates = append(candidates[i].RecordedDates, record.RecordedDate)
		}
	}
	out.History.UniqueIPs = len(candidates)
	if len(candidates) > s.Options.MaxIPs {
		candidates = candidates[:s.Options.MaxIPs]
		out.Warnings = append(out.Warnings, "candidate_limit: only the first max-ips unique historical addresses were tested")
	}
	out.Candidates = candidates
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := s.Options.Concurrency
	if workers > len(candidates) {
		workers = len(candidates)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out.Candidates[i] = s.check(ctx, hostname, candidates[i], out.Baselines)
			}
		}()
	}
	for i := range candidates {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for _, candidate := range out.Candidates {
		if len(candidate.Checks) > 0 {
			out.History.TestedIPs++
		}
	}
	if ctx.Err() != nil {
		out.Errors = append(out.Errors, ctx.Err().Error())
	}
	return
}

func (s *Scanner) check(ctx context.Context, hostname string, c Candidate, baselines []Baseline) Candidate {
	ip := netip.MustParseAddr(c.IP)
	if !s.Options.Probe.AllowPrivate && !probe.PublicAddress(ip) {
		c.Classification = "skipped_non_public"
		c.Conclusion = "Skipped a private or special-purpose address."
		s.emit(Event{Kind: "candidate", Hostname: hostname, IP: c.IP, Candidate: &c})
		return c
	}
	knownProxy, proxyEgress, cloud := false, false, false
	for _, n := range c.Networks {
		knownProxy = knownProxy || n.IsEdgeProxy()
		proxyEgress = proxyEgress || ((n.Category == "cdn" || n.Category == "waf") && n.Scope == "origin-egress")
		cloud = cloud || n.Category == "cloud"
	}
	matched, generic, stableMatch, headerProxy, headerHint := false, false, false, false, false
	for _, scheme := range []string{"http", "https"} {
		if ctx.Err() != nil {
			break
		}
		r := s.Fetch(ctx, probe.Request{Hostname: hostname, Path: s.Options.Path, Scheme: scheme, IPs: []netip.Addr{ip}})
		r.Body = nil
		check := Check{Response: r}
		check.Proxy = evidence.Assess(r, c.Networks)
		headerProxy = headerProxy || check.Proxy.State == "probable_proxy"
		headerHint = headerHint || check.Proxy.State == "proxy_hint"
		for _, b := range baselines {
			if b.Scheme == scheme && len(b.Samples) > 0 {
				check.Comparison = compare(b.Samples[0], r, MatchReference{Scheme: b.Scheme, Sample: 1})
				break
			}
		}
		for _, b := range baselines {
			for i, reference := range b.Samples {
				if probe.ExactMatch(reference, r) {
					check.Matched = true
					check.Matches = append(check.Matches, MatchReference{Scheme: b.Scheme, Sample: i + 1})
					stableMatch = stableMatch || b.Stable
					generic = generic || genericTitle(reference.Title)
				}
			}
		}
		matched = matched || check.Matched
		c.Checks = append(c.Checks, check)
		s.emit(Event{Kind: "probe", Hostname: hostname, IP: c.IP, Check: &check})
	}
	switch {
	case !matched:
		c.Classification = "no_content_match"
	case knownProxy:
		c.Classification = "matched_known_proxy"
	case proxyEgress:
		c.Classification = "matched_proxy_egress_range"
		c.Warnings = append(c.Warnings, "published proxy egress range; its use as a visitor-facing edge is not established")
	case headerProxy:
		c.Classification = "matched_probable_proxy"
	case headerHint:
		c.Classification = "matched_proxy_hint"
	case c.CurrentAddress:
		c.Classification = "matched_current_address"
	case generic:
		c.Classification = "matched_generic_page"
	case !stableMatch:
		c.Classification = "matched_unstable_baseline"
	case cloud:
		c.Classification = "matched_cloud_host"
		c.OriginCandidate = true
	default:
		c.Classification = "matched_unclassified_ip"
		c.OriginCandidate = true
	}
	if matched && !knownProxy {
		c.Warnings = append(c.Warnings, "a content match does not prove server ownership or absence of a proxy")
	}
	if len(c.Networks) == 0 {
		c.Warnings = append(c.Warnings, "no published prefix matched; CDN/WAF coverage is incomplete")
	}
	if generic {
		c.Warnings = append(c.Warnings, "generic default or challenge page; not enough evidence to identify an origin")
	}
	c.Conclusion = conclusion(c)
	s.emit(Event{Kind: "candidate", Hostname: hostname, IP: c.IP, Candidate: &c})
	return c
}

func contains(values []string, needle string) bool {
	for _, v := range values {
		if v == needle {
			return true
		}
	}
	return false
}

func genericTitle(title string) bool {
	title = strings.ToLower(strings.TrimSpace(title))
	for _, marker := range []string{"welcome to nginx", "apache2 ubuntu default page", "iis windows server", "just a moment", "attention required! | cloudflare", "default web site page"} {
		if strings.Contains(title, marker) {
			return true
		}
	}
	for _, marker := range []string{"access denied", "403 forbidden", "404 not found", "forbidden", "not found", "service unavailable", "bad gateway"} {
		if title == marker || strings.HasPrefix(title, marker+" -") || strings.HasPrefix(title, marker+" |") {
			return true
		}
	}
	return false
}
