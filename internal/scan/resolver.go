package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// DoHResolver uses an HTTPS JSON DNS endpoint instead of synthetic local DNS.
func DoHResolver(endpoint string, timeout time.Duration) (func(context.Context, string) ([]netip.Addr, error), error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("DoH endpoint must be an HTTPS URL without credentials or fragment")
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, hostname string) ([]netip.Addr, error) {
		var addresses []netip.Addr
		seen := map[netip.Addr]bool{}
		for _, kind := range []string{"A", "AAAA"} {
			queryURL := *u
			q := queryURL.Query()
			q.Set("name", hostname)
			q.Set("type", kind)
			queryURL.RawQuery = q.Encode()
			req, e := http.NewRequestWithContext(ctx, "GET", queryURL.String(), nil)
			if e != nil {
				return nil, e
			}
			req.Header.Set("Accept", "application/dns-json")
			response, e := client.Do(req)
			if e != nil {
				return nil, e
			}
			b, e := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			response.Body.Close()
			if e != nil {
				return nil, e
			}
			if response.StatusCode != 200 {
				return nil, fmt.Errorf("DoH returned HTTP %d", response.StatusCode)
			}
			var answer struct {
				Status int `json:"Status"`
				Answer []struct {
					Type int    `json:"type"`
					Data string `json:"data"`
				} `json:"Answer"`
			}
			if e = json.Unmarshal(b, &answer); e != nil {
				return nil, fmt.Errorf("invalid DoH response: %w", e)
			}
			if answer.Status != 0 {
				return nil, fmt.Errorf("DoH returned DNS status %d", answer.Status)
			}
			for _, rr := range answer.Answer {
				if rr.Type != 1 && rr.Type != 28 {
					continue
				}
				ip, e := netip.ParseAddr(rr.Data)
				if e != nil {
					return nil, fmt.Errorf("invalid address in DoH response")
				}
				ip = ip.Unmap()
				if !seen[ip] {
					seen[ip] = true
					addresses = append(addresses, ip)
				}
			}
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("DoH returned no A/AAAA records")
		}
		return addresses, nil
	}, nil
}
