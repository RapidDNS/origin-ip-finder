// Package netclass classifies addresses using explicitly sourced CIDR evidence.
// A miss means unknown, never "not a CDN" or "confirmed origin".
package netclass

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/RapidDNS/origin-ip-finder/data"
)

const (
	CategoryCDN        = "cdn"
	CategoryWAF        = "waf"
	CategoryCloud      = "cloud"
	CategoryUnknown    = "unknown"
	ScopeEdge          = "edge"
	ScopeOriginEgress  = "origin-egress"
	ScopeEdgeAndOrigin = "edge-and-origin"
	ScopeCloud         = "cloud"
	maxDatabaseBytes   = 16 << 20
	maxPrefixes        = 250000
)

// Match preserves the provenance and direction of a network match. An egress
// range is not proof that a DNS answer is a CDN edge, even if Category is cdn.
type Match struct {
	Provider   string `json:"provider"`
	Category   string `json:"category"`
	CIDR       string `json:"cidr"`
	SourceURL  string `json:"source_url"`
	VerifiedAt string `json:"verified_at"`
	Scope      string `json:"scope"`
}

// IsEdgeProxy reports whether this evidence specifically describes proxy
// addresses serving visitors. It does not verify a domain's configuration.
func (m Match) IsEdgeProxy() bool {
	return (m.Category == CategoryCDN || m.Category == CategoryWAF) &&
		(m.Scope == ScopeEdge || m.Scope == ScopeEdgeAndOrigin)
}

type Coverage struct {
	Provider  string `json:"provider"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	SourceURL string `json:"source_url"`
}

type Metadata struct {
	SchemaVersion int        `json:"schema_version"`
	Version       string     `json:"version"`
	VerifiedAt    string     `json:"verified_at"`
	Providers     int        `json:"providers"`
	Prefixes      int        `json:"prefixes"`
	Coverage      []Coverage `json:"coverage"`
}

// Network groups prefixes with identical source and classification semantics.
type Network struct {
	Provider   string   `json:"provider"`
	Category   string   `json:"category"`
	SourceURL  string   `json:"source_url"`
	VerifiedAt string   `json:"verified_at"`
	Scope      string   `json:"scope"`
	CIDRs      []string `json:"cidrs"`
}

type Document struct {
	SchemaVersion int        `json:"schema_version"`
	Version       string     `json:"version"`
	VerifiedAt    string     `json:"verified_at"`
	Coverage      []Coverage `json:"coverage"`
	Networks      []Network  `json:"networks"`
}

// Database is immutable after loading and safe for concurrent lookups.
type Database struct {
	metadata Metadata
	byPrefix map[netip.Prefix][]Match
}

// Load loads a local JSON database. The empty path selects the embedded snapshot.
// It performs no network access. A custom file replaces, rather than merges with,
// the snapshot, so every reported result has an unambiguous provenance.
func Load(path string) (*Database, error) {
	if path == "" {
		return Parse(data.DefaultJSON)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open network database: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDatabaseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read network database: %w", err)
	}
	return Parse(b)
}

// Parse validates the entire document before making any entries available.
func Parse(b []byte) (*Database, error) {
	if len(b) > maxDatabaseBytes {
		return nil, errors.New("network database exceeds 16 MiB")
	}
	if err := uniqueKeys(b); err != nil {
		return nil, fmt.Errorf("network database JSON: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var doc Document
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("network database schema: %w", err)
	}
	if doc.SchemaVersion != 1 {
		return nil, errors.New("network database schema_version must be 1")
	}
	if strings.TrimSpace(doc.Version) == "" {
		return nil, errors.New("network database version is required")
	}
	if !validDate(doc.VerifiedAt) {
		return nil, errors.New("network database verified_at must be YYYY-MM-DD")
	}
	if len(doc.Networks) == 0 {
		return nil, errors.New("network database networks must not be empty")
	}
	db := &Database{byPrefix: make(map[netip.Prefix][]Match)}
	db.metadata = Metadata{SchemaVersion: doc.SchemaVersion, Version: doc.Version, VerifiedAt: doc.VerifiedAt, Coverage: doc.Coverage}
	coverage := make(map[string]string)
	for i, c := range doc.Coverage {
		if strings.TrimSpace(c.Provider) == "" || strings.TrimSpace(c.Detail) == "" || !validURL(c.SourceURL) {
			return nil, fmt.Errorf("coverage[%d]: provider, detail and HTTPS source_url are required", i)
		}
		if c.Status != "verified" && c.Status != "partial" && c.Status != "gap" {
			return nil, fmt.Errorf("coverage[%d]: unknown status %q", i, c.Status)
		}
		if _, ok := coverage[c.Provider]; ok {
			return nil, fmt.Errorf("duplicate coverage for %q", c.Provider)
		}
		coverage[c.Provider] = c.Status
	}
	seen := make(map[string]struct{})
	providers := make(map[string]struct{})
	for i, n := range doc.Networks {
		if strings.TrimSpace(n.Provider) == "" || !validURL(n.SourceURL) || !validDate(n.VerifiedAt) {
			return nil, fmt.Errorf("networks[%d]: provider, HTTPS source_url and YYYY-MM-DD verified_at are required", i)
		}
		if n.VerifiedAt > doc.VerifiedAt {
			return nil, fmt.Errorf("networks[%d]: verified_at is later than document date", i)
		}
		switch n.Category {
		case CategoryCDN, CategoryWAF:
			if n.Scope != ScopeEdge && n.Scope != ScopeOriginEgress && n.Scope != ScopeEdgeAndOrigin {
				return nil, fmt.Errorf("networks[%d]: invalid proxy scope %q", i, n.Scope)
			}
		case CategoryCloud:
			if n.Scope != ScopeCloud {
				return nil, fmt.Errorf("networks[%d]: cloud category requires cloud scope", i)
			}
		default:
			return nil, fmt.Errorf("networks[%d]: unknown category %q", i, n.Category)
		}
		if len(n.CIDRs) == 0 {
			return nil, fmt.Errorf("networks[%d]: cidrs must not be empty", i)
		}
		if status, ok := coverage[n.Provider]; !ok || status == "gap" {
			return nil, fmt.Errorf("networks[%d]: provider needs verified or partial coverage entry", i)
		}
		providers[n.Provider] = struct{}{}
		for _, cidr := range n.CIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || p.Addr().Is4In6() {
				return nil, fmt.Errorf("networks[%d]: invalid CIDR %q", i, cidr)
			}
			if p != p.Masked() || p.String() != cidr {
				return nil, fmt.Errorf("networks[%d]: CIDR must be canonical: %q", i, cidr)
			}
			key := n.Provider + "\x00" + n.Category + "\x00" + n.Scope + "\x00" + cidr
			if _, ok := seen[key]; ok {
				return nil, fmt.Errorf("duplicate network %s %s %s %s", n.Provider, n.Category, n.Scope, cidr)
			}
			seen[key] = struct{}{}
			db.metadata.Prefixes++
			if db.metadata.Prefixes > maxPrefixes {
				return nil, errors.New("network database exceeds 250000 prefixes")
			}
			db.byPrefix[p] = append(db.byPrefix[p], Match{Provider: n.Provider, Category: n.Category, CIDR: cidr, SourceURL: n.SourceURL, VerifiedAt: n.VerifiedAt, Scope: n.Scope})
		}
	}
	for provider, status := range coverage {
		if _, ok := providers[provider]; !ok && status != "gap" {
			return nil, fmt.Errorf("coverage for %q claims data but has no networks", provider)
		}
	}
	db.metadata.Providers = len(providers)
	return db, nil
}

// Lookup returns every matching network, longest prefix first. Returned slices
// are independent of the database. No match is represented by an empty slice.
func (db *Database) Lookup(addr netip.Addr) []Match {
	if db == nil || !addr.IsValid() || addr.Zone() != "" {
		return nil
	}
	addr = addr.Unmap()
	var matches []Match
	for bits := addr.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(addr, bits).Masked()
		matches = append(matches, db.byPrefix[p]...)
	}
	return matches
}

func (db *Database) Metadata() Metadata {
	if db == nil {
		return Metadata{}
	}
	m := db.metadata
	m.Coverage = append([]Coverage(nil), m.Coverage...)
	return m
}

func validDate(s string) bool { _, err := time.Parse("2006-01-02", s); return err == nil }

func validURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// encoding/json accepts duplicate keys by default; reject them to prevent a
// database from meaning different things to a reviewer and to the application.
func uniqueKeys(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return errors.New("JSON nesting too deep")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := make(map[string]bool)
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := key.(string)
				if !ok {
					return errors.New("object key is not a string")
				}
				if keys[s] {
					return fmt.Errorf("duplicate JSON key %q", s)
				}
				keys[s] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
		default:
			return errors.New("unexpected closing delimiter")
		}
		_, err = d.Token()
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("unexpected trailing JSON value")
	}
	return nil
}
