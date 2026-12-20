package netclass

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() Document {
	return Document{SchemaVersion: 1, Version: "test.1", VerifiedAt: "2026-12-20",
		Coverage: []Coverage{{Provider: "Example", Status: "partial", Detail: "Test fixture", SourceURL: "https://example.com/feed"}},
		Networks: []Network{{Provider: "Example", Category: CategoryCDN, Scope: ScopeEdge, SourceURL: "https://example.com/feed", VerifiedAt: "2026-12-20", CIDRs: []string{"192.0.2.0/24", "2001:db8::/32"}}}}
}

func encode(t *testing.T, d Document) []byte {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestScopeAndOverlaps(t *testing.T) {
	doc := fixture()
	n := doc.Networks[0]
	n.Category, n.Scope, n.CIDRs = CategoryCloud, ScopeCloud, []string{"192.0.2.128/25"}
	doc.Networks = append(doc.Networks, n)
	db, err := Parse(encode(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	matches := db.Lookup(netip.MustParseAddr("192.0.2.130"))
	if len(matches) != 2 || matches[0].Category != CategoryCloud || !matches[1].IsEdgeProxy() || matches[0].IsEdgeProxy() {
		t.Fatalf("unexpected matches: %+v", matches)
	}
	matches[0].Provider = "mutated"
	if db.Lookup(netip.MustParseAddr("192.0.2.130"))[0].Provider != "Example" {
		t.Fatal("lookup exposed mutable storage")
	}
	for _, s := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"} {
		if len(db.Lookup(netip.MustParseAddr(s))) != 1 {
			t.Fatalf("missing %s", s)
		}
	}
	for _, s := range []string{"192.0.3.1", "2001:db9::1", "2001:db8::1%eth0"} {
		if len(db.Lookup(netip.MustParseAddr(s))) != 0 {
			t.Fatalf("unknown address matched %s", s)
		}
	}
	if len(db.Lookup(netip.Addr{})) != 0 {
		t.Fatal("invalid address matched")
	}
	for _, scope := range []string{ScopeOriginEgress, ScopeCloud, "", "typo"} {
		if (Match{Category: CategoryCDN, Scope: scope}).IsEdgeProxy() {
			t.Fatalf("scope %q is not edge evidence", scope)
		}
	}
	m := db.Metadata()
	m.Coverage[0].Detail = "mutated"
	if db.Metadata().Coverage[0].Detail == "mutated" {
		t.Fatal("metadata exposed mutable storage")
	}
}

func TestValidation(t *testing.T) {
	cases := map[string]func(*Document){
		"schema":             func(d *Document) { d.SchemaVersion = 2 },
		"empty version":      func(d *Document) { d.Version = " " },
		"bad date":           func(d *Document) { d.VerifiedAt = "2026-02-30" },
		"bad source":         func(d *Document) { d.Networks[0].SourceURL = "http://example.com/feed" },
		"credential source":  func(d *Document) { d.Networks[0].SourceURL = "https://user:secret@example.com/feed" },
		"bad category":       func(d *Document) { d.Networks[0].Category = "hosting" },
		"unknown category":   func(d *Document) { d.Networks[0].Category = CategoryUnknown },
		"bad scope":          func(d *Document) { d.Networks[0].Scope = "all" },
		"cloud edge":         func(d *Document) { d.Networks[0].Category = CategoryCloud },
		"invalid CIDR":       func(d *Document) { d.Networks[0].CIDRs = []string{"999.2.3.0/24"} },
		"CIDR host bits":     func(d *Document) { d.Networks[0].CIDRs = []string{"192.0.2.1/24"} },
		"mapped CIDR":        func(d *Document) { d.Networks[0].CIDRs = []string{"::ffff:192.0.2.0/120"} },
		"noncanonical CIDR":  func(d *Document) { d.Networks[0].CIDRs = []string{"2001:0db8::/32"} },
		"duplicate CIDR":     func(d *Document) { d.Networks[0].CIDRs = append(d.Networks[0].CIDRs, "192.0.2.0/24") },
		"duplicate record":   func(d *Document) { d.Networks = append(d.Networks, d.Networks[0]) },
		"empty networks":     func(d *Document) { d.Networks = nil },
		"empty prefixes":     func(d *Document) { d.Networks[0].CIDRs = nil },
		"missing coverage":   func(d *Document) { d.Coverage = nil },
		"duplicate coverage": func(d *Document) { d.Coverage = append(d.Coverage, d.Coverage[0]) },
		"gap with ranges":    func(d *Document) { d.Coverage[0].Status = "gap" },
		"future entry":       func(d *Document) { d.Networks[0].VerifiedAt = "2026-12-21" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := fixture()
			mutate(&d)
			if db, err := Parse(encode(t, d)); err == nil || db != nil {
				t.Fatalf("invalid database accepted: %+v %v", db, err)
			}
		})
	}
	base := string(encode(t, fixture()))
	for _, bad := range []string{base + " {}", strings.Replace(base, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), strings.Replace(base, `"schema_version":1`, `"unexpected":true,"schema_version":1`, 1), "null", "{}", "[]", "{"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("invalid JSON/schema accepted: %s", bad)
		}
	}
}

func TestEmbeddedAndFile(t *testing.T) {
	db, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if m := db.Metadata(); m.Providers < 10 || m.Prefixes < 1000 {
		t.Fatalf("unexpected snapshot metadata: %+v", m)
	}
	tests := []struct{ addr, provider, scope string }{
		{"104.16.0.1", "Cloudflare", ScopeEdgeAndOrigin},
		{"2606:4700::1", "Cloudflare", ScopeEdgeAndOrigin},
		{"151.101.1.69", "Fastly", ScopeOriginEgress},
		{"192.88.134.1", "Sucuri", ScopeOriginEgress},
		{"45.60.0.1", "Imperva", ScopeOriginEgress},
	}
	for _, tc := range tests {
		found := false
		for _, m := range db.Lookup(netip.MustParseAddr(tc.addr)) {
			if m.Provider == tc.provider && m.Scope == tc.scope {
				found = true
			}
		}
		if !found {
			t.Errorf("%s missing %s %s", tc.addr, tc.provider, tc.scope)
		}
	}
	if len(db.Lookup(netip.MustParseAddr("192.0.2.123"))) != 0 {
		t.Fatal("documentation address must be unknown")
	}
	p := filepath.Join(t.TempDir(), "providers.json")
	if err := os.WriteFile(p, encode(t, fixture()), 0600); err != nil {
		t.Fatal(err)
	}
	custom, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if custom.Metadata().Version != "test.1" || len(custom.Lookup(netip.MustParseAddr("104.16.0.1"))) != 0 {
		t.Fatal("custom file must replace embedded database")
	}
	if _, err := Load(p + ".missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}
