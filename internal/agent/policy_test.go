package agent

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

const goodPolicy = `{"selectors":{"etc":{"root":"/etc","exclude":["ssh/private"]},"opt":{"root":"/opt/app","exclude":[]}}}`

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy([]byte(goodPolicy))
	if err != nil || p.Selectors["etc"].Root != "/etc" || p.Selectors["etc"].Exclude[0] != "ssh/private" {
		t.Fatalf("good policy: %+v %v", p, err)
	}
	for name, body := range map[string]string{
		"empty":          `{}`,
		"null selectors": `{"selectors":null}`,
		"unknown field":  `{"selectors":{},"server":"x"}`,
		"unknown in sel": `{"selectors":{"a":{"root":"/a","exclude":[],"follow":true}}}`,
		"duplicate key":  `{"selectors":{"a":{"root":"/a","exclude":[]},"a":{"root":"/b","exclude":[]}}}`,
		"trailing":       goodPolicy + `{}`,
		"relative root":  `{"selectors":{"a":{"root":"etc","exclude":[]}}}`,
		"slash root":     `{"selectors":{"a":{"root":"/","exclude":[]}}}`,
		"unclean root":   `{"selectors":{"a":{"root":"/etc/../root","exclude":[]}}}`,
		"trailing slash": `{"selectors":{"a":{"root":"/etc/","exclude":[]}}}`,
		"bad handle":     `{"selectors":{"a b":{"root":"/etc","exclude":[]}}}`,
		"escape exclude": `{"selectors":{"a":{"root":"/etc","exclude":["../x"]}}}`,
		"abs exclude":    `{"selectors":{"a":{"root":"/etc","exclude":["/x"]}}}`,
		"dot exclude":    `{"selectors":{"a":{"root":"/etc","exclude":["."]}}}`,
	} {
		if _, err := ParsePolicy([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	many := make([]string, maxPolicySelectors+1)
	for i := range many {
		many[i] = `"h` + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":{"root":"/r","exclude":[]}`
	}
	if _, err := ParsePolicy([]byte(`{"selectors":{` + strings.Join(many, ",") + `}}`)); err == nil {
		t.Error("too many selectors accepted")
	}
}

func TestLoadPolicyRefusesFilesOthersCanChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(goodPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err != nil {
		t.Fatalf("world-readable policy is fine: %v", err)
	}
	for _, mode := range []os.FileMode{0o664, 0o646} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicy(path); err == nil {
			t.Fatalf("policy writable by others (%o) accepted", mode)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(link); err == nil {
		t.Fatal("symlinked policy accepted")
	}
	if _, err := LoadPolicy(dir); err == nil {
		t.Fatal("directory accepted as policy")
	}
}

func TestResolveIntersectsPlansWithThePolicy(t *testing.T) {
	p, _ := ParsePolicy([]byte(goodPolicy))
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	supported := []string{"x509-certificate", "crypto-config"}
	plan := contracts.Plan{SelectorHandles: []string{"etc"}, Detectors: []string{"x509-certificate"}, NotBefore: "2026-12-08T12:00:00Z"}
	if roots, skip := p.Resolve(plan, supported, now); skip != "" || len(roots) != 1 || roots[0].Handle != "etc" || roots[0].Root != "/etc" ||
		len(roots[0].Exclude) != 1 {
		t.Fatalf("due, permitted plan: %+v %q", roots, skip)
	}
	dup := plan
	dup.SelectorHandles = []string{"etc", "etc"}
	if roots, skip := p.Resolve(dup, supported, now); skip != "" || len(roots) != 1 {
		t.Fatalf("repeated handle: %+v %q", roots, skip)
	}
	// Several permitted, disjoint roots resolve together, ordered by handle.
	two := plan
	two.SelectorHandles = []string{"opt", "etc"}
	if roots, skip := p.Resolve(two, supported, now); skip != "" || len(roots) != 2 || roots[0].Handle != "etc" || roots[1].Root != "/opt/app" {
		t.Fatalf("two handles: %+v %q", roots, skip)
	}
	for name, c := range map[string]struct {
		mutate func(*contracts.Plan)
		want   string
	}{
		"future":          {func(p *contracts.Plan) { p.NotBefore = "2026-12-08T12:00:01Z" }, SkipNotDue},
		"unknown":         {func(p *contracts.Plan) { p.SelectorHandles = []string{"home"} }, SkipSelectorNotPermitted},
		"one not allowed": {func(p *contracts.Plan) { p.SelectorHandles = []string{"etc", "home"} }, SkipSelectorNotPermitted},
		"none":            {func(p *contracts.Plan) { p.SelectorHandles = nil }, SkipSelectorNotPermitted},
		"detector":        {func(p *contracts.Plan) { p.Detectors = []string{"x509-certificate", "proc-maps"} }, SkipDetectorUnsupported},
		"bad time":        {func(p *contracts.Plan) { p.NotBefore = "soon" }, SkipNotDue},
	} {
		q := plan
		q.SelectorHandles = slicesClone(plan.SelectorHandles)
		c.mutate(&q)
		if _, skip := p.Resolve(q, supported, now); skip != c.want {
			t.Errorf("%s: skip %q, want %q", name, skip, c.want)
		}
	}
}

// Overlapping roots would count the same files twice, under two locators.
func TestResolveRefusesOverlappingRoots(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		a, b string
		want string
	}{
		"same":         {"/srv/a", "/srv/a", SkipOverlappingSelectors},
		"nested":       {"/srv", "/srv/a", SkipOverlappingSelectors},
		"nested later": {"/srv/a/b", "/srv/a", SkipOverlappingSelectors},
		"symlinked":    {link, filepath.Join(real, "sub"), SkipOverlappingSelectors},
		"siblings":     {"/srv/a", "/srv/ab", ""},
		"disjoint":     {real, filepath.Join(dir, "other"), ""},
	} {
		p := &Policy{Selectors: map[string]Selector{"a": {Root: c.a}, "b": {Root: c.b}}}
		plan := contracts.Plan{SelectorHandles: []string{"a", "b"}, Detectors: []string{"x509-certificate"}, NotBefore: "2026-12-08T00:00:00Z"}
		if _, skip := p.Resolve(plan, []string{"x509-certificate"}, now); skip != c.want {
			t.Errorf("%s: skip %q, want %q", name, skip, c.want)
		}
	}
}

// A default folder may be missing, or be a link into another folder, as
// /usr/sbin is on some systems. One that someone chose may not.
func TestResolvePlacesDefaultFolders(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, sbin, inside := filepath.Join(dir, "bin"), filepath.Join(dir, "sbin"), filepath.Join(dir, "inside")
	if err := os.MkdirAll(filepath.Join(bin, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{sbin: "bin", inside: "bin/sub"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	gone := filepath.Join(dir, "gone")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	plan := contracts.Plan{SelectorHandles: []string{"a", "b"}, Detectors: []string{"x509-certificate"}, NotBefore: "2026-12-30T00:00:00Z"}
	for name, c := range map[string]struct {
		a, b   Selector
		skip   string
		absent bool
		sameAs string
	}{
		"missing default": {a: Selector{Root: gone, Default: true}, b: Selector{Root: bin}, absent: true},
		"missing chosen":  {a: Selector{Root: gone}, b: Selector{Root: bin}},
		"linked default":  {a: Selector{Root: sbin, Default: true}, b: Selector{Root: bin, Default: true}, sameAs: "b"},
		"linked inside":   {a: Selector{Root: inside, Default: true}, b: Selector{Root: bin}, sameAs: "b"},
		"linked chosen":   {a: Selector{Root: sbin}, b: Selector{Root: bin, Default: true}, skip: SkipOverlappingSelectors},
		"nested default":  {a: Selector{Root: filepath.Join(bin, "sub"), Default: true}, b: Selector{Root: bin, Default: true}, skip: SkipOverlappingSelectors},
		"two links":       {a: Selector{Root: sbin, Default: true}, b: Selector{Root: inside, Default: true}, skip: SkipOverlappingSelectors},
	} {
		p := &Policy{Selectors: map[string]Selector{"a": c.a, "b": c.b}}
		roots, skip := p.Resolve(plan, []string{"x509-certificate"}, now)
		if skip != c.skip {
			t.Errorf("%s: skip %q, want %q", name, skip, c.skip)
			continue
		}
		if skip == "" && (roots[0].Absent != c.absent || roots[0].SameAs != c.sameAs || roots[1].Absent || roots[1].SameAs != "") {
			t.Errorf("%s: %+v", name, roots)
		}
	}
	if p, err := ParsePolicy([]byte(`{"selectors":{"etc":{"root":"/etc","exclude":[],"default":true}}}`)); err != nil || !p.Selectors["etc"].Default {
		t.Fatalf("a default folder in the policy file: %+v %v", p, err)
	}
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }

func TestClientRefusesMalformedPlans(t *testing.T) {
	for name, body := range map[string]string{
		"path leaked in":  `[{"planId":"11111111-1111-8111-8111-111111111111","assetId":"22222222-2222-4222-8222-222222222222","scopeId":"33333333-3333-4333-8333-333333333333","revision":1,"mode":"full","selectorHandles":["/etc"],"detectors":["x509-certificate"],"notBefore":"2026-12-08T00:00:00Z"}]`,
		"unknown field":   `[{"planId":"11111111-1111-8111-8111-111111111111","assetId":"22222222-2222-4222-8222-222222222222","scopeId":"33333333-3333-4333-8333-333333333333","revision":1,"mode":"full","selectorHandles":["root"],"detectors":["x509-certificate"],"notBefore":"2026-12-08T00:00:00Z","root":"/"}]`,
		"missing handles": `[{"planId":"11111111-1111-8111-8111-111111111111","assetId":"22222222-2222-4222-8222-222222222222","scopeId":"33333333-3333-4333-8333-333333333333","revision":1,"mode":"full","detectors":["x509-certificate"],"notBefore":"2026-12-08T00:00:00Z"}]`,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		tr, err := newTransport(srv.URL, pool, nil, Retry{Attempts: 1})
		if err != nil {
			t.Fatal(err)
		}
		c := &Client{t: tr}
		if _, err := c.Plans(context.Background()); err == nil {
			t.Errorf("%s: malformed plans accepted", name)
		}
		srv.Close()
	}
}
