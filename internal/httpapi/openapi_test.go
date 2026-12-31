package httpapi_test

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

// The OpenAPI file and the routes the server registers are written by hand,
// side by side. This test keeps them in step: every /v1 route the server
// serves is documented with the same method, and an operator route with the
// same minimum role. Only served operations belong in the contract.

var (
	operatorRoute  = regexp.MustCompile(`routes\.Handle\("([A-Z]+) (/v1/[^"]*)", a\.require\(oidc\.Role([A-Za-z]+),`)
	collectorRoute = regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) (/v1/[^"]*)"`)
	specPath       = regexp.MustCompile(`^  (/\S+):$`)
	specMethod     = regexp.MustCompile(`^    (get|put|post|delete|patch):$`)
	specRole       = regexp.MustCompile(`^      x-minimum-role: (\w+)$`)
)

// served returns each /v1 route the server registers, with its minimum role,
// or "" for the collector listener, which authenticates collectors instead.
func served(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for file, pattern := range map[string]*regexp.Regexp{"operator.go": operatorRoute, "collector.go": collectorRoute} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pattern.FindAllStringSubmatch(string(src), -1) {
			role := ""
			if len(m) > 3 {
				role = strings.ToLower(m[3])
			}
			out[m[1]+" "+m[2]] = role
		}
	}
	return out
}

// documented returns each operation in the OpenAPI file with its
// x-minimum-role, or "" where it has none.
func documented(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open("../../docs/api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	var path, op string
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if m := specPath.FindStringSubmatch(line); m != nil {
			path, op = m[1], ""
		} else if !strings.HasPrefix(line, "  ") {
			path, op = "", ""
		} else if m := specMethod.FindStringSubmatch(line); m != nil && path != "" {
			op = strings.ToUpper(m[1]) + " " + path
			out[op] = ""
		} else if m := specRole.FindStringSubmatch(line); m != nil && op != "" {
			out[op] = m[1]
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOpenAPIMatchesServedRoutes(t *testing.T) {
	routes, spec := served(t), documented(t)
	// Guard the parsers themselves: an empty match would pass vacuously.
	if len(routes) < 29 || len(spec) < 29 {
		t.Fatalf("parsed %d routes and %d documented operations", len(routes), len(spec))
	}
	for route, role := range routes {
		want, ok := spec[route]
		switch {
		case !ok:
			t.Errorf("%s is served but not documented in docs/api/openapi.yaml", route)
		case want != role:
			t.Errorf("%s: the server requires role %q, the OpenAPI file says %q", route, role, want)
		}
	}
	for op := range spec {
		if _, ok := routes[op]; !ok {
			t.Errorf("%s is documented but not served", op)
		}
	}
}

// The codes of a scan's note are the ones the server accepts, in the
// OpenAPI file too.
func TestOpenAPIListsTheNotesCodes(t *testing.T) {
	spec, err := os.ReadFile("../../docs/api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, codes := range map[string][]string{"reasons": contracts.SkipReasons, "folder states": contracts.FolderStates} {
		if want := "enum: [" + strings.Join(codes, ", ") + "]\n"; !strings.Contains(string(spec), want) {
			t.Errorf("%s: docs/api/openapi.yaml lacks %s", name, want)
		}
	}
}
