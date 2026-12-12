package httpapi_test

import (
	"bufio"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The OpenAPI file and the routes the server registers are written by hand,
// side by side. This test keeps them in step: every /v1 route the server
// serves is documented with the same method, and an operator route with the
// same minimum role; anything documented but not served yet must be listed
// below as planned, so neither side drifts unnoticed.

// planned operations are documented for later milestones and not served.
var planned = []string{
	"GET /v1/observations/{observationId}",
	"GET /v1/observations/{observationId}/assessments",
	"GET /v1/knowledge",
	"POST /v1/knowledge/import",
	"POST /v1/knowledge/releases/{digest}/activation",
	"PUT /v1/policies/{policyId}",
	"POST /v1/exports",
	"GET /v1/exports/{jobId}/content",
	"GET /v1/jobs/{jobId}",
}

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
	if len(routes) < 25 || len(spec) < 30 {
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
		_, isServed := routes[op]
		isPlanned := slices.Contains(planned, op)
		switch {
		case !isServed && !isPlanned:
			t.Errorf("%s is documented but neither served nor listed as planned", op)
		case isServed && isPlanned:
			t.Errorf("%s is served now: remove it from the planned list", op)
		}
	}
}
