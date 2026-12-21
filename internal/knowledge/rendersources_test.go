package knowledge

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// docs/RULE_SOURCES.md is exactly what the rules generate: run
// "go run ./internal/knowledge/rulesources" after changing them.
func TestRuleSourcesDocumentIsGenerated(t *testing.T) {
	want, err := RenderSources(baselineJSON)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../" + RuleSourcesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date: run go run ./internal/knowledge/rulesources", RuleSourcesPath)
	}
	for _, s := range []string{"## NIST", "## IETF", "## BSI", "## UK NCSC", "Using Transport Layer Security to protect data", "rc2: deprecated",
		`SHA-1 \| Digital signature generation \| Disallowed`, "(https://www.rfc-editor.org/rfc/rfc8996.html)"} {
		if !bytes.Contains(got, []byte(s)) {
			t.Errorf("missing %q", s)
		}
	}
}

func TestRenderSourcesRefusesABadRuleset(t *testing.T) {
	if _, err := RenderSources([]byte("{}")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rendered an invalid ruleset: %v", err)
	}
	d := fixture()
	sourceAt(d, 0)["note"] = "A caveat | with a bar"
	out, err := RenderSources(encode(t, d))
	if err != nil || !strings.Contains(string(out), `(note: A caveat \| with a bar)`) {
		t.Fatalf("%v\n%s", err, out)
	}
}
