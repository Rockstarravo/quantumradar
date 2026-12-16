package knowledge_test

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// Every page the built-in rules cite is listed, with its verified quote, in
// docs/RULE_SOURCES.md, and that document lists no page the rules do not cite.
func TestEveryCitationIsListed(t *testing.T) {
	raw, err := os.ReadFile("baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rules []struct {
			ID        string   `json:"id"`
			Citations []string `json:"citations"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	sources, err := os.ReadFile("../../docs/RULE_SOURCES.md")
	if err != nil {
		t.Fatal(err)
	}
	listed := string(sources)
	cited := map[string]bool{}
	for _, rule := range doc.Rules {
		for _, c := range rule.Citations {
			cited[c] = true
			if !strings.Contains(listed, "("+c+")") {
				t.Errorf("rule %s cites %s, which docs/RULE_SOURCES.md does not list", rule.ID, c)
			}
		}
	}
	if len(cited) == 0 {
		t.Fatal("the rules cite nothing")
	}
	for _, line := range strings.Split(listed, "\n") {
		for _, part := range strings.Split(line, "](")[1:] {
			url, _, ok := strings.Cut(part, ")")
			if ok && strings.HasPrefix(url, "https://") && !cited[url] {
				t.Errorf("docs/RULE_SOURCES.md lists %s, which no rule cites", url)
			}
		}
	}
}

var updateSources = flag.Bool("update-sources", false, "refresh generated rating quotes")

const marker = "<!-- generated from internal/knowledge/baseline.json -->"

func TestRatingQuotesAreCurrent(t *testing.T) {
	data, err := os.ReadFile("baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Rules []knowledge.Rule }
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	fmt.Fprintln(&out, marker)
	fmt.Fprintln(&out, "## Source ratings")
	for _, rule := range doc.Rules {
		for _, r := range rule.Ratings {
			fmt.Fprintf(&out, "\n### %s · %s · %s\n\n[%s](%s), %s\n\n> %s\n", rule.ID, r.Source, r.Classical, r.Publication, r.URL, r.Section, r.Quote)
		}
	}
	path := "../../docs/RULE_SOURCES.md"
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, _ := strings.Cut(string(current), marker)
	want := prefix + out.String()
	if *updateSources {
		if err := os.WriteFile(path, []byte(want), 0644); err != nil {
			t.Fatal(err)
		}
	} else if string(current) != want {
		t.Fatal("run go generate ./internal/knowledge")
	}
}
