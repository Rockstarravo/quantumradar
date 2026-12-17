// Command rulesources writes docs/RULE_SOURCES.md from the built-in rules.
// Run it from the repository root after changing
// internal/knowledge/baseline.json.
package main

import (
	"fmt"
	"os"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

func main() {
	data, err := os.ReadFile("internal/knowledge/baseline.json")
	if err == nil {
		data, err = knowledge.RenderSources(data)
	}
	if err == nil {
		err = os.WriteFile(knowledge.RuleSourcesPath, data, 0o644) //nolint:gosec // a document in the repository.
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rulesources:", err)
		os.Exit(1)
	}
}
