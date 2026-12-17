// Command rulesources writes docs/RULE_SOURCES.md from the built-in rules.
// Run it from the repository root after changing
// internal/knowledge/baseline.json.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// baselinePath is the built-in ruleset, from the repository root.
const baselinePath = "internal/knowledge/baseline.json"

func main() { os.Exit(cli(".", os.Stderr)) }

// cli runs the command under root and returns its exit code, reporting a
// failure on stderr.
func cli(root string, stderr io.Writer) int {
	if err := run(root); err != nil {
		fmt.Fprintln(stderr, "rulesources:", err)
		return 1
	}
	return 0
}

// run renders the rule sources of the ruleset under root into root's
// docs/RULE_SOURCES.md.
func run(root string) error {
	data, err := os.ReadFile(filepath.Join(root, baselinePath))
	if err != nil {
		return err
	}
	if data, err = knowledge.RenderSources(data); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, knowledge.RuleSourcesPath), data, 0o644) //nolint:gosec // a document in the repository.
}
