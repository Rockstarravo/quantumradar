//go:build ignore

// Run from the tools module to use the YAML parser already pinned for actionlint.
// Usage: go run -C tools ../scripts/ci/release-order.go ../.github/workflows/release.yml
package main

import (
	"fmt"
	"maps"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"
)

type job struct {
	Needs       yaml.Node
	Environment string
	Permissions map[string]string
	If          string
	Continue    string `yaml:"continue-on-error"`
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "release: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 2 {
		fail("expected one workflow file")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fail("%v", err)
	}
	var workflow struct {
		Permissions map[string]string
		Jobs        map[string]job
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		fail("%v", err)
	}
	jobs := workflow.Jobs
	for _, name := range []string{"eligibility", "approval", "binaries", "images", "manifest", "publish"} {
		if _, ok := jobs[name]; !ok {
			fail("missing %s job", name)
		}
	}
	if jobs["approval"].Environment != "release" {
		fail("approval must use the release environment")
	}
	for scope, value := range workflow.Permissions {
		if value == "write" {
			fail("workflow cannot grant %s: write", scope)
		}
	}
	needs := map[string][]string{}
	for name, j := range jobs {
		if name != "publish" && j.Permissions["contents"] == "write" {
			fail("%s cannot grant contents: write", name)
		}
		// A needs edge alone is insufficient with always() or continue-on-error.
		if j.If != "" || j.Continue != "" {
			fail("%s must require successful dependencies without job overrides", name)
		}
		if name == "approval" || name == "eligibility" {
			for scope, value := range j.Permissions {
				if value == "write" {
					fail("%s cannot grant %s: write before approval", name, scope)
				}
			}
		}
		var deps []string
		if j.Needs.Kind == yaml.ScalarNode {
			deps = []string{j.Needs.Value}
		} else if j.Needs.Kind != 0 {
			if err := j.Needs.Decode(&deps); err != nil {
				fail("%s needs: %v", name, err)
			}
		}
		for _, dep := range deps {
			if _, ok := jobs[dep]; !ok {
				fail("%s needs unknown job %s", name, dep)
			}
		}
		needs[name] = deps
	}
	// No job other than the two read-only gates may run before approval.
	// This covers new publishing mechanisms without matching shell commands.
	if !slices.Contains(needs["approval"], "eligibility") {
		fail("approval must depend on eligibility")
	}
	for _, name := range slices.Sorted(maps.Keys(jobs)) {
		if name == "eligibility" || name == "approval" {
			continue
		}
		seen := map[string]bool{}
		var visit func(string)
		visit = func(id string) {
			if seen[id] {
				return
			}
			seen[id] = true
			for _, dep := range needs[id] {
				visit(dep)
			}
		}
		visit(name)
		if !seen["approval"] {
			fail("%s must depend on approval", name)
		}
		if !slices.Contains(needs["publish"], name) && name != "publish" {
			fail("publish must depend on %s directly", name)
		}
	}
}
