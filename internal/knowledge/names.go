package knowledge

import (
	"maps"
	"slices"
)

// Names lists every name of the given kind the ruleset recognizes, rule
// names and aliases both, folded to lower case and sorted.
func (r *Ruleset) Names(kind string) []string {
	return slices.Sorted(maps.Keys(r.canonical[kind]))
}
