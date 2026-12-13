package source

import (
	"maps"
	"slices"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

// goModuleLibrary is the one go.mod requirement reported.
const goModuleLibrary = "golang.org/x/crypto"

// Vocabulary lists, sorted and without repeats, every algorithm and every
// library name the source detectors can report, in wire form. It is built
// from the tables the detectors and their reply checks use; source
// configuration files report what host configuration does.
func Vocabulary() (algorithms, libraries []string) {
	algorithms, _ = host.Vocabulary()
	for _, api := range goCryptoAPIs {
		algorithms = append(algorithms, api.algorithm)
	}
	algorithms = slices.AppendSeq(algorithms, maps.Keys(javaAlgorithms))
	algorithms = slices.AppendSeq(algorithms, maps.Keys(pythonAlgorithms))
	libraries = []string{goModuleLibrary}
	for _, set := range []map[string]bool{javaLibraries, pythonLibraries, pythonManifestLibraries, mavenDependencies} {
		libraries = slices.AppendSeq(libraries, maps.Keys(set))
	}
	slices.Sort(algorithms)
	slices.Sort(libraries)
	return slices.Compact(algorithms), slices.Compact(libraries)
}
