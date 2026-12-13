package source

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
)

var (
	gradleOpen   = regexp.MustCompile(`^dependencies\s*\{\s*(?://.*)?$`)
	gradleClose  = regexp.MustCompile(`^\}\s*(?://.*)?$`)
	gradleKotlin = regexp.MustCompile(`^(implementation|api|runtimeOnly|compileOnly|testImplementation|testRuntimeOnly)\(\s*["']([A-Za-z0-9_.:-]+)["']\s*\)\s*;?\s*(?://.*)?$`)
	gradleGroovy = regexp.MustCompile(`^(implementation|api|runtimeOnly|compileOnly|testImplementation|testRuntimeOnly)\s+["']([A-Za-z0-9_.:-]+)["']\s*;?\s*(?://.*)?$`)
)

// InspectGradleManifest accepts literal coordinates in standalone dependency
// blocks. It does not resolve Gradle variables, plugins or project includes.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectGradleManifest(data []byte) ([]Evidence, error) {
	if len(data) > maxSourceFileBytes {
		return nil, ErrGitLimit
	}
	if bytes.Contains(data, []byte{34, 34, 34}) || bytes.Contains(data, []byte{39, 39, 39}) {
		return nil, errors.New("source scan: Gradle multiline literals are unsupported")
	}
	var facts []Evidence
	inDependencies, inComment := false, false
	lineNumber := 0
	for raw := range bytes.SplitSeq(data, []byte{'\n'}) {
		lineNumber++
		text := strings.TrimSpace(string(raw))
		if inComment || strings.Contains(text, "/*") {
			if end := strings.Index(text, "*/"); end < 0 {
				inComment = true
			} else {
				inComment = false
			}
			continue
		}
		if gradleOpen.MatchString(text) {
			inDependencies = true
			continue
		}
		if gradleClose.MatchString(text) {
			inDependencies = false
			continue
		}
		if !inDependencies {
			continue
		}
		capture := gradleKotlin.FindStringSubmatch(text)
		if capture == nil {
			capture = gradleGroovy.FindStringSubmatch(text)
		}
		if capture == nil {
			continue
		}
		firstQuote := strings.IndexAny(text, "\"'")
		lastQuote := strings.LastIndexAny(strings.SplitN(text, "//", 2)[0], "\"'")
		if firstQuote < 0 || lastQuote <= firstQuote || text[firstQuote] != text[lastQuote] {
			continue
		}
		coordinates := strings.Split(capture[2], ":")
		if len(coordinates) != 3 || coordinates[2] == "" {
			continue
		}
		if library := knownMavenDependency(coordinates[0], coordinates[1]); library != "" {
			facts = append(facts, Evidence{Kind: "manifest", Library: library, Line: lineNumber,
				Test: strings.HasPrefix(capture[1], "test")})
		}
	}
	return facts, nil
}
