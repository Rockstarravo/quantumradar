package source

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
)

var ErrMavenManifest = errors.New("could not parse Maven manifest")

// InspectMavenManifest identifies literal project-level dependencies. External
// declarations and resolution mechanisms such as entities or parent projects
// are outside this parser's input.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectMavenManifest(data []byte) ([]Evidence, error) {
	if len(data) > maxSourceFileBytes {
		return nil, ErrGitLimit
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var stack []string
	var facts []Evidence
	var group, artifact, scope strings.Builder
	var dependencyLine, groupFields, artifactFields int
	var namespace string
	seenProject := false
	for {
		line, _ := decoder.InputPos()
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			if !seenProject || len(stack) != 0 {
				return nil, ErrMavenManifest
			}
			return facts, nil
		}
		if err != nil {
			return nil, ErrMavenManifest
		}
		switch item := token.(type) {
		case xml.Directive:
			return nil, ErrMavenManifest
		case xml.StartElement:
			if len(stack) == 0 {
				if seenProject || item.Name.Local != "project" ||
					(item.Name.Space != "" && item.Name.Space != "http://maven.apache.org/POM/4.0.0") {
					return nil, ErrMavenManifest
				}
				seenProject = true
				namespace = item.Name.Space
			}
			if len(stack) == 32 {
				return nil, ErrMavenManifest
			}
			name := item.Name.Local
			if item.Name.Space != namespace {
				name = ""
			}
			stack = append(stack, name)
			if slices.Equal(stack, []string{"project", "dependencies", "dependency"}) {
				group.Reset()
				artifact.Reset()
				scope.Reset()
				dependencyLine = line
				groupFields, artifactFields = 0, 0
			}
			if len(stack) == 4 && slices.Equal(stack[:3], []string{"project", "dependencies", "dependency"}) {
				switch name {
				case "groupId":
					groupFields++
				case "artifactId":
					artifactFields++
				}
			}
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(item)) > 0 {
				return nil, ErrMavenManifest
			}
			if len(stack) != 4 || !slices.Equal(stack[:3], []string{"project", "dependencies", "dependency"}) {
				continue
			}
			switch stack[3] {
			case "groupId":
				group.Write(item)
			case "artifactId":
				artifact.Write(item)
			case "scope":
				scope.Write(item)
			}
		case xml.EndElement:
			if slices.Equal(stack, []string{"project", "dependencies", "dependency"}) {
				library := knownMavenDependency(strings.TrimSpace(group.String()), strings.TrimSpace(artifact.String()))
				if library != "" && groupFields == 1 && artifactFields == 1 {
					facts = append(facts, Evidence{Kind: "manifest", Library: library,
						Line: dependencyLine, Test: strings.TrimSpace(scope.String()) == "test"})
				}
			}
			stack = stack[:len(stack)-1]
		}
	}
}

func knownMavenDependency(group, artifact string) string {
	if coordinate := group + ":" + artifact; mavenDependencies[coordinate] {
		return coordinate
	}
	return ""
}

// mavenDependencies are the Maven and Gradle coordinates reported.
var mavenDependencies = map[string]bool{
	"org.bouncycastle:bcprov-jdk18on": true, "org.bouncycastle:bcprov-jdk15on": true,
	"org.bouncycastle:bcpkix-jdk18on": true, "org.bouncycastle:bctls-jdk18on": true,
	"com.google.crypto.tink:tink": true,
}
