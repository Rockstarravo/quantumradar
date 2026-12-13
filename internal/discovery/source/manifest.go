package source

import (
	"bytes"
	"strings"
)

// InspectManifest reports allowlisted direct dependencies in literal
// requirements.txt entries and go.mod require declarations.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectManifest(name string, data []byte) []Evidence {
	var facts []Evidence
	inRequire := false
	lineNumber := 0
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		lineNumber++
		text := string(line)
		library := ""
		switch name {
		case "go.mod":
			body, _, _ := strings.Cut(text, "//")
			fields := strings.Fields(body)
			if len(fields) == 2 && fields[0] == "require" && fields[1] == "(" {
				inRequire = true
				continue
			}
			if len(fields) == 1 && fields[0] == ")" {
				inRequire = false
				continue
			}
			module, version := "", ""
			if inRequire && len(fields) == 2 {
				module, version = fields[0], fields[1]
			} else if len(fields) == 3 && fields[0] == "require" {
				module, version = fields[1], fields[2]
			}
			if module == "golang.org/x/crypto" && len(version) > 1 && version[0] == 'v' && version[1] >= '0' && version[1] <= '9' {
				library = module
			}
		case "requirements.txt":
			body, _, _ := strings.Cut(text, "#")
			body = strings.TrimSpace(body)
			end := strings.IndexAny(body, " \t[=<>!~;")
			dependency := body
			if end != -1 {
				dependency = body[:end]
				remainder := strings.TrimSpace(body[end:])
				if (remainder != "" && !strings.ContainsRune("[=<>!~;", rune(remainder[0]))) || strings.Contains(remainder, "\\") {
					continue
				}
			}
			switch strings.ToLower(dependency) {
			case "cryptography":
				library = "cryptography"
			case "pycryptodome":
				library = "pycryptodome"
			case "pynacl":
				library = "PyNaCl"
			}
		}
		if library != "" {
			facts = append(facts, Evidence{Kind: "manifest", Library: library, Line: lineNumber})
		}
	}
	return facts
}
