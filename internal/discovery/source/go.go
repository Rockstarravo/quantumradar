package source

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

var ErrGoSource = errors.New("could not parse Go source candidate")

type Evidence struct {
	Kind      string `json:"kind"`
	Algorithm string `json:"algorithm,omitempty"`
	Purpose   string `json:"purpose,omitempty"`
	Library   string `json:"library,omitempty"`
	Setting   string `json:"setting,omitempty"`
	Value     string `json:"value,omitempty"`
	Line      int    `json:"line"`
	Test      bool   `json:"test"`
}

type goCryptoAPI struct {
	algorithm string
	calls     map[string]bool
}

var goCryptoAPIs = map[string]goCryptoAPI{
	"crypto/aes":     {"AES", map[string]bool{"NewCipher": true}},
	"crypto/ecdsa":   {"ECDSA", map[string]bool{"GenerateKey": true, "Sign": true, "SignASN1": true, "Verify": true, "VerifyASN1": true}},
	"crypto/ed25519": {"Ed25519", map[string]bool{"GenerateKey": true, "Sign": true, "Verify": true}},
	"crypto/md5":     {"MD5", map[string]bool{"New": true, "Sum": true}},
	"crypto/rsa":     {"RSA", map[string]bool{"GenerateKey": true, "EncryptOAEP": true, "DecryptOAEP": true, "SignPKCS1v15": true, "SignPSS": true, "VerifyPSS": true}},
	"crypto/sha1":    {"SHA-1", map[string]bool{"New": true, "Sum": true}},
}

// InspectGoSource recognizes a limited set of standard-library calls and
// reports imports separately. File names, comments and literals stay local.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectGoSource(name string, data []byte) ([]Evidence, error) {
	if len(data) > 1<<20 {
		return nil, ErrGitLimit
	}
	files := token.NewFileSet()
	tree, err := parser.ParseFile(files, "source.go", data, 0)
	if err != nil {
		return nil, ErrGoSource
	}
	test := strings.HasSuffix(name, "_test.go")
	var evidence []Evidence
	add := func(kind, algorithm, purpose string, pos token.Pos) {
		evidence = append(evidence, Evidence{
			Kind: kind, Algorithm: algorithm, Purpose: purpose, Line: files.PositionFor(pos, false).Line, Test: test,
		})
	}
	imports := make(map[string]goCryptoAPI)
	for _, item := range tree.Imports {
		pkg, err := strconv.Unquote(item.Path.Value)
		if err != nil {
			continue
		}
		api, known := goCryptoAPIs[pkg]
		if !known {
			continue
		}
		add("import", api.algorithm, "", item.Pos())
		alias := path.Base(pkg)
		if item.Name != nil {
			alias = item.Name.Name
		}
		if alias != "_" && alias != "." {
			imports[alias] = api
		}
	}
	ast.Inspect(tree, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		alias, ok := selector.X.(*ast.Ident)
		if !ok || alias.Obj != nil {
			return true
		}
		if api, exists := imports[alias.Name]; exists && api.calls[selector.Sel.Name] {
			add("static_call", api.algorithm, goCallPurpose(selector.Sel.Name), call.Pos())
		}
		return true
	})
	return evidence, nil
}

// Only called for recognized package selectors. Generating a key alone
// does not tell us what the caller will do with it.
func goCallPurpose(name string) string {
	switch name {
	case "EncryptOAEP", "DecryptOAEP":
		return "encryption"
	case "Sign", "SignASN1", "SignPKCS1v15", "SignPSS", "Verify", "VerifyASN1", "VerifyPSS":
		return "signature"
	default:
		return ""
	}
}
