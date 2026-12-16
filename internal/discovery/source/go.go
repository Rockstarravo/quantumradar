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
	Library   string `json:"library,omitempty"`
	// Purpose is the wire purpose a call shows (contracts
	// Observation.purpose), or empty when the call does not show one: key
	// generation, and every import.
	Purpose string `json:"purpose,omitempty"`
	Setting string `json:"setting,omitempty"`
	Value   string `json:"value,omitempty"`
	Line    int    `json:"line"`
	Test    bool   `json:"test"`
}

// goCryptoAPI is one standard-library package: its algorithm, and each
// recognized call with the purpose that call shows ("" for none).
type goCryptoAPI struct {
	algorithm string
	calls     map[string]string
}

// Wire purposes a call can show.
const (
	purposeSignature  = "signature"
	purposeEncryption = "encryption"
	purposeDigest     = "digest"
)

var goCryptoAPIs = map[string]goCryptoAPI{
	"crypto/aes": {"AES", map[string]string{"NewCipher": purposeEncryption}},
	"crypto/ecdsa": {"ECDSA", map[string]string{"GenerateKey": "", "Sign": purposeSignature, "SignASN1": purposeSignature,
		"Verify": purposeSignature, "VerifyASN1": purposeSignature}},
	"crypto/ed25519": {"Ed25519", map[string]string{"GenerateKey": "", "Sign": purposeSignature, "Verify": purposeSignature}},
	"crypto/md5":     {"MD5", map[string]string{"New": purposeDigest, "Sum": purposeDigest}},
	// RSA-OAEP is encryption (SP 800-56B key transport is built on it, but
	// the call alone shows only that data is encrypted); PSS and PKCS #1
	// v1.5 signing are signatures. Key generation shows no purpose.
	"crypto/rsa": {"RSA", map[string]string{"GenerateKey": "", "EncryptOAEP": purposeEncryption, "DecryptOAEP": purposeEncryption,
		"SignPKCS1v15": purposeSignature, "SignPSS": purposeSignature, "VerifyPSS": purposeSignature}},
	"crypto/sha1": {"SHA-1", map[string]string{"New": purposeDigest, "Sum": purposeDigest}},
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
		if api, exists := imports[alias.Name]; exists {
			if purpose, known := api.calls[selector.Sel.Name]; known {
				add("static_call", api.algorithm, purpose, call.Pos())
			}
		}
		return true
	})
	return evidence, nil
}
