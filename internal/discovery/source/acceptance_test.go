package source

import (
	"context"
	"fmt"
	"testing"
)

func TestLabeledGoAndPythonStaticCalls(t *testing.T) {
	testCases := []struct {
		name    string
		inspect func(int, bool) ([]Evidence, error)
	}{
		{"Go", func(i int, positive bool) ([]Evidence, error) {
			packages := []string{"crypto/aes", "crypto/md5", "crypto/sha1"}
			calls := []string{"NewCipher(nil)", "Sum(nil)", "New()"}
			call := fmt.Sprintf("alias%d.%s", i, calls[i%len(calls)])
			if !positive {
				call = "// " + call
			}
			data := fmt.Sprintf("package sample\nimport alias%d %q\nfunc f(){\n%s\n}\n", i, packages[i%len(packages)], call)
			return InspectGoSource("sample.go", []byte(data))
		}},
		{"Python", func(i int, positive bool) ([]Evidence, error) {
			calls := []string{"sha256()", "sha1()", "new(\"sha384\")"}
			call := fmt.Sprintf("alias%d.%s", i, calls[i%len(calls)])
			if !positive {
				call = "# " + call
			}
			data := fmt.Sprintf("import hashlib as alias%d\n%s\n", i, call)
			return InspectPythonSource(context.Background(), "sample.py", []byte(data))
		}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 30 {
				for _, positive := range []bool{true, false} {
					facts, err := tc.inspect(i, positive)
					calls := 0
					for _, fact := range facts {
						if fact.Kind == "static_call" {
							calls++
						}
					}
					expected := 0
					if positive {
						expected = 1
					}
					if err != nil || calls != expected {
						t.Errorf("fixture %d positive=%t: got %d calls, %v", i, positive, calls, err)
					}
				}
			}
		})
	}
}
