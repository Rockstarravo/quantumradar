package source

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path"
	"strings"
	"time"
)

//go:embed python_ast.py
var pythonAST string

var ErrPythonSource = errors.New("could not parse Python source candidate")

// InspectPythonSource runs a trusted, embedded syntax parser on bounded input.
func InspectPythonSource(ctx context.Context, name string, data []byte) ([]Evidence, error) {
	facts, err := invokePythonParser(ctx, data, "source")
	if err != nil {
		return nil, err
	}
	base := path.Base(name)
	test := strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py")
	lines := bytes.Count(data, []byte("\n")) + 1
	for i := range facts {
		fact := &facts[i]
		if (fact.Kind != "import" && fact.Kind != "static_call") || fact.Line < 1 || fact.Line > lines {
			return nil, ErrPythonSource
		}
		if fact.Library != "" {
			if fact.Kind != "import" || fact.Algorithm != "" {
				return nil, ErrPythonSource
			}
			switch fact.Library {
			case "hashlib", "ssl", "cryptography.hazmat.primitives.ciphers.aead":
			default:
				return nil, ErrPythonSource
			}
			fact.Test = test
			continue
		}
		switch fact.Algorithm {
		case "TLS", "AES", "ChaCha20-Poly1305", "MD5",
			"SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512":
		default:
			return nil, ErrPythonSource
		}
		fact.Test = test
	}
	return facts, nil
}

// InspectPyProject reports literal PEP 621 project dependencies with the
// declaration line as provenance.
func InspectPyProject(ctx context.Context, data []byte) ([]Evidence, error) {
	facts, err := invokePythonParser(ctx, data, "manifest")
	if err != nil {
		return nil, err
	}
	lines := bytes.Count(data, []byte("\n")) + 1
	for _, fact := range facts {
		if fact.Kind != "manifest" || fact.Algorithm != "" || fact.Test || fact.Line < 1 || fact.Line > lines {
			return nil, ErrPythonSource
		}
		switch fact.Library {
		case "cryptography", "pycryptodome", "PyNaCl":
		default:
			return nil, ErrPythonSource
		}
	}
	return facts, nil
}

// pythonCommand runs the embedded parser in isolated mode with an empty
// environment. argv[0] is the interpreter's resolved absolute path: with no
// PATH, an interpreter started as plain "python3" guesses its install prefix
// and can load the standard library of another Python of the same version.
func pythonCommand(ctx context.Context, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "python3", "-I", "-S", "-B", "-c", pythonAST, mode) //nolint:gosec // fixed binary and embedded parser; mode is a constant.
	cmd.Args[0] = cmd.Path
	cmd.Env = []string{"LC_ALL=C"}
	return cmd
}

func invokePythonParser(ctx context.Context, data []byte, mode string) ([]Evidence, error) {
	if len(data) > maxSourceFileBytes {
		return nil, ErrGitLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := pythonCommand(ctx, mode)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, ErrPythonSource
	}
	const maxReply = 2 << 20
	reply, readErr := io.ReadAll(io.LimitReader(out, maxReply+1))
	if readErr != nil || len(reply) > maxReply {
		_ = cmd.Process.Kill()
	}
	if cmd.Wait() != nil || readErr != nil || len(reply) > maxReply {
		return nil, ErrPythonSource
	}
	var facts []Evidence
	decoder := json.NewDecoder(bytes.NewReader(reply))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&facts) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, ErrPythonSource
	}
	return facts, nil
}
