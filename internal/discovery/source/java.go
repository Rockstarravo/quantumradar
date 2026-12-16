package source

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

//go:embed JavaCryptoParser.java
var javaParser []byte

var ErrJavaSource = errors.New("could not parse Java source candidate")

// InspectJavaSource sends candidate bytes to the compiler's parse-only API.
// The source launcher compiles only the embedded, trusted parser.
func InspectJavaSource(ctx context.Context, name string, data []byte) ([]Evidence, error) {
	if len(data) > maxSourceFileBytes {
		return nil, ErrGitLimit
	}
	directory, err := os.MkdirTemp("", "qr-java-parser-")
	if err != nil {
		return nil, ErrJavaSource
	}
	defer os.RemoveAll(directory)
	parser := filepath.Join(directory, "JavaCryptoParser.java")
	if os.WriteFile(parser, javaParser, 0600) != nil {
		return nil, ErrJavaSource
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	//nolint:gosec // fixed binary, no shell; runs the embedded parser from a private directory.
	command := exec.CommandContext(ctx, "java", "-Xmx96m", "-Xss1m", "-XX:MaxMetaspaceSize=96m",
		"-XX:ActiveProcessorCount=1", "-XX:+PerfDisableSharedMem", "-XX:ErrorFile=/dev/null",
		"-classpath", directory, parser)
	command.Dir = directory
	command.Env = []string{"LC_ALL=C"}
	command.Stdin = bytes.NewReader(data)
	out, err := command.StdoutPipe()
	if err != nil || command.Start() != nil {
		return nil, ErrJavaSource
	}
	const maxReply = 1 << 20
	reply, readErr := io.ReadAll(io.LimitReader(out, maxReply+1))
	if readErr != nil || len(reply) > maxReply {
		_ = command.Process.Kill()
	}
	if command.Wait() != nil || readErr != nil || len(reply) > maxReply {
		return nil, ErrJavaSource
	}
	return decodeJavaEvidence(name, data, reply)
}

// The values the Java parser may report; any other reply is refused.
var (
	javaLibraries  = map[string]bool{"JCA": true, "JCE": true}
	javaAlgorithms = map[string]bool{
		"AES": true, "RSA": true, "3DES": true, "ChaCha20-Poly1305": true, "MD5": true, "SHA-1": true, "SHA-256": true,
		"SHA-384": true, "SHA-512": true, "ECDSA": true, "Ed25519": true, "EC": true,
	}
	// javaPurposes maps the parser's purpose field to the wire purpose:
	// Cipher encrypts, Signature signs, MessageDigest hashes; "-" is a call
	// that shows none (KeyPairGenerator) and every import.
	javaPurposes = map[string]string{"-": "", "encryption": purposeEncryption, "signature": purposeSignature, "digest": purposeDigest}
)

func decodeJavaEvidence(name string, data, reply []byte) ([]Evidence, error) {
	test := strings.HasSuffix(path.Base(name), "Test.java") || strings.Contains("/"+name, "/src/test/")
	normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	lines := bytes.Count(normalized, []byte("\n")) + bytes.Count(normalized, []byte("\r")) + 1
	var facts []Evidence
	scanner := bufio.NewScanner(bytes.NewReader(reply))
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) != 4 {
			return nil, ErrJavaSource
		}
		purpose, known := javaPurposes[fields[2]]
		line, err := strconv.Atoi(fields[3])
		if err != nil || line < 1 || line > lines {
			return nil, ErrJavaSource
		}
		if !known {
			return nil, ErrJavaSource
		}
		fact := Evidence{Kind: fields[0], Purpose: purpose, Line: line, Test: test}
		switch fact.Kind {
		case "import":
			if !javaLibraries[fields[1]] || purpose != "" {
				return nil, ErrJavaSource
			}
			fact.Library = fields[1]
		case "static_call":
			if !javaAlgorithms[fields[1]] {
				return nil, ErrJavaSource
			}
			fact.Algorithm = fields[1]
		default:
			return nil, ErrJavaSource
		}
		facts = append(facts, fact)
	}
	if scanner.Err() != nil {
		return nil, ErrJavaSource
	}
	return facts, nil
}
