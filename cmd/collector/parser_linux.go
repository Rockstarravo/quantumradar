//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
	"github.com/Rockstarravo/quantumradar/internal/discovery/sandbox"
	"golang.org/x/sys/unix"
)

const maxParserReply = 1 << 20

type configurationReply struct {
	Facts   []host.ConfigurationMetadata
	Partial bool
}

// Worker exit codes. They deliberately avoid the codes the Go runtime uses
// for crashes (2 for panics and fatal errors, 66 for detected data races),
// so a crashed worker is reported as unavailable, never as a typed outcome
// such as oversize input.
const (
	parserOK          = 0
	parserReadFailed  = 91
	parserOversize    = 92
	parserMalformed   = 93
	parserUnavailable = 94
)

// restrictWorker limits a parser worker before it reads any candidate; tests
// replace it to check that nothing is served when it fails.
var restrictWorker = func() bool {
	if unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) != nil ||
		unix.Setrlimit(unix.RLIMIT_CPU, &unix.Rlimit{Cur: 5, Max: 5}) != nil {
		return false
	}
	return sandbox.RestrictParser() == nil
}

func parseInWorker(kind string, input io.Reader, output io.Writer) int {
	if !restrictWorker() {
		return parserUnavailable
	}
	return parseCandidate(kind, input, output)
}

func parseCandidate(kind string, input io.Reader, output io.Writer) int {
	var facts any
	var err error
	switch kind {
	case "nginx", "openssh", "openssl":
		var reply configurationReply
		reply.Facts, reply.Partial, err = host.InspectConfiguration(input, kind)
		facts = reply
	case "dpkg":
		facts, err = host.InspectDPKGStatus(input)
	case "process-maps":
		facts, err = host.InspectProcessMaps(input)
	case "elf":
		facts, err = host.InspectELFLibraries(input)
	case "certificate":
		facts, err = host.InspectCertificates(input)
	case "public-key":
		facts, err = host.InspectPublicKey(input)
	default:
		return parserUnavailable
	}
	switch {
	case err == nil:
		if json.NewEncoder(output).Encode(facts) != nil {
			return parserUnavailable
		}
		return parserOK
	case isAny(err, host.ErrCertificateFormat, host.ErrPublicKeyFormat, host.ErrELFFormat, host.ErrProcessMapsFormat):
		return parserMalformed
	case isAny(err, host.ErrCertificateSize, host.ErrPublicKeySize, host.ErrELFSize,
		host.ErrConfigurationSize, host.ErrPackageDatabaseSize, host.ErrProcessMapsSize):
		return parserOversize
	default:
		return parserReadFailed
	}
}

type parserReply struct{ buffer bytes.Buffer }

func (b *parserReply) Write(p []byte) (int, error) {
	if len(p) > maxParserReply-b.buffer.Len() {
		return 0, errors.New("parser response exceeds limit")
	}
	return b.buffer.Write(p)
}

func invokeParser(ctx context.Context, executable, kind string, input io.Reader, limit int64, facts any) int {
	// Read at most one byte past the detector cap to detect overflow and
	// ensure the subprocess cannot cause unbounded upstream reads.
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return parserReadFailed
	}
	if int64(len(data)) > limit {
		return parserOversize
	}
	return invokeParserBytes(ctx, executable, kind, data, facts)
}

func invokeParserBytes(ctx context.Context, executable, kind string, data []byte, facts any) int {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reply, code := invokeParserProcess(ctx, executable, kind, data)
	if code == parserUnavailable && ctx.Err() == nil {
		reply, code = invokeParserProcess(ctx, executable, kind, data)
	}
	if code != parserOK {
		return code
	}
	decoder := json.NewDecoder(bytes.NewReader(reply))
	decoder.DisallowUnknownFields()
	if decoder.Decode(facts) != nil || decoder.Decode(new(any)) != io.EOF {
		return parserUnavailable
	}
	return parserOK
}

func invokeParserProcess(ctx context.Context, executable, kind string, data []byte) ([]byte, int) {
	command := exec.CommandContext(ctx, executable, "--internal-parser", kind) //nolint:gosec // re-executes this collector binary; kind is a fixed name.
	command.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=32MiB"}
	command.Stdin = bytes.NewReader(data)
	var output parserReply
	command.Stdout = &output
	command.WaitDelay = time.Second
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case parserMalformed, parserOversize, parserReadFailed:
				return nil, exit.ExitCode()
			}
		}
		return nil, parserUnavailable
	}
	return output.buffer.Bytes(), parserOK
}

//nolint:gocognit // sets up each parser kind with its own limits in one place.
func workerParsers(executable string) host.CryptoParsers {
	return host.CryptoParsers{
		Configuration: func(ctx context.Context, input io.Reader, dialect string) ([]host.ConfigurationMetadata, bool, error) {
			var reply configurationReply
			switch invokeParser(ctx, executable, dialect, input, host.MaxConfigurationInput, &reply) {
			case parserOK:
				for _, fact := range reply.Facts {
					if !host.KnownConfiguration(dialect, fact) {
						return nil, false, host.ErrConfigurationRead
					}
				}
				return reply.Facts, reply.Partial, nil
			case parserOversize:
				return nil, false, host.ErrConfigurationSize
			}
			return nil, false, host.ErrConfigurationRead
		},
		Packages: func(ctx context.Context, input io.Reader) ([]host.PackageMetadata, error) {
			var facts []host.PackageMetadata
			switch invokeParser(ctx, executable, "dpkg", input, host.MaxPackageDatabaseInput, &facts) {
			case parserOK:
				for _, fact := range facts {
					if !host.KnownPackageName(fact.Name) {
						return nil, host.ErrPackageDatabaseRead
					}
				}
				return facts, nil
			case parserOversize:
				return nil, host.ErrPackageDatabaseSize
			}
			return nil, host.ErrPackageDatabaseRead
		},
		ProcessMaps: func(ctx context.Context, input io.Reader) ([]host.LibraryMetadata, error) {
			return workerLibraries(ctx, executable, "process-maps", input, host.MaxProcessMapsInput,
				host.ErrProcessMapsRead, host.ErrProcessMapsFormat, host.ErrProcessMapsSize)
		},
		ELF: func(ctx context.Context, input io.Reader) ([]host.LibraryMetadata, error) {
			return workerLibraries(ctx, executable, "elf", input, host.MaxELFInput,
				host.ErrELFRead, host.ErrELFFormat, host.ErrELFSize)
		},
		Certificates: certificateWorker(executable),
		PublicKey: func(ctx context.Context, input io.Reader) (host.PublicKeyMetadata, error) {
			var fact host.PublicKeyMetadata
			switch invokeParser(ctx, executable, "public-key", input, host.MaxPublicKeyInput, &fact) {
			case parserOK:
				if validKeyFields(fact.Algorithm, fact.KeyBits, fact.Curve) {
					return fact, nil
				}
			case parserMalformed:
				return fact, host.ErrPublicKeyFormat
			case parserOversize:
				return fact, host.ErrPublicKeySize
			}
			return host.PublicKeyMetadata{}, host.ErrPublicKeyRead
		},
	}
}

// certificateWorker is scoped to one serial standalone scan. It retains only
// validated metadata for the last small successful batch. File locations,
// bytes, and failed parser responses are never cached.
func certificateWorker(executable string) func(context.Context, io.Reader) ([]host.CertificateMetadata, error) {
	return cachedCertificateParser(func(ctx context.Context, data []byte, facts *[]host.CertificateMetadata) int {
		return invokeParserBytes(ctx, executable, "certificate", data, facts)
	})
}

//nolint:gocognit // sets up each parser kind with its own limits in one place.
func cachedCertificateParser(invoke func(context.Context, []byte, *[]host.CertificateMetadata) int) func(context.Context, io.Reader) ([]host.CertificateMetadata, error) {
	var previousDigest [sha256.Size]byte
	var previousFacts []host.CertificateMetadata
	return func(ctx context.Context, input io.Reader) ([]host.CertificateMetadata, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(input, host.MaxCertificateInput+1))
		if err != nil {
			return nil, host.ErrCertificateRead
		}
		if len(data) > host.MaxCertificateInput {
			return nil, host.ErrCertificateSize
		}
		digest := sha256.Sum256(data)
		if len(previousFacts) != 0 && digest == previousDigest {
			return previousFacts, nil
		}
		var facts []host.CertificateMetadata
		switch invoke(ctx, data, &facts) {
		case parserOK:
			if len(facts) == 0 {
				return nil, host.ErrCertificateRead
			}
			for _, fact := range facts {
				if !validKeyFields(fact.Algorithm, fact.KeyBits, fact.Curve) || !host.ValidIssuerSignature(fact.IssuerSignature) {
					return nil, host.ErrCertificateRead
				}
			}
			if len(facts) <= 8 {
				previousDigest, previousFacts = digest, facts
			}
			return facts, nil
		case parserMalformed:
			return nil, host.ErrCertificateFormat
		case parserOversize:
			return nil, host.ErrCertificateSize
		default:
			return nil, host.ErrCertificateRead
		}
	}
}

func workerLibraries(ctx context.Context, executable, kind string, input io.Reader, limit int64, readErr, formatErr, sizeErr error) ([]host.LibraryMetadata, error) {
	var facts []host.LibraryMetadata
	switch invokeParser(ctx, executable, kind, input, limit, &facts) {
	case parserOK:
		for _, fact := range facts {
			if !host.KnownLibraryName(fact.Name) {
				return nil, readErr
			}
		}
		return facts, nil
	case parserMalformed:
		return nil, formatErr
	case parserOversize:
		return nil, sizeErr
	default:
		return nil, readErr
	}
}

func validKeyFields(algorithm string, bits *int, curve *string) bool {
	switch algorithm {
	case "RSA":
		return bits != nil && *bits > 0 && *bits <= 1<<20 && curve == nil
	case "ECDSA":
		if bits == nil || curve == nil {
			return false
		}
		switch *curve {
		case "P-224":
			return *bits == 224
		case "P-256":
			return *bits == 256
		case "P-384":
			return *bits == 384
		case "P-521":
			return *bits == 521
		}
	case "Ed25519", "DSA", "0":
		return bits == nil && curve == nil
	}
	return false
}

// isAny reports whether err is, or wraps, one of targets.
func isAny(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
