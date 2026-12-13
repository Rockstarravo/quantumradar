//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func selfSignedPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c"}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// parseCandidate is what the isolated worker runs; here it runs in this
// process so every kind and outcome is checked directly.
func TestParseCandidateClassifiesEachKind(t *testing.T) {
	cert := selfSignedPEM(t)
	for _, tc := range []struct {
		name, kind string
		input      string
		want       int
	}{
		{"nginx", "nginx", "ssl_protocols TLSv1.3;\n", parserOK},
		{"openssh", "openssh", "Ciphers aes256-gcm@openssh.com\n", parserOK},
		{"openssl", "openssl", "MinProtocol = TLSv1.2\n", parserOK},
		{"oversize configuration", "nginx", strings.Repeat("#", host.MaxConfigurationInput+1), parserOversize},
		{"dpkg", "dpkg", "Package: openssl\nStatus: install ok installed\n", parserOK},
		{"oversize dpkg", "dpkg", strings.Repeat("x", host.MaxPackageDatabaseInput+1), parserOversize},
		{"process maps", "process-maps", "1000-2000 r-xp 00000000 08:01 7 /lib/libcrypto.so.3\n", parserOK},
		{"malformed process maps", "process-maps", "not a map line\n", parserMalformed},
		{"malformed elf", "elf", "not an ELF file", parserMalformed},
		{"certificate", "certificate", string(cert), parserOK},
		{"malformed certificate", "certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", parserMalformed},
		{"malformed public key", "public-key", "ssh-rsa !!!", parserMalformed},
		{"unknown kind", "sql", "", parserUnavailable},
	} {
		var out bytes.Buffer
		if got := parseCandidate(tc.kind, strings.NewReader(tc.input), &out); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
		if tc.want == parserOK && out.Len() == 0 {
			t.Errorf("%s: no reply", tc.name)
		}
	}
	if got := parseCandidate("certificate", bytes.NewReader(cert), failingWriter{}); got != parserUnavailable {
		t.Fatalf("an unwritable reply: %d", got)
	}
	if got := parseCandidate("dpkg", iotestErrReader{}, io.Discard); got != parserReadFailed {
		t.Fatalf("an unreadable input: %d", got)
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errors.New("unreadable") }

// stubWorker is an executable that ignores its input and answers reply
// with exit status code, as a worker might, faulty or not.
func stubWorker(t *testing.T, reply string, code int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "worker")
	script := "#!/bin/sh\n/bin/cat > /dev/null\nprintf '%s' '" + reply + "'\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// The collector checks every worker reply again, so a compromised parser
// cannot smuggle out anything beyond the allowlisted fields.
func TestWorkerRepliesAreCheckedAgain(t *testing.T) {
	ctx := context.Background()
	in := func() io.Reader { return strings.NewReader("x") }

	configuration := func(reply string, code int) error {
		_, _, err := workerParsers(stubWorker(t, reply, code)).Configuration(ctx, in(), "nginx")
		return err
	}
	if err := configuration(`{"Facts":[{"dialect":"nginx","directive":"ssl_protocols","value":"TLSv1.3"}],"Partial":false}`, 0); err != nil {
		t.Fatalf("a known configuration fact: %v", err)
	}
	for _, tc := range []struct {
		reply string
		code  int
		want  error
	}{
		{`{"Facts":[{"dialect":"nginx","directive":"server_name","value":"secret.example"}],"Partial":false}`, 0, host.ErrConfigurationRead},
		{``, parserOversize, host.ErrConfigurationSize},
		{``, parserMalformed, host.ErrConfigurationRead},
		{`{"Facts":[],"Partial":false,"Extra":1}`, 0, host.ErrConfigurationRead},
		{`{"Facts":[],"Partial":false}{}`, 0, host.ErrConfigurationRead},
	} {
		if err := configuration(tc.reply, tc.code); !errors.Is(err, tc.want) {
			t.Errorf("configuration %q exit %d: %v, want %v", tc.reply, tc.code, err, tc.want)
		}
	}

	packages := func(reply string, code int) error {
		_, err := workerParsers(stubWorker(t, reply, code)).Packages(ctx, in())
		return err
	}
	for _, tc := range []struct {
		reply string
		code  int
		want  error
	}{
		{`[{"name":"openssl"}]`, 0, nil},
		{`[{"name":"secret-internal-tool"}]`, 0, host.ErrPackageDatabaseRead},
		{``, parserOversize, host.ErrPackageDatabaseSize},
		{``, parserReadFailed, host.ErrPackageDatabaseRead},
	} {
		if err := packages(tc.reply, tc.code); !errors.Is(err, tc.want) {
			t.Errorf("packages %q exit %d: %v, want %v", tc.reply, tc.code, err, tc.want)
		}
	}

	libraries := func(reply string, code int) error {
		_, err := workerParsers(stubWorker(t, reply, code)).ELF(ctx, in())
		return err
	}
	for _, tc := range []struct {
		reply string
		code  int
		want  error
	}{
		{`[{"name":"libcrypto.so.3"}]`, 0, nil},
		{`[{"name":"/home/secret/libx.so"}]`, 0, host.ErrELFRead},
		{``, parserMalformed, host.ErrELFFormat},
		{``, parserOversize, host.ErrELFSize},
		{``, parserReadFailed, host.ErrELFRead},
	} {
		if err := libraries(tc.reply, tc.code); !errors.Is(err, tc.want) {
			t.Errorf("libraries %q exit %d: %v, want %v", tc.reply, tc.code, err, tc.want)
		}
	}

	publicKey := func(reply string, code int) error {
		_, err := workerParsers(stubWorker(t, reply, code)).PublicKey(ctx, in())
		return err
	}
	for _, tc := range []struct {
		reply string
		code  int
		want  error
	}{
		{`{"algorithm":"RSA","keyBits":3072,"curve":null}`, 0, nil},
		{`{"algorithm":"RSA","keyBits":3072,"curve":"P-256"}`, 0, host.ErrPublicKeyRead},
		{``, parserMalformed, host.ErrPublicKeyFormat},
		{``, parserOversize, host.ErrPublicKeySize},
		{``, parserReadFailed, host.ErrPublicKeyRead},
	} {
		if err := publicKey(tc.reply, tc.code); !errors.Is(err, tc.want) {
			t.Errorf("public key %q exit %d: %v, want %v", tc.reply, tc.code, err, tc.want)
		}
	}
}

func TestValidKeyFields(t *testing.T) {
	n := func(v int) *int { return &v }
	s := func(v string) *string { return &v }
	for _, tc := range []struct {
		algorithm string
		bits      *int
		curve     *string
		want      bool
	}{
		{"RSA", n(2048), nil, true},
		{"RSA", nil, nil, false},
		{"RSA", n(0), nil, false},
		{"RSA", n(1<<20 + 1), nil, false},
		{"RSA", n(2048), s("P-256"), false},
		{"ECDSA", n(224), s("P-224"), true},
		{"ECDSA", n(256), s("P-256"), true},
		{"ECDSA", n(384), s("P-384"), true},
		{"ECDSA", n(521), s("P-521"), true},
		{"ECDSA", n(256), s("P-384"), false},
		{"ECDSA", n(256), s("brainpool"), false},
		{"ECDSA", nil, s("P-256"), false},
		{"ECDSA", n(256), nil, false},
		{"Ed25519", nil, nil, true},
		{"DSA", nil, nil, true},
		{"0", nil, nil, true},
		{"Ed25519", n(256), nil, false},
		{"ML-DSA", nil, nil, false},
	} {
		if got := validKeyFields(tc.algorithm, tc.bits, tc.curve); got != tc.want {
			t.Errorf("%s %v %v: %v", tc.algorithm, tc.bits, tc.curve, got)
		}
	}
}

func TestCachedCertificateParserOutcomes(t *testing.T) {
	ctx := context.Background()
	answer := func(code int, facts []host.CertificateMetadata) func(context.Context, []byte, *[]host.CertificateMetadata) int {
		return func(_ context.Context, _ []byte, out *[]host.CertificateMetadata) int {
			*out = facts
			return code
		}
	}
	bits := 256
	curve := "P-256"
	good := []host.CertificateMetadata{{Algorithm: "ECDSA", KeyBits: &bits, Curve: &curve}}
	for _, tc := range []struct {
		name  string
		code  int
		facts []host.CertificateMetadata
		want  error
	}{
		{"facts", parserOK, good, nil},
		{"no facts", parserOK, nil, host.ErrCertificateRead},
		{"invalid fields", parserOK, []host.CertificateMetadata{{Algorithm: "RSA"}}, host.ErrCertificateRead},
		{"malformed", parserMalformed, nil, host.ErrCertificateFormat},
		{"oversize", parserOversize, nil, host.ErrCertificateSize},
		{"unavailable", parserUnavailable, nil, host.ErrCertificateRead},
	} {
		if _, err := cachedCertificateParser(answer(tc.code, tc.facts))(ctx, strings.NewReader("c")); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	parse := cachedCertificateParser(answer(parserOK, good))
	if _, err := parse(ctx, iotestErrReader{}); !errors.Is(err, host.ErrCertificateRead) {
		t.Fatalf("an unreadable input: %v", err)
	}
	if _, err := parse(ctx, strings.NewReader(strings.Repeat("x", host.MaxCertificateInput+1))); !errors.Is(err, host.ErrCertificateSize) {
		t.Fatalf("an oversize input: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := parse(cancelled, strings.NewReader("c")); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled scan: %v", err)
	}
}

func TestInvokeParserBoundsItsInput(t *testing.T) {
	var facts []host.PackageMetadata
	if got := invokeParser(context.Background(), "unused", "dpkg", iotestErrReader{}, 10, &facts); got != parserReadFailed {
		t.Fatalf("an unreadable input: %d", got)
	}
	if got := invokeParser(context.Background(), "unused", "dpkg", strings.NewReader("12345678901"), 10, &facts); got != parserOversize {
		t.Fatalf("an oversize input: %d", got)
	}
}

func frame(data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	return append(out, data...)
}

// serveFrames is the certificate batch worker's loop, run here in this
// process: every frame gets a status and a reply, and anything malformed
// ends the worker.
func TestServeFramesAnswersEachFrame(t *testing.T) {
	cert := selfSignedPEM(t)
	var out bytes.Buffer
	in := append(frame(cert), frame([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))...)
	if code := serveFrames(bytes.NewReader(in), &out); code != parserOK {
		t.Fatalf("two frames: %d", code)
	}
	reply := out.Bytes()
	if reply[0] != parserOK {
		t.Fatalf("first frame: status %d", reply[0])
	}
	n := binary.BigEndian.Uint32(reply[1:5])
	second := reply[5+n:]
	if second[0] != parserMalformed || binary.BigEndian.Uint32(second[1:5]) != 0 {
		t.Fatalf("second frame: %v", second)
	}

	oversize := binary.BigEndian.AppendUint32(nil, host.MaxCertificateInput+1)
	for name, input := range map[string][]byte{
		"a cut-off length":  {0, 0},
		"an oversize frame": oversize,
		"a cut-off frame":   append(binary.BigEndian.AppendUint32(nil, 100), []byte("short")...),
	} {
		if code := serveFrames(bytes.NewReader(input), io.Discard); code != parserUnavailable {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := serveFrames(bytes.NewReader(frame(cert)), failingWriter{}); code != parserUnavailable {
		t.Fatalf("an unwritable reply: %d", code)
	}
	// A batch ends after its fixed number of frames, whatever follows.
	var many []byte
	for range certificateBatchSize + 1 {
		many = append(many, frame([]byte("x"))...)
	}
	var counted bytes.Buffer
	if code := serveFrames(bytes.NewReader(many), &counted); code != parserOK || counted.Len() != certificateBatchSize*5 {
		t.Fatalf("a full batch: %d, %d bytes", code, counted.Len())
	}
}

// The worker entry points restrict themselves before reading anything: when
// the restriction fails they answer unavailable and leave the input unread.
// The restriction itself is replaced here, since applying it would confine
// this test process; the child tests apply the real one.
func TestWorkersServeNothingUnrestricted(t *testing.T) {
	cert := selfSignedPEM(t)
	for _, restricted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restricted=%v", restricted), func(t *testing.T) {
			saved := restrictWorker
			t.Cleanup(func() { restrictWorker = saved })
			restrictWorker = func() bool { return restricted }

			batchIn := bytes.NewReader(frame(cert))
			var batchOut bytes.Buffer
			code := serveCertificateBatch(batchIn, &batchOut)
			singleIn := bytes.NewReader(cert)
			var singleOut bytes.Buffer
			single := parseInWorker("certificate", singleIn, &singleOut)
			if !restricted {
				if code != parserUnavailable || single != parserUnavailable || batchIn.Len() == 0 || singleIn.Len() == 0 ||
					batchOut.Len() != 0 || singleOut.Len() != 0 {
					t.Fatalf("unrestricted worker served: %d %d", code, single)
				}
				return
			}
			if code != parserOK || single != parserOK || batchOut.Len() == 0 || singleOut.Len() == 0 {
				t.Fatalf("restricted worker did not serve: %d %d", code, single)
			}
		})
	}
}
