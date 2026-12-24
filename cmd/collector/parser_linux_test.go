//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--internal-certificate-batch" {
		os.Exit(serveCertificateBatch(os.Stdin, os.Stdout))
	}
	if len(os.Args) == 3 && os.Args[1] == "--internal-parser" {
		os.Exit(parseInWorker(os.Args[2], os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

func TestStandaloneCryptoParsersUseIsolatedWorker(t *testing.T) {
	root := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-sensitive-name"}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"cert.pem": {Type: "CERTIFICATE", Bytes: der},
		"key.pem":  {Type: "PUBLIC KEY", Bytes: spki},
	} {
		if err := os.WriteFile(filepath.Join(root, name), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "dpkg"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{
		"nginx.conf":  "ssl_protocols TLSv1.3;\n# synthetic-sensitive",
		"dpkg/status": "Package: openssl\nStatus: install ok installed\nVersion: synthetic-sensitive",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(root, "duplicate.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := runWithParsers(context.Background(), []string{"-root", root, "-pid", strconv.Itoa(os.Getpid())}, &out, io.Discard, workerParsers(os.Args[0]))
	var report host.ScanReport
	if err := json.Unmarshal(out.Bytes(), &report); code != 0 || err != nil ||
		report.Outcome != "complete" || len(report.Observations) < 5 || report.Processes.Inspected != 1 || strings.Contains(out.String(), "synthetic") {
		t.Fatalf("unexpected isolated scan (%d): %s, %v", code, out.String(), err)
	}
	seen := make(map[string]bool)
	certificateLocations := make(map[string]bool)
	for _, observation := range report.Observations {
		seen[observation.Detector] = true
		if observation.Detector == "x509-certificate@1" {
			certificateLocations[observation.Locator] = true
		}
	}
	if len(certificateLocations) != 2 {
		t.Fatalf("expected separate evidence locations for identical certificates: %v", certificateLocations)
	}
	for _, detector := range []string{"x509-certificate@1", "public-key@1", "crypto-config@1", "dpkg-installed@1"} {
		if !seen[detector] {
			t.Fatalf("isolated scan omitted %s evidence", detector)
		}
	}

}

func TestCryptoParserFailureAndBudget(t *testing.T) {
	workers := workerParsers(filepath.Join(t.TempDir(), "missing"))
	if facts, err := workers.Certificates(context.Background(), strings.NewReader("synthetic-secret")); facts != nil || err != host.ErrCertificateRead {
		t.Fatalf("unexpected failed worker result: %+v, %v", facts, err)
	}
	input := strings.NewReader(strings.Repeat("x", host.MaxPublicKeyInput+2))
	if fact, err := workers.PublicKey(context.Background(), input); fact != (host.PublicKeyMetadata{}) ||
		err != host.ErrPublicKeySize || input.Len() != 1 {
		t.Fatalf("unexpected bounded worker result: %+v, %v, %d remaining", fact, err, input.Len())
	}
	var reply parserReply
	n, err := io.Copy(&reply, strings.NewReader(strings.Repeat("x", maxParserReply+1)))
	if n > maxParserReply || err == nil {
		t.Fatalf("reply cap was bypassed: wrote %d, %v", n, err)
	}
}

func TestWorkerProcessMapsReturnsOnlyAllowlistedEvidence(t *testing.T) {
	worker := workerParsers(os.Args[0])
	sample := strings.NewReader("1000-2000 r-xp 00000000 08:01 7 /synthetic-sensitive/libcrypto.so.3\n")
	facts, err := worker.ProcessMaps(context.Background(), sample)
	if err != nil || len(facts) != 1 || facts[0].Name != "libcrypto.so.3" {
		t.Fatalf("unexpected isolated map evidence: %+v, %v", facts, err)
	}
}

func BenchmarkCertificateParserOverhead(b *testing.B) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("parse-only", func(b *testing.B) {
		for b.Loop() {
			if _, err := host.InspectCertificates(bytes.NewReader(der)); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("isolated", func(b *testing.B) {
		for b.Loop() {
			var facts []host.CertificateMetadata
			if code := invokeParserBytes(context.Background(), os.Args[0], "certificate", der, &facts); code != parserOK {
				b.Fatalf("isolated parse exited with %d", code)
			}
		}
	})
	b.Run("repeated-certificate", func(b *testing.B) {
		parse := workerParsers(os.Args[0]).Certificates
		for b.Loop() {
			if _, err := parse(context.Background(), bytes.NewReader(der)); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestCertificateReuseMatchesExactBytes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	workerPath := filepath.Join(t.TempDir(), "worker")
	if err := os.Symlink(executable, workerPath); err != nil {
		t.Fatal(err)
	}
	parse := certificateWorker(workerPath)
	ctx := context.Background()
	if facts, err := parse(ctx, bytes.NewReader(der)); len(facts) != 1 || err != nil {
		t.Fatalf("first parse: got %d facts, %v", len(facts), err)
	}
	if err := os.Remove(workerPath); err != nil {
		t.Fatal(err)
	}
	if facts, err := parse(ctx, bytes.NewReader(der)); len(facts) != 1 || err != nil {
		t.Fatalf("repeated parse: got %d facts, %v", len(facts), err)
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if facts, err := parse(ctx, bytes.NewReader(pemData)); facts != nil || err != host.ErrCertificateRead {
		t.Fatalf("distinct input bypassed worker: %v, %v", facts, err)
	}
}

func TestCrashedParserWorkerIsUnavailableNotOversize(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ code, want int }{
		{2, parserUnavailable},  // Go panic or fatal runtime error
		{66, parserUnavailable}, // data race detected under -race
		{1, parserUnavailable},
		{parserOversize, parserOversize},
		{parserMalformed, parserMalformed},
		{parserReadFailed, parserReadFailed},
		{parserUnavailable, parserUnavailable},
	} {
		code, want := c.code, c.want
		script := filepath.Join(dir, "worker-"+strconv.Itoa(code))
		if err := os.WriteFile(script, []byte("#!/bin/sh\nexit "+strconv.Itoa(code)+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if _, got := invokeParserProcess(context.Background(), script, "public-key", nil); got != want {
			t.Errorf("worker exit %d classified as %d, want %d", code, got, want)
		}
	}
}

// An ML-DSA certificate, which Go 1.27 can name, must not make the parser
// boundary refuse the file that holds it.
func TestCertificateWorkerReadsBundleWithMLDSA(t *testing.T) {
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var bundle []byte
	for _, key := range []crypto.Signer{pq, classical} {
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	facts, err := certificateWorker(os.Args[0])(t.Context(), bytes.NewReader(bundle))
	if err != nil || len(facts) != 2 {
		t.Fatalf("bundle: %v, %v", facts, err)
	}
	if facts[0].Algorithm != "0" || facts[1].Algorithm != "ECDSA" {
		t.Errorf("algorithms: %q, %q", facts[0].Algorithm, facts[1].Algorithm)
	}
}
