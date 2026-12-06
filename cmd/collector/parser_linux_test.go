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

	var out bytes.Buffer
	code := runWithParsers(context.Background(), []string{"-root", root, "-pid", strconv.Itoa(os.Getpid())}, &out, io.Discard, workerParsers(os.Args[0]))
	var report host.ScanReport
	if err := json.Unmarshal(out.Bytes(), &report); code != 0 || err != nil ||
		report.Outcome != "complete" || len(report.Observations) < 4 || report.Processes.Inspected != 1 || strings.Contains(out.String(), "synthetic") {
		t.Fatalf("unexpected isolated scan (%d): %s, %v", code, out.String(), err)
	}
	seen := make(map[string]bool)
	for _, observation := range report.Observations {
		seen[observation.Detector] = true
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
