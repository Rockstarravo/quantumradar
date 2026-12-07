//go:build linux

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

func TestCertificateBatchSeparatesFramesAndRotates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	batch := certificateBatch{executable: os.Args[0]}
	t.Cleanup(batch.close)
	ctx := context.Background()
	var facts []host.CertificateMetadata
	if code := batch.parse(ctx, []byte("synthetic-invalid"), &facts); code != parserMalformed || facts != nil {
		t.Fatalf("malformed frame returned %d with %d facts", code, len(facts))
	}
	first := batch.command
	for i := 1; i <= certificateBatchSize; i++ {
		facts = nil
		if code := batch.parse(ctx, der, &facts); code != parserOK || len(facts) != 1 || facts[0].Algorithm != "ECDSA" {
			t.Fatalf("frame %d returned %d with %d facts", i, code, len(facts))
		}
		if i < certificateBatchSize-1 && batch.command != first {
			t.Fatalf("worker recycled early at frame %d", i)
		}
		if i == certificateBatchSize-1 && batch.command != nil {
			t.Fatal("worker remained open after its frame budget")
		}
	}
	if batch.command == first || batch.command == nil {
		t.Fatal("worker did not restart after frame budget")
	}
}

func TestCertificateBatchUnavailabilityClosesWorker(t *testing.T) {
	batch := certificateBatch{executable: os.Args[0]}
	t.Cleanup(batch.close)
	if err := batch.start(); err != nil {
		t.Fatal(err)
	}
	if err := batch.command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var facts []host.CertificateMetadata
	if code := batch.parseOnce(context.Background(), []byte("invalid"), &facts); code != parserUnavailable || batch.command != nil {
		t.Fatalf("process failure was not contained: code %d", code)
	}
	if err := batch.start(); err != nil {
		t.Fatal(err)
	}
	if err := batch.command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if code := batch.parse(context.Background(), []byte("invalid"), &facts); code != parserMalformed {
		t.Fatalf("fresh worker did not retry the failed frame: code %d", code)
	}
}
