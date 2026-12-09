package contracts

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const validStart = `{"assetId":"11111111-1111-4111-8111-111111111111","scopeId":"22222222-2222-4222-8222-222222222222","revision":1,"contractVersion":1,"mode":"full","source":"host","commit":null,"startedAt":"2026-12-07T00:00:00Z"}`

func TestCanonicalDigestIgnoresKeyOrderAndWhitespace(t *testing.T) {
	reordered := `{ "startedAt":"2026-12-07T00:00:00Z", "commit":null, "source":"host", "mode":"full",
		"contractVersion":1, "revision":1, "scopeId":"22222222-2222-4222-8222-222222222222", "assetId":"11111111-1111-4111-8111-111111111111" }`
	a, err := Parse([]byte(validStart))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(reordered))
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest {
		t.Fatal("semantically identical bodies produced different digests")
	}
	c, _ := Parse([]byte(strings.Replace(validStart, `"revision":1`, `"revision":2`, 1)))
	if a.Digest == c.Digest {
		t.Fatal("different content produced the same digest")
	}
}

func TestCanonicalFormMatchesRFC8785ForSupportedValues(t *testing.T) {
	tree, err := parseStrict([]byte(`{"b":[true,false,null,-0,10],"a":"\u0007\n\"é","é":1,"z":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := canonicalize(&buf, tree); err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":\"\\u0007\\n\\\"é\",\"b\":[true,false,null,0,10],\"z\":{},\"é\":1}"
	if buf.String() != want {
		t.Fatalf("canonical form\n got %s\nwant %s", buf.String(), want)
	}
}

func TestStrictParsingRejections(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate key": `{"a":1,"a":1}`,
		"nested dup":    `{"a":{"b":1,"b":2}}`,
		"trailing data": `{"a":1} {}`,
		"fraction":      `{"a":1.5}`,
		"exponent":      `{"a":1e3}`,
		"beyond 2^53":   `{"a":9007199254740993}`,
		"invalid utf8":  "{\"a\":\"\xff\"}",
		"too deep":      strings.Repeat("[", 40) + strings.Repeat("]", 40),
		"malformed":     `{"a":`,
		"empty":         ``,
	} {
		if _, err := Parse([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", name, err)
		}
	}
}

func TestScanStartValidation(t *testing.T) {
	if _, _, err := DecodeScanStart([]byte(validStart)); err != nil {
		t.Fatalf("valid start rejected: %v", err)
	}
	for name, body := range map[string]string{
		"unknown field":      strings.Replace(validStart, `"mode"`, `"extra":1,"mode"`, 1),
		"missing nullable":   strings.Replace(validStart, `"commit":null,`, ``, 1),
		"git without commit": strings.Replace(validStart, `"source":"host"`, `"source":"git"`, 1),
		"bad contract":       strings.Replace(validStart, `"contractVersion":1`, `"contractVersion":2`, 1),
		"bad uuid":           strings.Replace(validStart, `11111111-1111`, `XXXXXXXX-1111`, 1),
		"bad time":           strings.Replace(validStart, `2026-12-07T00:00:00Z`, `yesterday`, 1),
		"bad commit":         strings.Replace(validStart, `"commit":null`, `"commit":"abc"`, 1),
		"wrong type":         strings.Replace(validStart, `"revision":1`, `"revision":"1"`, 1),
	} {
		if _, _, err := DecodeScanStart([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", name, err)
		}
	}
}

const validObservation = `{"detector":"x509","detectorVersion":"1","artifactKind":"certificate","source":"host","locator":"loc-1","line":null,"observedAt":"2026-12-07T00:00:00Z","evidenceType":"public_metadata","confidence":"high","algorithm":"RSA","purpose":"signature","keyBits":2048,"curve":null,"library":null,"libraryVersion":null}`

func TestBatchValidation(t *testing.T) {
	batch, _, err := DecodeBatch([]byte(`{"observations":[` + validObservation + `]}`))
	if err != nil || len(batch.Observations) != 1 || *batch.Observations[0].KeyBits != 2048 {
		t.Fatalf("valid batch rejected: %v", err)
	}
	if _, _, err := DecodeBatch([]byte(`{"observations":[]}`)); err != nil {
		t.Fatalf("empty batch rejected: %v", err)
	}
	module := strings.Replace(validObservation, `"library":null`, `"library":"golang.org/x/crypto"`, 1)
	if batch, _, err := DecodeBatch([]byte(`{"observations":[` + module + `]}`)); err != nil || *batch.Observations[0].Library != "golang.org/x/crypto" {
		t.Fatalf("module path library rejected: %v", err)
	}
	many := strings.Repeat(validObservation+",", MaxBatchObservations) + validObservation
	for name, body := range map[string]string{
		"missing null fact": strings.Replace(validObservation, `"curve":null,`, ``, 1),
		"bad evidence":      strings.Replace(validObservation, `public_metadata`, `runtime`, 1),
		"bad locator":       strings.Replace(validObservation, `loc-1`, `/etc/ssl/private`, 1),
		"negative line":     strings.Replace(validObservation, `"line":null`, `"line":-1`, 1),
		"bad purpose":       strings.Replace(validObservation, `"signature"`, `"magic"`, 1),
		"library slash":     strings.Replace(validObservation, `"library":null`, `"library":"/x"`, 1),
		"library segment":   strings.Replace(validObservation, `"library":null`, `"library":"a//b"`, 1),
		"library trailing":  strings.Replace(validObservation, `"library":null`, `"library":"a/"`, 1),
		"library long":      strings.Replace(validObservation, `"library":null`, `"library":"`+strings.Repeat("a/", 48)+`a"`, 1),
		"version slash":     strings.Replace(validObservation, `"libraryVersion":null`, `"libraryVersion":"a/b"`, 1),
	} {
		if _, _, err := DecodeBatch([]byte(`{"observations":[` + body + `]}`)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", name, err)
		}
	}
	if _, _, err := DecodeBatch([]byte(`{"observations":[` + many + `]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized batch accepted: %v", err)
	}
	if _, _, err := DecodeBatch([]byte(`{"observations":null}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("null observations accepted: %v", err)
	}
}

const unit = `{"detector":"x509","detectorVersion":"1","eligible":10,"visited":8,"skipped":2,"inaccessible":0,"unsupported":0,"budgetExceeded":0}`

func TestFinalizeCoverageRules(t *testing.T) {
	complete := `{"batchCount":1,"outcome":"complete","finishedAt":"2026-12-07T00:00:00Z","coverage":[` + unit + `],"omissions":["excluded"]}`
	if _, _, err := DecodeFinalize([]byte(complete)); err != nil {
		t.Fatalf("valid finalization rejected: %v", err)
	}
	partialUnknown := strings.Replace(strings.Replace(complete, `"eligible":10`, `"eligible":null`, 1), `complete`, `partial`, 1)
	if _, _, err := DecodeFinalize([]byte(partialUnknown)); err != nil {
		t.Fatalf("partial with unknown eligible rejected: %v", err)
	}
	for name, body := range map[string]string{
		"sum mismatch":          strings.Replace(complete, `"eligible":10`, `"eligible":11`, 1),
		"complete unknown":      strings.Replace(complete, `"eligible":10`, `"eligible":null`, 1),
		"complete inaccessible": strings.Replace(strings.Replace(complete, `"skipped":2`, `"skipped":1`, 1), `"inaccessible":0`, `"inaccessible":1`, 1),
		"complete omission":     strings.Replace(complete, `"excluded"`, `"budget"`, 1),
		"duplicate detector":    strings.Replace(complete, unit, unit+","+unit, 1),
		"unknown omission":      strings.Replace(complete, `"excluded"`, `"mystery"`, 1),
		"batch count range":     strings.Replace(complete, `"batchCount":1`, `"batchCount":100001`, 1),
	} {
		if _, _, err := DecodeFinalize([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", name, err)
		}
	}
}

func TestEnrollmentAndHeartbeatValidation(t *testing.T) {
	if _, _, err := DecodeEnrollment([]byte(`{"authorization":"tok","csr":"pem","version":"1.0.0"}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeEnrollment([]byte(`{"authorization":"","csr":"pem","version":"1.0.0"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty authorization accepted")
	}
	if _, _, err := DecodeHeartbeat([]byte(`{"version":"1","capabilities":["x509:1"],"spoolBytes":0,"lastScanId":null}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeHeartbeat([]byte(`{"version":"1","capabilities":["x509:1"],"spoolBytes":-1,"lastScanId":null}`)); !errors.Is(err, ErrInvalid) {
		t.Fatal("negative spool accepted")
	}
}
