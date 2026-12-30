//go:build linux

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

// noted scans the roots and returns the scan with its note, after sending
// both through the server's own decoder.
func noted(t *testing.T, ctx context.Context, limit scanLimits, detectors []string, roots ...agent.Root) (host.WireScan, *contracts.ScanNote) { //nolint:revive // t comes first in every helper.
	t.Helper()
	tgt := target{roots: roots, detectors: detectors}
	wire, folders := scanRoots(ctx, tgt, [32]byte{1}, host.CryptoParsers{}, limit)
	note := scanNote(tgt, folders, wire)
	body, err := json.Marshal(contracts.Finalize{Outcome: wire.Outcome, FinishedAt: "2026-12-30T00:00:00Z", Coverage: wire.Coverage, Omissions: wire.Omissions, Note: note})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := contracts.DecodeFinalize(body); err != nil {
		t.Fatalf("the server refuses the scan: %v\n%s", err, body)
	}
	if (wire.Outcome == "complete") != note.Complete() {
		t.Fatalf("outcome %s with note %s", wire.Outcome, body)
	}
	return wire, note
}

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// enormous is a certificate whose RSA key is larger than the protocol's
// largest key size, so it cannot be reported.
func enormous(t *testing.T) string {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := new(big.Int).SetBit(big.NewInt(1), 1_000_100, 1)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(1_900_000_000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &rsa.PublicKey{N: n, E: 65537}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Every reason a note can give, each from a real folder.
func TestNoteGivesEveryReasonForSkipping(t *testing.T) {
	cert := string(selfSignedPEM(t))
	small := scanLimits{results: 100, entries: 100, depth: 3, bytes: 4 << 20}
	expired, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel()
	stopped, stop := context.WithCancel(context.Background())
	stop()
	for reason, c := range map[string]struct {
		fill  func(t *testing.T, dir string)
		limit func(*scanLimits)
		ctx   context.Context
		state string
		count int64
		drop  string // leave this file out by policy
	}{
		contracts.SkipLinks: {count: 2, fill: func(t *testing.T, dir string) {
			for _, name := range []string{"one.pem", "two"} {
				if err := os.Symlink("a.pem", filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		}},
		contracts.SkipSpecial: {fill: func(t *testing.T, dir string) {
			if err := unix.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		contracts.SkipNoAccess: {fill: func(t *testing.T, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			put(t, dir, "closed.pem", cert)
			put(t, dir, "closed.txt", "of a type no detector reads, so it is passed over")
			for _, name := range []string{"closed.pem", "closed.txt"} {
				if err := os.Chmod(filepath.Join(dir, name), 0); err != nil {
					t.Fatal(err)
				}
			}
		}},
		contracts.SkipExcluded:   {drop: "b.pem", fill: func(t *testing.T, dir string) { put(t, dir, "b.pem", cert) }},
		contracts.SkipTooLarge:   {fill: func(t *testing.T, dir string) { put(t, dir, "b.pem", strings.Repeat("a", host.MaxCertificateInput+1)) }},
		contracts.SkipUnreadable: {fill: func(t *testing.T, dir string) { put(t, dir, "b.pem", "not a certificate") }},
		contracts.SkipPartlyRead: {fill: func(t *testing.T, dir string) {
			put(t, dir, "nginx.conf", "include other.conf;\nssl_protocols TLSv1.3;\n")
		}},
		contracts.SkipNotReported: {fill: func(t *testing.T, dir string) { put(t, dir, "b.pem", enormous(t)) }},
		contracts.SkipEntries: {limit: func(l *scanLimits) { l.entries = 2 }, fill: func(t *testing.T, dir string) {
			put(t, dir, "one.txt", "")
			put(t, dir, "two.txt", "")
		}},
		contracts.SkipDepth:   {limit: func(l *scanLimits) { l.depth = 1 }, fill: func(t *testing.T, dir string) { put(t, dir, "1/2/b.pem", cert) }},
		contracts.SkipBytes:   {limit: func(l *scanLimits) { l.bytes = 40 }, fill: func(*testing.T, string) {}},
		contracts.SkipResults: {limit: func(l *scanLimits) { l.results = 1 }, fill: func(t *testing.T, dir string) { put(t, dir, "b.pem", cert) }},
		contracts.SkipTime:    {ctx: expired, state: contracts.FolderNotReached, fill: func(*testing.T, string) {}},
		contracts.SkipStopped: {ctx: stopped, state: contracts.FolderNotReached, fill: func(*testing.T, string) {}},
	} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			put(t, dir, "a.pem", cert)
			c.fill(t, dir)
			limit, ctx, root := small, context.Background(), chosen("etc", dir)
			if c.limit != nil {
				c.limit(&limit)
			}
			if c.ctx != nil {
				ctx = c.ctx
			}
			if c.drop != "" {
				root.Exclude = []string{c.drop}
			}
			wire, note := noted(t, ctx, limit, nil, root)
			want := []contracts.NoteSkip{{Reason: reason, Count: max(c.count, 1)}}
			state := c.state
			if state == "" {
				state = contracts.FolderPartial
			}
			if wire.Outcome != "partial" || !slices.Equal(note.Skipped, want) || note.Folders[0].State != state {
				t.Fatalf("outcome %s, skipped %+v, folders %+v", wire.Outcome, note.Skipped, note.Folders)
			}
		})
	}
	t.Run(contracts.SkipMounts, func(t *testing.T) {
		// /dev holds other file systems, such as /dev/pts. It is read with
		// the standard limits: a runner's /dev has more than the small
		// limits' 100 entries, and the walk could stop before /dev/pts.
		var dev, pts unix.Stat_t
		if unix.Stat("/dev", &dev) != nil || unix.Stat("/dev/pts", &pts) != nil || dev.Dev == pts.Dev {
			t.Skip("/dev/pts is not a mount here")
		}
		_, note := noted(t, context.Background(), standardLimits, nil, chosen("dev", "/dev"))
		if !slices.ContainsFunc(note.Skipped, func(s contracts.NoteSkip) bool { return s.Reason == contracts.SkipMounts && s.Count > 0 }) {
			t.Fatalf("skipped %+v", note.Skipped)
		}
	})
	if len(contracts.SkipReasons) != 15 {
		t.Fatal("a reason was added: give it a case here")
	}
}

// Files are read by their standard type. The same certificate under other
// names is passed over, which the note says without calling the scan partial.
func TestNoteCountsFilesOfOtherTypes(t *testing.T) {
	dir, cert := t.TempDir(), string(selfSignedPEM(t))
	for _, name := range []string{"abc.crt", "abc.cert", "abc.txt"} {
		put(t, dir, name, cert)
	}
	wire, note := noted(t, context.Background(), standardLimits, []string{"x509-certificate", "dpkg-installed"}, chosen("etc", dir))
	if wire.Outcome != "complete" || len(wire.Observations) != 1 || note.PassedOver != 2 || note.Folders[0].State != contracts.FolderRead {
		t.Fatalf("scan %+v, note %+v", wire, note)
	}
	want := []contracts.NoteDetector{
		{Detector: "x509-certificate", Reads: []string{".crt", ".cer", ".pem", ".der"}, Files: 1},
		// No package database was met: packages were not checked.
		{Detector: "dpkg-installed", Reads: []string{"the dpkg database"}, Files: 0},
	}
	got, _ := json.Marshal(note.Detectors)
	expected, _ := json.Marshal(want)
	if string(got) != string(expected) || !slices.Equal(note.NotLookedFor, []string{"public-key", "crypto-config", "elf-needed", "proc-maps"}) {
		t.Fatalf("detectors %s, not looked for %v", got, note.NotLookedFor)
	}
}

// What only an unchosen detector reads is neither skipped nor a reason for
// a partial scan.
func TestNoteLeavesOutWhatNobodyAskedFor(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "a.pem", string(selfSignedPEM(t)))
	put(t, dir, "nginx.conf", "include other.conf;\n")
	put(t, dir, "broken.pub", "not a key")
	put(t, dir, "broken.elf", "\x7fELF, but no more")
	if os.Geteuid() != 0 {
		put(t, dir, "closed.pub", "")
		if err := os.Chmod(filepath.Join(dir, "closed.pub"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if wire, note := noted(t, context.Background(), standardLimits, []string{"x509-certificate"}, chosen("etc", dir)); wire.Outcome != "complete" || len(wire.Coverage) != 1 {
		t.Fatalf("certificates only: %+v, note %+v", wire, note)
	}
	if wire, note := noted(t, context.Background(), standardLimits, nil, chosen("etc", dir)); wire.Outcome != "partial" || len(note.Skipped) < 2 {
		t.Fatalf("everything: %+v, note %+v", wire, note)
	}
}

func TestNoteSaysHowFarEachFolderGot(t *testing.T) {
	dir := t.TempDir()
	cert := string(selfSignedPEM(t))
	put(t, dir, "good/a.pem", cert)
	put(t, dir, "poor/a.pem", "broken")
	gone := agent.Root{Handle: "gone", Selector: agent.Selector{Root: filepath.Join(dir, "gone"), Default: true}, Absent: true}
	same := agent.Root{Handle: "same", Selector: agent.Selector{Root: filepath.Join(dir, "link"), Default: true}, SameAs: "good"}
	good, poor := chosen("good", filepath.Join(dir, "good")), chosen("poor", filepath.Join(dir, "poor"))
	states := func(n *contracts.ScanNote) string {
		var out []string
		for _, f := range n.Folders {
			out = append(out, f.Name+" "+f.State)
		}
		return strings.Join(out, ", ")
	}
	wire, note := noted(t, context.Background(), standardLimits, nil, gone, good, same)
	if wire.Outcome != "complete" || len(wire.Observations) != 1 || states(note) != "gone absent, good read, same same" || *note.Folders[2].SameAs != "good" {
		t.Fatalf("defaults: %s, %s", wire.Outcome, states(note))
	}
	wire, note = noted(t, context.Background(), standardLimits, nil, good, poor)
	if wire.Outcome != "partial" || states(note) != "good read, poor partial" {
		t.Fatalf("one poor: %s, %s", wire.Outcome, states(note))
	}
	// A folder someone chose that cannot be opened fails the scan, by name.
	wire, note = noted(t, context.Background(), standardLimits, nil, good, chosen("typo", filepath.Join(dir, "typo")))
	if wire.Outcome != "failed" || states(note) != "good read, typo failed" || !slices.Equal(notOpened(note), []string{"typo"}) {
		t.Fatalf("typo: %s, %s", wire.Outcome, states(note))
	}
	// A host with none of the default folders has not been checked.
	wire, folders := scanRoots(context.Background(), target{roots: []agent.Root{gone}}, [32]byte{}, host.CryptoParsers{}, standardLimits)
	if wire.Outcome != "partial" || folders[0].State != contracts.FolderAbsent {
		t.Fatalf("nothing there: %+v", wire)
	}
}

// The same file of two certificates under two folders is four things to
// find, each with a locator of its own, the same in every scan.
func TestCertificatesKeepTheirOwnLocatorsAcrossFolders(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	bundle := string(selfSignedPEM(t)) + string(selfSignedPEM(t))
	put(t, a, "chain.pem", bundle)
	put(t, b, "chain.pem", bundle)
	locators := func() []string {
		wire, _ := noted(t, context.Background(), standardLimits, nil, chosen("a", a), chosen("b", b))
		var out []string
		for _, o := range wire.Observations {
			out = append(out, o.Locator)
		}
		slices.Sort(out)
		return out
	}
	first := locators()
	if len(slices.Compact(slices.Clone(first))) != 4 || !slices.Equal(first, locators()) {
		t.Fatalf("locators %v, then %v", first, locators())
	}
}
