//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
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
	"github.com/Rockstarravo/quantumradar/internal/inventory"
)

// enrolled returns a state directory enrolled with e and its collector ID.
func (e *managedEnv) enrolled(t *testing.T) (string, string) {
	t.Helper()
	state := stateDir(t)
	code, out, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600))
	if code != exitOK {
		t.Fatalf("enroll: %q", diag)
	}
	var r struct{ CollectorID string }
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return state, r.CollectorID
}

func lines(out string) []string { return strings.Split(strings.TrimRight(out, "\n"), "\n") }

func TestCheckReportsAReadyCollector(t *testing.T) {
	e := newManagedEnv(t)
	state, id := e.enrolled(t)
	root := filepath.Join(t.TempDir(), "synthetic-secret-root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := writePolicy(t, map[string]string{"root": root, "spare": t.TempDir()})
	check := func() (int, string, string) {
		return runCmd("check", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	}

	code, out, diag := check()
	want := []string{
		"ok    certificate: " + id + ", valid until ",
		"ok    server CA: read",
		"ok    policy: 2 folders allowed (root, spare)",
		"ok    folder root: readable",
		"ok    folder spare: readable",
		"ok    spool: no scans waiting to be sent",
		"ok    server: reached; 1 scope assigned",
		"ok    scope 22222222: due now; the next run scans it",
		"",
		"Ready to scan.",
	}
	got := lines(out)
	if code != exitOK || diag != "" || len(got) != len(want) {
		t.Fatalf("ready: %d %q %q", code, out, diag)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("line %d: got %q, want %q", i, got[i], want[i])
		}
	}
	// Folders are named by handle; their paths never appear.
	if strings.Contains(out, root) || strings.Contains(out, "synthetic-secret-root") {
		t.Fatalf("a path leaked: %q", out)
	}

	// After a scan, the scope is not due; the check says when it is.
	if code, _, diag := runCmd("managed-run", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy); code != exitOK {
		t.Fatalf("managed-run: %d %q", code, diag)
	}
	code, out, _ = check()
	_, due, found := strings.Cut(out, "ok    scope 22222222: next scan due ")
	next, err := time.Parse("2006-01-02 15:04 MST", strings.SplitN(due, "\n", 2)[0])
	if code != exitOK || !found || err != nil || !next.After(time.Now()) {
		t.Fatalf("not due: %d %q %v", code, out, err)
	}

	// The check changes nothing: no scan, no renewal, the same credentials.
	before, err := os.ReadFile(filepath.Join(state, "credentials.pem"))
	if err != nil {
		t.Fatal(err)
	}
	scans := func() (n int) {
		if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM scan").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ran := scans()
	check()
	after, _ := os.ReadFile(filepath.Join(state, "credentials.pem"))
	if string(before) != string(after) || scans() != ran {
		t.Fatalf("the check changed something: credentials kept %v, scans %d then %d", string(before) == string(after), ran, scans())
	}
}

func TestCheckExplainsWhatToFix(t *testing.T) {
	e := newManagedEnv(t)
	state, id := e.enrolled(t)

	t.Run("a scope asks for a folder the policy does not allow", func(t *testing.T) {
		policy := writePolicy(t, map[string]string{"home": t.TempDir()})
		code, out, _ := runCmd("check", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
		if code != exitPartial ||
			!strings.Contains(out, "FAIL  scope 22222222: asks for root, but policy.json allows only home; add the folder to policy.json or change the scope") ||
			!strings.HasSuffix(out, "\n1 problem to fix before this collector can scan.\n") {
			t.Fatalf("unpermitted: %d %q", code, out)
		}
	})

	t.Run("a folder is missing", func(t *testing.T) {
		policy := writePolicy(t, map[string]string{"root": filepath.Join(t.TempDir(), "gone")})
		code, out, _ := runCmd("check", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
		if code != exitPartial || !strings.Contains(out, "FAIL  folder root: does not exist on this host; fix policy.json") {
			t.Fatalf("missing folder: %d %q", code, out)
		}
	})

	t.Run("a policy file is not a folder", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		policy := writePolicy(t, map[string]string{"root": file})
		code, out, _ := runCmd("check", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
		if code != exitPartial || !strings.Contains(out, "FAIL  folder root: is not a folder this user can reach") {
			t.Fatalf("file as folder: %d %q", code, out)
		}
	})

	t.Run("nothing is assigned", func(t *testing.T) {
		if _, err := e.store.UnassignCollector(context.Background(), localAdmin, id, managedAsset); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := e.store.AssignCollector(context.Background(), localAdmin, id, managedAsset, nil); err != nil {
				t.Fatal(err)
			}
		})
		policy := writePolicy(t, map[string]string{"root": t.TempDir()})
		code, out, _ := runCmd("check", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
		if code != exitOK || !strings.Contains(out, "warn  server: reached; no scope is assigned to this collector yet") ||
			!strings.HasSuffix(out, "\nReady to scan, with 1 warning.\n") {
			t.Fatalf("unassigned: %d %q", code, out)
		}
	})

	t.Run("the policy is unsafe and the CA unreadable", func(t *testing.T) {
		policy := writePolicy(t, map[string]string{"root": t.TempDir()})
		if err := os.Chmod(policy, 0o666); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCmd("check", "-state", state, "-server", e.scanURL, "-ca", filepath.Join(t.TempDir(), "none.pem"), "-policy", policy)
		if code != exitPartial || !strings.Contains(out, "FAIL  policy: policy file must not be writable by group or others") ||
			!strings.Contains(out, "FAIL  server CA: cannot read server CA bundle") ||
			!strings.Contains(out, "FAIL  server: not tried until the problems above are fixed") ||
			!strings.HasSuffix(out, "\n3 problems to fix before this collector can scan.\n") {
			t.Fatalf("unsafe policy: %d %q", code, out)
		}
	})

	t.Run("the server is unreachable", func(t *testing.T) {
		policy := writePolicy(t, map[string]string{"root": t.TempDir()})
		started := time.Now()
		code, out, diag := runCmd("check", "-state", state, "-server", "https://127.0.0.1:1", "-ca", e.caFile, "-policy", policy)
		if code != exitPartial || !strings.Contains(out, "FAIL  server: no answer with this collector's certificate (details below)") ||
			!strings.Contains(diag, "check: ") || time.Since(started) > checkTimeout {
			t.Fatalf("unreachable: %d %q %q", code, out, diag)
		}
	})

	t.Run("the server refuses the collector", func(t *testing.T) {
		if err := e.store.SetCollectorStatus(context.Background(), localAdmin, id, "revoked"); err != nil {
			t.Fatal(err)
		}
		policy := writePolicy(t, map[string]string{"root": t.TempDir()})
		code, out, diag := runCmd("check", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
		if code != exitRejected || !strings.Contains(out, "FAIL  server:") || !strings.Contains(diag, "rejected") {
			t.Fatalf("revoked: %d %q %q", code, out, diag)
		}
	})
}

func TestCheckBeforeEnrollment(t *testing.T) {
	e := newManagedEnv(t)
	policy := writePolicy(t, map[string]string{"root": t.TempDir()})
	code, out, _ := runCmd("check", "-state", stateDir(t), "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	if code != exitPartial || !strings.Contains(out, "FAIL  state: not enrolled; issue an enrollment in the console and run the installer again") ||
		!strings.Contains(out, "FAIL  server: not tried") {
		t.Fatalf("not enrolled: %d %q", code, out)
	}

	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCmd("check", "-state", open, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	if code != exitPartial || !strings.Contains(out, "FAIL  state: the state directory must exist with mode 0700") {
		t.Fatalf("open state: %d %q", code, out)
	}
}

func TestCheckFlagsExpiredAndRenewingCertificates(t *testing.T) {
	e := newManagedEnv(t)
	state, _ := e.enrolled(t)
	r := &report{out: &strings.Builder{}}
	_, creds := checkState(r, state, time.Now())
	leaf := creds.Leaf()

	out := &strings.Builder{}
	r = &report{out: out}
	checkState(r, state, leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore)*3/4))
	if r.failures != 0 || !strings.Contains(out.String(), "; the next run renews it") {
		t.Fatalf("renewal due: %q", out.String())
	}
	out.Reset()
	r = &report{out: out}
	checkState(r, state, leaf.NotAfter.Add(time.Minute))
	if r.failures != 1 || !strings.Contains(out.String(), "FAIL  certificate: expired on "+day(leaf.NotAfter)) {
		t.Fatalf("expired: %q", out.String())
	}
}

// What a service restriction such as RestrictSUIDSGID=yes answers to every
// open the scanner makes: the scan would fail, so the check must too.
func TestCheckFailsWhenTheScannersOpenIsRefused(t *testing.T) {
	dir := t.TempDir()
	for name, refusal := range map[string]error{"not implemented": unix.ENOSYS, "not permitted": fs.ErrPermission} {
		openFolder = func(root string) error {
			if root != dir {
				t.Errorf("opened %q", root)
			}
			return refusal
		}
		t.Cleanup(func() { openFolder = host.CheckRoot })
		out := &strings.Builder{}
		r := &report{out: out}
		checkFolder(r, chosen("closed", dir))
		if r.warnings != 0 || r.failures != 1 || !strings.Contains(out.String(), "FAIL  folder closed: the scanner cannot open it") {
			t.Fatalf("%s: %q", name, out.String())
		}
	}
}

func chosen(handle, root string) agent.Root {
	return agent.Root{Handle: handle, Selector: agent.Selector{Root: root}}
}

// Default folders that are missing, or are links into another folder, are
// no problem to fix.
func TestCheckAcceptsMissingAndLinkedDefaultFolders(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, sbin := filepath.Join(dir, "bin"), filepath.Join(dir, "sbin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("bin", sbin); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.json")
	body := fmt.Sprintf(`{"selectors":{"gone":{"root":%q,"exclude":[],"default":true},"programs":{"root":%q,"exclude":[],"default":true},"sbin":{"root":%q,"exclude":[],"default":true}}}`,
		filepath.Join(dir, "gone"), bin, sbin)
	if err := os.WriteFile(policy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &strings.Builder{}
	r := &report{out: out}
	checkPolicy(r, policy)
	want := []string{"ok    policy: 3 folders allowed (gone, programs, sbin)", "ok    folder gone: not on this host, so scans leave it out",
		"ok    folder programs: readable", "ok    folder sbin: a link into folder programs, so scans read it there", ""}
	if got := strings.Split(out.String(), "\n"); r.failures != 0 || r.warnings != 0 || !slices.Equal(got, want) {
		t.Fatalf("defaults: %q", got)
	}
}

// The scanner never follows a link, so a linked folder fails its scan.
func TestCheckFailsForALinkedFolder(t *testing.T) {
	link := filepath.Join(t.TempDir(), "synthetic-link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	out := &strings.Builder{}
	r := &report{out: out}
	checkFolder(r, chosen("linked", link))
	if r.failures != 1 || !strings.Contains(out.String(), "FAIL  folder linked: the scanner cannot open it") || strings.Contains(out.String(), "synthetic") {
		t.Fatalf("linked folder: %q", out.String())
	}
}

func TestCheckRefusesBadArguments(t *testing.T) {
	if code, out, diag := runCmd("check", "-state", "x"); code != exitUsage || out != "" || !strings.HasPrefix(diag, "Usage: collector check") {
		t.Fatalf("usage: %d %q %q", code, out, diag)
	}
}

func TestVersionPrintsTheBuildVersion(t *testing.T) {
	t.Cleanup(func() { collectorVersion = "dev" })
	if code, out, _ := runCmd("version"); code != exitOK || out != "dev\n" {
		t.Fatalf("default: %d %q", code, out)
	}
	collectorVersion = "1.2.3"
	if code, out, _ := runCmd("version"); code != exitOK || out != "1.2.3\n" {
		t.Fatalf("release: %d %q", code, out)
	}
	if code, out, diag := runCmd("version", "extra"); code != exitUsage || out != "" || diag != "Usage: collector version\n" {
		t.Fatalf("usage: %d %q %q", code, out, diag)
	}
}

// A scan that could not open a folder says which, by its name, where the
// service's log and the scan's page show it.
func TestAFailedScanNamesTheFolderItCouldNotOpen(t *testing.T) {
	e := newManagedEnv(t)
	state, _ := e.enrolled(t)
	link := filepath.Join(t.TempDir(), "synthetic-link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	policy := writePolicy(t, map[string]string{"root": link})
	code, out, diag := runCmd("managed-run", "-state", state, "-server", e.scanURL, "-ca", e.caFile, "-policy", policy)
	if code != exitPartial || !strings.Contains(out, `"outcome":"failed"`) ||
		!strings.Contains(diag, "managed-run: the folder root could not be opened, so the scan failed") || strings.Contains(out+diag, "synthetic") {
		t.Fatalf("failed scan: %d %q %q", code, out, diag)
	}
	page, err := e.store.ListScans(context.Background(), inventory.ScanQuery{Limit: 1})
	if err != nil || len(page.Items) != 1 || page.Items[0].Note == nil || page.Items[0].Note.Folders[0] != (contracts.NoteFolder{Name: "root", State: contracts.FolderFailed}) {
		t.Fatalf("the server's note: %+v %v", page.Items, err)
	}
}
