//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/agent"
	"github.com/Rockstarravo/quantumradar/internal/discovery/source"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/jobs"
)

const (
	repoAsset = "33333333-3333-4333-8333-333333333333"
	repoScope = "44444444-4444-4444-8444-444444444444"
)

// sourceRepo is a Git repository whose commits the test scans.
type sourceRepo struct {
	t    *testing.T
	root string
}

func newSourceRepo(t *testing.T) *sourceRepo {
	r := &sourceRepo{t: t, root: filepath.Join(t.TempDir(), "synthetic-secret-repo")}
	if err := os.Mkdir(r.root, 0o700); err != nil {
		t.Fatal(err)
	}
	r.git("init", "-q")
	return r
}

func (r *sourceRepo) git(args ...string) string {
	r.t.Helper()
	out, err := exec.Command("git", append([]string{"-C", r.root, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
		"-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"}, args...)...).CombinedOutput()
	if err != nil {
		r.t.Fatalf("git: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit records the files and returns the commit.
func (r *sourceRepo) commit(files map[string]string, remove ...string) string {
	r.t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(r.root, name), []byte(body), 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	for _, name := range remove {
		r.git("rm", "-q", name)
	}
	r.git("add", ".")
	r.git("commit", "-qm", "change")
	return r.git("rev-parse", "HEAD")
}

// report scans a commit as the scanner would, with the given key, and
// writes the report to a file.
func (r *sourceRepo) report(commit string, key *[32]byte) string {
	r.t.Helper()
	rep, err := source.ScanSnapshot(context.Background(), r.root, commit, source.Options{LocatorKey: key})
	if err != nil {
		r.t.Fatal(err)
	}
	data, err := json.Marshal(rep)
	if err != nil {
		r.t.Fatal(err)
	}
	path := filepath.Join(r.t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		r.t.Fatal(err)
	}
	return path
}

func readKeyFile(t *testing.T, path string) [32]byte {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", info, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(mustRead(t, path))))
	if err != nil || len(raw) != 32 {
		t.Fatalf("key file content: %v", err)
	}
	var key [32]byte
	copy(key[:], raw)
	return key
}

func TestSourceUploadEndToEnd(t *testing.T) {
	e := newManagedEnv(t)
	ctx := context.Background()
	state := stateDir(t)
	code, out, diag := runCmd("enroll", "-state", state, "-server", e.enrollURL, "-ca", e.caFile, "-authorization-file", e.authorizationFile(t, 0o600))
	var enrolled struct{ CollectorID string }
	if code != exitOK || json.Unmarshal([]byte(out), &enrolled) != nil {
		t.Fatalf("enroll: %d %q", code, diag)
	}
	if err := e.store.PutAsset(ctx, localAdmin, repoAsset, inventory.AssetInput{Kind: "repository", Namespace: "git", ExternalIdentity: "repo-1", DisplayHandle: "repo-1"}); err != nil {
		t.Fatal(err)
	}
	detectors := make([]string, len(source.Detectors))
	for i, d := range source.Detectors {
		detectors[i], _, _ = strings.Cut(d, "@")
	}
	if err := e.store.PutScope(ctx, localAdmin, repoAsset, repoScope, inventory.ScopeInput{Revision: 1, SelectorHandles: []string{"repo"},
		Detectors: detectors, FreshnessHours: 24, Origin: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AssignCollector(ctx, localAdmin, enrolled.CollectorID, repoAsset, nil); err != nil {
		t.Fatal(err)
	}

	keyFile := filepath.Join(t.TempDir(), "source.key")
	code, out, diag = runCmd("source-key", "-state", state, "-asset", repoAsset, "-scope", repoScope, "-out", keyFile)
	key := readKeyFile(t, keyFile)
	var named struct{ LocatorKeyID string }
	if code != exitOK || json.Unmarshal([]byte(out), &named) != nil || named.LocatorKeyID != source.LocatorKeyID(key) {
		t.Fatalf("source-key: %d %q %q", code, out, diag)
	}
	if strings.Contains(out, hex.EncodeToString(key[:])) {
		t.Fatal("the key was written to the output")
	}
	// An existing file is never overwritten.
	if code, _, _ := runCmd("source-key", "-state", state, "-asset", repoAsset, "-scope", repoScope, "-out", keyFile); code != exitUsage {
		t.Fatalf("overwrote the key file: %d", code)
	}
	// The key is per scope and stable.
	other := filepath.Join(t.TempDir(), "other.key")
	if code, _, _ := runCmd("source-key", "-state", state, "-asset", repoAsset, "-scope", managedScope, "-out", other); code != exitOK || readKeyFile(t, other) == key {
		t.Fatalf("source key is not scoped: %d", code)
	}
	st, err := agent.OpenState(state)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := sourceKey(st, repoAsset, repoScope); err != nil || k != key {
		t.Fatal("source key is not stable")
	}
	// The scanner never holds the key that blinds host paths.
	if hostKey, err := st.LocatorKey(repoAsset, repoScope); err != nil || hostKey == key {
		t.Fatal("source key equals the scope's locator key")
	}

	uploadTo := func(server, report string) (int, managedResult, string) {
		t.Helper()
		code, out, diag := runCmd("source-upload", "-state", state, "-server", server, "-ca", e.caFile,
			"-asset", repoAsset, "-scope", repoScope, "-revision", "1", "-report", report)
		if strings.Contains(out+diag, "synthetic") {
			t.Fatalf("path leaked: %q %q", out, diag)
		}
		var r managedResult
		if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) == 2 {
			if err := json.Unmarshal([]byte(lines[0]), &r); err != nil {
				t.Fatalf("output %q", out)
			}
			checkSummary(t, lines[1], []runResult{{ScanID: r.ScanID, Pending: r.Pending}})
		}
		return code, r, diag
	}
	upload := func(report string) (int, managedResult, string) {
		t.Helper()
		return uploadTo(e.scanURL, report)
	}
	project := func() {
		q := jobs.New(e.pool, nil)
		for {
			worked, err := e.store.ProjectNext(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if !worked {
				return
			}
		}
	}
	findings := func() map[string]string {
		rows, err := e.pool.Query(ctx, `SELECT encode(f.fingerprint, 'hex'), f.status FROM finding f WHERE f.asset_id = $1`, repoAsset)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var locator, status string
			if err := rows.Scan(&locator, &status); err != nil {
				t.Fatal(err)
			}
			out[locator] = status
		}
		return out
	}

	repo := newSourceRepo(t)
	first := repo.commit(map[string]string{
		"keep.go": "package a\nimport \"crypto/aes\"\nvar _ = aes.NewCipher\n",
		"gone.go": "package a\nimport \"crypto/md5\"\nvar _ = md5.New\n",
		"go.mod":  "module fixture.invalid\nrequire golang.org/x/crypto v0.48.0\n",
	})
	report := repo.report(first, &key)
	code, r1, diag := upload(report)
	if code != exitOK || r1.Outcome != "complete" || r1.Dropped != 0 || r1.Observations != 3 || r1.Pending {
		t.Fatalf("first upload: %d %+v %q", code, r1, diag)
	}
	var src, commit string
	if err := e.pool.QueryRow(ctx, `SELECT source, commit_id FROM scan WHERE id = $1`, r1.ScanID).Scan(&src, &commit); err != nil || src != "git" || commit != first {
		t.Fatalf("stored scan: %q %q %v", src, commit, err)
	}
	status, err := e.store.GetScan(ctx, r1.ScanID)
	if err != nil || status.State != "sealed" || *status.Outcome != "complete" || len(status.Coverage) != len(source.Detectors) {
		t.Fatalf("scan status %+v %v", status, err)
	}

	// The same report again is the same scan: the server acknowledges a
	// replay and nothing is counted twice.
	if code, again, diag := upload(report); code != exitOK || again.ScanID != r1.ScanID || again.Pending {
		t.Fatalf("repeated upload: %d %+v %q", code, again, diag)
	}
	var scans int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE asset_id = $1`, repoAsset).Scan(&scans); err != nil || scans != 1 {
		t.Fatalf("scans %d %v", scans, err)
	}
	project()
	before := findings()
	if len(before) != 3 {
		t.Fatalf("findings %v", before)
	}

	// A file leaves the repository: only its finding is removed, and the
	// others keep their identity.
	second := repo.commit(nil, "gone.go")
	if code, r2, diag := upload(repo.report(second, &key)); code != exitOK || r2.Outcome != "complete" || r2.Observations != 2 {
		t.Fatalf("second upload: %d %+v %q", code, r2, diag)
	}
	project()
	after := findings()
	var present, removed int
	for id, s := range after {
		if _, known := before[id]; !known {
			t.Fatalf("finding identity changed: %v then %v", before, after)
		}
		switch s {
		case "present":
			present++
		case "confirmed_removed":
			removed++
		}
	}
	if present != 2 || removed != 1 {
		t.Fatalf("after removal: %v", after)
	}

	// Reports made without the scope's key, or not by the scanner, are
	// refused before anything is spooled or sent.
	for name, path := range map[string]string{
		"unkeyed":    repo.report(second, nil),
		"other key":  repo.report(second, &[32]byte{9}),
		"not a file": filepath.Join(t.TempDir(), "synthetic-missing"),
	} {
		if code, r, diag := upload(path); code != exitUsage || r.ScanID != "" || diag == "" {
			t.Errorf("%s: %d %+v %q", name, code, r, diag)
		}
	}
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE asset_id = $1`, repoAsset).Scan(&scans); err != nil || scans != 2 {
		t.Fatalf("scans %d %v", scans, err)
	}

	// A CA file with no certificate, or a server that is not https, is a
	// usage error, and nothing is spooled.
	noCA := filepath.Join(t.TempDir(), "none.pem")
	if err := os.WriteFile(noCA, []byte("nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no CA certificate": {"-server", e.scanURL, "-ca", noCA},
		"plain http":        {"-server", "http://127.0.0.1:1", "-ca", e.caFile},
	} {
		code, out, diag := runCmd(append(append([]string{"source-upload", "-state", state}, args...),
			"-asset", repoAsset, "-scope", repoScope, "-revision", "1", "-report", repo.report(second, &key))...)
		if code == exitOK || out != "" || diag == "" {
			t.Errorf("%s: %d %q %q", name, code, out, diag)
		}
	}

	// While the server is down the scan waits in the spool, and the run
	// says so once. While it waits, the scope is not uploaded again. One
	// attempt is enough to find a server down.
	saved := retryPolicy
	retryPolicy = agent.Retry{Attempts: 1}
	t.Cleanup(func() { retryPolicy = saved })
	down := downURL(t)
	third := repo.commit(map[string]string{"new.go": "package a\nimport \"crypto/sha1\"\nvar _ = sha1.New\n"})
	code, r3, diag := uploadTo(down, repo.report(third, &key))
	if code != exitPartial || r3.ScanID == "" || !r3.Pending || strings.Count(diag, "unavailable") != 1 || strings.Contains(diag, "heartbeat") {
		t.Fatalf("upload while down: %d %+v %q", code, r3, diag)
	}
	if code, r, diag := uploadTo(down, repo.report(third, &key)); code != exitPartial || r.ScanID != "" || !strings.Contains(diag, "not scanning: spooled") {
		t.Fatalf("second upload while one waits: %d %+v %q", code, r, diag)
	}
	// Back up: the waiting scan goes first, then the new one.
	fourth := repo.commit(map[string]string{"more.go": "package a\nimport \"crypto/sha256\"\nvar _ = sha256.New\n"})
	code, r4, diag := upload(repo.report(fourth, &key))
	if code != exitOK || r4.ScanID == "" || r4.ScanID == r3.ScanID || r4.Pending {
		t.Fatalf("upload after the outage: %d %+v %q", code, r4, diag)
	}
	for _, id := range []string{r3.ScanID, r4.ScanID} {
		if status, err := e.store.GetScan(ctx, id); err != nil || status.State != "sealed" {
			t.Fatalf("scan %s after the outage: %+v %v", id, status, err)
		}
	}

	// A revoked collector's scan is refused, and kept for when the server
	// accepts it again.
	if err := e.store.SetCollectorStatus(ctx, localAdmin, enrolled.CollectorID, "revoked"); err != nil {
		t.Fatal(err)
	}
	fifth := repo.commit(map[string]string{"last.go": "package a\nimport \"crypto/sha512\"\nvar _ = sha512.New\n"})
	if code, r, diag := upload(repo.report(fifth, &key)); code != exitRejected || r.ScanID == "" || !r.Pending || strings.Count(diag, "rejected") != 1 {
		t.Fatalf("revoked collector: %d %+v %q", code, r, diag)
	}
	sp, err := openSpool(st, agent.DefaultSpoolLimit>>20)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := sp.Entries(); err != nil || len(entries) != 1 {
		t.Fatalf("spool after rejection: %v %v", entries, err)
	}
	// The next run stops at the refused backlog and makes no new scan.
	if code, r, diag := upload(repo.report(fifth, &key)); code != exitRejected || r.ScanID != "" || strings.Count(diag, "rejected") != 1 {
		t.Fatalf("revoked collector, second run: %d %+v %q", code, r, diag)
	}
	if entries, err := sp.Entries(); err != nil || len(entries) != 1 {
		t.Fatalf("spool after the second rejection: %v %v", entries, err)
	}
}

func TestSourceScanChecksTheReport(t *testing.T) {
	key := [32]byte{7}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	tgt := target{asset: repoAsset, scope: repoScope, revision: 1}
	base := func() source.Report {
		return source.Report{SchemaVersion: source.ReportSchemaVersion, Commit: strings.Repeat("a", 40), Outcome: "complete",
			LocatorKeyID: source.LocatorKeyID(key), StartedAt: "2026-12-09T11:00:00Z", FinishedAt: "2026-12-09T11:01:00Z",
			Detectors: []string{"go-stdlib@1"}, Coverage: []source.DetectorCoverage{{Detector: "go-stdlib@1"}},
			Observations: []source.Observation{}}
	}
	encode := func(r source.Report) []byte {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	scan, wire, err := sourceScan(encode(base()), key, tgt, now)
	if err != nil || wire.Outcome != "complete" || scan.Start.Source != "git" || *scan.Start.Commit != strings.Repeat("a", 40) ||
		scan.Start.StartedAt != "2026-12-09T11:00:00Z" || scan.Finalize.FinishedAt != "2026-12-09T11:01:00Z" {
		t.Fatalf("scan %+v %v", scan, err)
	}
	again, _, _ := sourceScan(encode(base()), key, tgt, now.Add(time.Hour))
	other, _, _ := sourceScan(encode(base()), key, target{asset: repoAsset, scope: repoScope, revision: 2}, now)
	if again.ID != scan.ID || other.ID == scan.ID {
		t.Fatalf("scan IDs %s %s %s", scan.ID, again.ID, other.ID)
	}
	for name, change := range map[string]func(*source.Report){
		"old schema": func(r *source.Report) { r.SchemaVersion = 1 },
		"no key":     func(r *source.Report) { r.LocatorKeyID = "" },
		"bad commit": func(r *source.Report) { r.Commit = "HEAD" },
		"no commit":  func(r *source.Report) { r.Commit = "" },
		"bad time":   func(r *source.Report) { r.StartedAt = "yesterday" },
		"backwards":  func(r *source.Report) { r.FinishedAt = "2026-12-09T10:00:00Z" },
		"future":     func(r *source.Report) { r.FinishedAt = "2026-12-09T12:06:00Z" },
	} {
		r := base()
		change(&r)
		if _, _, err := sourceScan(encode(r), key, tgt, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, data := range map[string]string{
		"unknown field": strings.Replace(string(encode(base())), `"outcome"`, `"extra":1,"outcome"`, 1),
		"two values":    string(encode(base())) + "{}",
		"not json":      "synthetic",
	} {
		if _, _, err := sourceScan([]byte(data), key, tgt, now); err == nil || strings.Contains(err.Error(), "synthetic") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
