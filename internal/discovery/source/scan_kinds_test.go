package source

import (
	"context"
	"strings"
	"testing"
)

// TestScanRoutesEveryFileKindToItsDetector checks that one snapshot holding
// each supported kind of file is inspected by the right detector, and that
// an over-large file is skipped rather than read.
func TestScanRoutesEveryFileKindToItsDetector(t *testing.T) {
	root, git := gitRepo(t)
	writeFiles(t, root, map[string]string{
		"app/main.py":     "import hashlib\nhashlib.md5(b'x')\n",
		"app/Main.java":   "import javax.crypto.Cipher;\nclass Main { void f() throws Exception { Cipher.getInstance(\"AES/GCM/NoPadding\"); } }\n",
		"etc/sshd_config": "Ciphers aes256-gcm@openssh.com\n",
		"pom.xml": "<project><dependencies><dependency><groupId>org.bouncycastle</groupId>" +
			"<artifactId>bcprov-jdk18on</artifactId></dependency></dependencies></project>\n",
		"pyproject.toml": "[project]\nname = \"x\"\ndependencies = [\"cryptography\"]\n",
		"build.gradle":   "dependencies { implementation 'org.bouncycastle:bcprov-jdk18on:1.78' }\n",
		"go.mod":         "module example.invalid/x\n\nrequire golang.org/x/crypto v0.1.0\n",
		"big.go":         "package a\n// " + strings.Repeat("x", maxSourceFileBytes) + "\n",
		"README.md":      "not inspected\n",
	})
	git("add", ".")
	git("commit", "-qm", "kinds")
	r, err := ScanSnapshot(context.Background(), root, git("rev-parse", "HEAD"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]DetectorCoverage{
		"python-api@1":          {Eligible: 1, Inspected: 1},
		"java-api@1":            {Eligible: 1, Inspected: 1},
		"source-config@1":       {Eligible: 1, Inspected: 1},
		"dependency-manifest@1": {Eligible: 4, Inspected: 4},
		"go-stdlib@1":           {Eligible: 1, Skipped: 1},
	}
	for detector, w := range want {
		c := coverageOf(r, detector)
		if c.Eligible != w.Eligible || c.Inspected != w.Inspected || c.Skipped != w.Skipped || c.Failed != 0 {
			t.Errorf("%s: %+v, want %+v", detector, c, w)
		}
	}
	seen := map[string]bool{}
	for _, o := range r.Observations {
		seen[o.Detector] = true
	}
	for _, d := range []string{"python-api@1", "java-api@1", "source-config@1", "dependency-manifest@1"} {
		if !seen[d] {
			t.Errorf("no evidence from %s", d)
		}
	}
	if r.Outcome != "partial" || r.Eligible != 8 {
		t.Errorf("outcome %q eligible %d", r.Outcome, r.Eligible)
	}
}

func TestCancelledScanIsPartial(t *testing.T) {
	root, git := gitRepo(t)
	writeFiles(t, root, map[string]string{"a.go": "package a\n"})
	git("add", ".")
	git("commit", "-qm", "one")
	commit := git("rev-parse", "HEAD")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, err := ScanSnapshot(ctx, root, commit, Options{})
	if err == nil || r.Outcome == "complete" || r.Inspected != 0 {
		t.Fatalf("report %+v err %v", r, err)
	}
}
