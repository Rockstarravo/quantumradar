//go:build linux

package host

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// This file is the one list of what a scan reads. Files are picked by it,
// and a scan's note shows it, so the two cannot differ.

const publicKeyHeader = "-----BEGIN PUBLIC KEY-----"

var (
	certificateExtensions = []string{".crt", ".cer", ".pem", ".der"}
	publicKeyExtensions   = []string{".pub"}
	// settingsFiles are read by their exact names; configurationRules holds
	// the settings of each dialect.
	settingsFiles = []struct{ name, dialect string }{
		{"nginx.conf", "nginx"}, {"ssh_config", "openssh"}, {"sshd_config", "openssh"}, {"openssl.cnf", "openssl"},
	}
)

// Reads lists the file types and settings a file detector reads, in words
// fit for a scan's note. It is nil for a detector that reads no files.
func Reads(detector string) []string {
	switch detector {
	case "x509-certificate":
		return slices.Clone(certificateExtensions)
	case "public-key":
		return append(slices.Clone(publicKeyExtensions), "PEM files that start with a PUBLIC KEY header")
	case "crypto-config":
		out := make([]string, 0, len(settingsFiles))
		for _, f := range settingsFiles {
			out = append(out, f.name+" ("+strings.Join(directives(f.dialect), ", ")+")")
		}
		return out
	case "dpkg-installed":
		return []string{"the dpkg database"}
	case "elf-needed":
		return []string{"ELF files that link to a known crypto library"}
	default:
		return nil
	}
}

func directives(dialect string) []string {
	out := make([]string, 0, len(configurationRules[dialect]))
	for _, rule := range configurationRules[dialect] {
		out = append(out, rule.directive)
	}
	slices.Sort(out)
	return out
}

func configurationDialect(name string) string {
	for _, f := range settingsFiles {
		if f.name == name {
			return f.dialect
		}
	}
	return ""
}

// fileType is what a file's name and mode say it may be.
type fileType struct {
	ext       string
	dialect   string // set for a settings file
	packageDB bool
	// maybeELF files are programs if they start as ELF files do. Otherwise
	// the name alone decides.
	maybeELF bool
}

func fileTypeOf(root, path string, mode os.FileMode) fileType {
	name := filepath.Base(path)
	t := fileType{ext: strings.ToLower(filepath.Ext(path)), dialect: configurationDialect(name)}
	t.packageDB = path == "dpkg/status" || strings.HasSuffix(path, "/dpkg/status") ||
		(filepath.Base(filepath.Clean(root)) == "dpkg" && path == "status")
	t.maybeELF = t.ext == ".elf" || t.ext == ".so" || strings.Contains(name, ".so.") || (!t.byName() && mode.Perm()&0o111 != 0)
	return t
}

func (t fileType) byName() bool {
	return t.dialect != "" || t.packageDB || t.certificate() || t.publicKey()
}

func (t fileType) certificate() bool { return slices.Contains(certificateExtensions, t.ext) }

func (t fileType) publicKey() bool { return slices.Contains(publicKeyExtensions, t.ext) }

// detectors names the detectors that may read such a file. Which of them
// does can depend on how the file starts.
func (t fileType) detectors() []string {
	var out []string
	if t.maybeELF {
		out = append(out, "elf-needed@1")
	}
	switch {
	case t.packageDB:
		out = append(out, "dpkg-installed@1")
	case t.dialect != "":
		out = append(out, "crypto-config@1")
	case t.publicKey():
		out = append(out, "public-key@1")
	case t.certificate():
		out = append(out, "x509-certificate@1", "public-key@1")
	}
	return out
}
