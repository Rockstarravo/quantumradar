package contracts

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const goodNote = `{"folders":[{"name":"etc","state":"read","sameAs":null},{"name":"sbin","state":"same","sameAs":"etc"},{"name":"srv","state":"absent","sameAs":null}],` +
	`"detectors":[{"detector":"x509","reads":[".crt","nginx.conf (ssl_protocols)"],"files":2}],"notLookedFor":["proc-maps"],"skipped":[],"passedOver":3}`

func finalizeWith(outcome, note string) []byte {
	return []byte(`{"batchCount":1,"outcome":"` + outcome + `","finishedAt":"2026-12-30T00:00:00Z","coverage":[` + unit + `],"omissions":[],"note":` + note + `}`)
}

func TestFinalizeAcceptsAScanNote(t *testing.T) {
	for _, outcome := range []string{"complete", "partial", "failed"} {
		fin, _, err := DecodeFinalize(finalizeWith(outcome, goodNote))
		if err != nil || fin.Note == nil || len(fin.Note.Folders) != 3 || *fin.Note.Folders[1].SameAs != "etc" || fin.Note.PassedOver != 3 || !fin.Note.Complete() {
			t.Fatalf("%s: %+v %v", outcome, fin.Note, err)
		}
	}
	// A collector from before notes sends none.
	old := `{"batchCount":1,"outcome":"complete","finishedAt":"2026-12-30T00:00:00Z","coverage":[` + unit + `],"omissions":[]}`
	if fin, _, err := DecodeFinalize([]byte(old)); err != nil || fin.Note != nil {
		t.Fatalf("no note: %+v %v", fin.Note, err)
	}
}

// A complete scan leaves nothing out, so its note may not say otherwise.
func TestACompleteScanMayNotContradictItsNote(t *testing.T) {
	for name, note := range map[string]string{
		"skipped files": strings.Replace(goodNote, `"skipped":[]`, `"skipped":[{"reason":"links","count":1}]`, 1),
		"partly read":   strings.Replace(goodNote, `"state":"read"`, `"state":"partial"`, 1),
		"not opened":    strings.Replace(goodNote, `"state":"read"`, `"state":"failed"`, 1),
		"not reached":   strings.Replace(goodNote, `"state":"read"`, `"state":"not_reached"`, 1),
	} {
		if _, _, err := DecodeFinalize(finalizeWith("complete", note)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: complete scan accepted: %v", name, err)
		}
		if _, _, err := DecodeFinalize(finalizeWith("partial", note)); err != nil {
			t.Errorf("%s: partial scan refused: %v", name, err)
		}
	}
}

func TestScanNoteBounds(t *testing.T) {
	swap := func(from, to string) string {
		if !strings.Contains(goodNote, from) {
			t.Fatalf("no %q in the note", from)
		}
		return strings.Replace(goodNote, from, to, 1)
	}
	folders := make([]string, MaxNoteFolders+1)
	detectors := make([]string, MaxNoteDetectors+1)
	names := make([]string, MaxNoteDetectors+1)
	reads := make([]string, MaxNoteReads+1)
	for i := range folders {
		folders[i] = fmt.Sprintf(`{"name":"f%d","state":"read","sameAs":null}`, i)
	}
	for i := range detectors {
		detectors[i] = fmt.Sprintf(`{"detector":"d%d","reads":[".crt"],"files":0}`, i)
		names[i] = fmt.Sprintf(`"n%d"`, i)
	}
	for i := range reads {
		reads[i] = `".crt"`
	}
	list := func(items []string) string { return "[" + strings.Join(items, ",") + "]" }
	const firstFolder, detector = `{"name":"etc","state":"read","sameAs":null}`, `{"detector":"x509","reads":[".crt","nginx.conf (ssl_protocols)"],"files":2}`
	for name, note := range map[string]string{
		"not JSON":              `none`,
		"empty":                 `{}`,
		"unknown field":         swap(`"passedOver":3`, `"passedOver":3,"path":"/etc"`),
		"missing folder key":    swap(`"state":"read","sameAs":null`, `"state":"read"`),
		"null list":             swap(`"skipped":[]`, `"skipped":null`),
		"path as folder":        swap(`"name":"etc"`, `"name":"/etc"`),
		"repeated folder":       swap(`"name":"srv"`, `"name":"etc"`),
		"unknown state":         swap(`"state":"read"`, `"state":"fine"`),
		"same as nothing":       swap(`"sameAs":"etc"`, `"sameAs":null`),
		"same as unlisted":      swap(`"sameAs":"etc"`, `"sameAs":"opt"`),
		"same as itself":        swap(`"sameAs":"etc"`, `"sameAs":"sbin"`),
		"same as absent":        swap(`"sameAs":"etc"`, `"sameAs":"srv"`),
		"read elsewhere":        swap(`"state":"read","sameAs":null`, `"state":"read","sameAs":"srv"`),
		"path as file type":     swap(`".crt"`, `"/etc/app.crt"`),
		"no file types":         swap(`[".crt","nginx.conf (ssl_protocols)"]`, `[]`),
		"repeated detector":     swap(detector, detector+","+detector),
		"both looked for":       swap(`"proc-maps"`, `"x509"`),
		"negative files":        swap(`"files":2`, `"files":-1`),
		"unknown reason":        swap(`"skipped":[]`, `"skipped":[{"reason":"mystery","count":1}]`),
		"no count":              swap(`"skipped":[]`, `"skipped":[{"reason":"links","count":0}]`),
		"repeated reason":       swap(`"skipped":[]`, `"skipped":[{"reason":"links","count":1},{"reason":"links","count":1}]`),
		"negative passed over":  swap(`"passedOver":3`, `"passedOver":-1`),
		"huge passed over":      swap(`"passedOver":3`, `"passedOver":9007199254740992`),
		"too many folders":      swap(firstFolder, strings.Join(folders, ",")),
		"too many detectors":    swap(detector, strings.Join(detectors, ",")),
		"too many not looked":   swap(`["proc-maps"]`, list(names)),
		"too many file types":   swap(`[".crt","nginx.conf (ssl_protocols)"]`, list(reads)),
		"file type out of size": swap(`".crt"`, `"`+strings.Repeat("a", 97)+`"`),
	} {
		if _, _, err := DecodeFinalize(finalizeWith("partial", note)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", name, err)
		}
	}
}
