package contracts

import (
	"regexp"
	"slices"
)

// ScanNote says what a host scan covered and what it skipped. It is
// optional: a scan from an older collector, or of a repository, has none.
// It holds folder names (selector handles), fixed codes, counts and the
// collector's own list of file types: never a path or a file name found on
// the host.
type ScanNote struct {
	Folders   []NoteFolder   `json:"folders"`
	Detectors []NoteDetector `json:"detectors"`
	// NotLookedFor names the detectors this collector has that the scan did
	// not run.
	NotLookedFor []string   `json:"notLookedFor"`
	Skipped      []NoteSkip `json:"skipped"`
	// PassedOver counts the files left alone because their type is not one
	// the scan reads.
	PassedOver int64 `json:"passedOver"`
}

// NoteFolder is one selected folder, by its name, and how far the scan got.
type NoteFolder struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// SameAs names the folder that holds this one; only with FolderSame.
	SameAs *string `json:"sameAs"`
}

// NoteDetector is one detector the scan ran, the file types and settings it
// reads, and how many such files the scan met.
type NoteDetector struct {
	Detector string   `json:"detector"`
	Reads    []string `json:"reads"`
	Files    int64    `json:"files"`
}

// NoteSkip counts what was skipped for one reason.
type NoteSkip struct {
	Reason string `json:"reason"`
	Count  int64  `json:"count"`
}

// How far a scan got in a folder.
const (
	FolderRead       = "read"        // in full
	FolderPartial    = "partial"     // something in it was skipped
	FolderAbsent     = "absent"      // a default folder this host does not have
	FolderSame       = "same"        // a link into another selected folder, read there
	FolderFailed     = "failed"      // could not be opened
	FolderNotReached = "not_reached" // the scan ended before it
)

// FolderStates are the states a note may give a folder.
var FolderStates = []string{FolderRead, FolderPartial, FolderAbsent, FolderSame, FolderFailed, FolderNotReached}

// Why something was skipped. The limits on entries and time, and a stop,
// count the folders they cut short; the others count files or folders.
const (
	SkipLinks       = "links"        // symbolic links are never followed
	SkipMounts      = "mounts"       // other file systems are never entered
	SkipSpecial     = "special"      // devices, pipes and sockets
	SkipNoAccess    = "no_access"    // could not be opened or read
	SkipExcluded    = "excluded"     // left out by the host's policy
	SkipTooLarge    = "too_large"    // over the size limit of its type
	SkipUnreadable  = "unreadable"   // not readable as its type
	SkipPartlyRead  = "partly_read"  // a settings file read only in part
	SkipNotReported = "not_reported" // results the protocol cannot carry
	SkipEntries     = "entries"      // the limit on entries in a folder
	SkipDepth       = "depth"        // the limit on levels of folders
	SkipBytes       = "bytes"        // the limit on the amount read
	SkipResults     = "results"      // the limit on results
	SkipTime        = "time"         // the limit on time
	SkipStopped     = "stopped"      // the scan was stopped
)

// SkipReasons are the reasons a note may give, in the order it lists them.
var SkipReasons = []string{SkipLinks, SkipMounts, SkipSpecial, SkipNoAccess, SkipExcluded, SkipTooLarge, SkipUnreadable, SkipPartlyRead,
	SkipNotReported, SkipEntries, SkipDepth, SkipBytes, SkipResults, SkipTime, SkipStopped}

// Note bounds.
const (
	MaxNoteFolders   = 100
	MaxNoteDetectors = 20
	MaxNoteReads     = 20
)

// readsPattern holds a file type or setting: words, dots and a little
// punctuation, but no slash, so a path does not fit.
var readsPattern = regexp.MustCompile(`^[A-Za-z0-9 .,:()_-]{1,96}$`)

func requireNoteKeys(tree any) error {
	if err := requireKeys(tree, "folders", "detectors", "notLookedFor", "skipped", "passedOver"); err != nil {
		return err
	}
	note, _ := tree.(map[string]any)
	for list, keys := range map[string][]string{
		"folders": {"name", "state", "sameAs"}, "detectors": {"detector", "reads", "files"}, "skipped": {"reason", "count"},
	} {
		items, _ := note[list].([]any)
		for _, item := range items {
			if err := requireKeys(item, keys...); err != nil {
				return err
			}
		}
	}
	return nil
}

// validNote checks a note's bounds and that it does not contradict itself.
func validNote(n *ScanNote) error {
	if n.Folders == nil || n.Detectors == nil || n.NotLookedFor == nil || n.Skipped == nil || len(n.Folders) > MaxNoteFolders ||
		len(n.Detectors) > MaxNoteDetectors || len(n.NotLookedFor) > MaxNoteDetectors || len(n.Skipped) > len(SkipReasons) || !upTo(n.PassedOver, maxCount) {
		return invalid("scan note out of bounds")
	}
	if !validFolders(n.Folders) {
		return invalid("scan note folder out of bounds")
	}
	seen := map[string]bool{}
	for _, d := range n.Detectors {
		if !validToken(d.Detector) || seen[d.Detector] || len(d.Reads) == 0 || len(d.Reads) > MaxNoteReads || !upTo(d.Files, maxCount) ||
			slices.ContainsFunc(d.Reads, func(s string) bool { return !readsPattern.MatchString(s) }) {
			return invalid("scan note detector out of bounds")
		}
		seen[d.Detector] = true
	}
	for _, d := range n.NotLookedFor {
		if !validToken(d) || seen[d] {
			return invalid("scan note detector out of bounds")
		}
		seen[d] = true
	}
	reasons := map[string]bool{}
	for _, s := range n.Skipped {
		if !slices.Contains(SkipReasons, s.Reason) || reasons[s.Reason] || s.Count < 1 || s.Count > maxCount {
			return invalid("scan note reason out of bounds")
		}
		reasons[s.Reason] = true
	}
	return nil
}

func validFolders(folders []NoteFolder) bool {
	states := map[string]string{}
	for _, f := range folders {
		if _, dup := states[f.Name]; dup || !validToken(f.Name) || !slices.Contains(FolderStates, f.State) || (f.State == FolderSame) != (f.SameAs != nil) {
			return false
		}
		states[f.Name] = f.State
	}
	for _, f := range folders {
		// The folder it is the same as is listed, and is not itself elsewhere.
		if f.SameAs != nil {
			if state, listed := states[*f.SameAs]; !listed || state == FolderSame || state == FolderAbsent {
				return false
			}
		}
	}
	return true
}

// Complete reports whether the note leaves nothing out: nothing was
// skipped, and every folder was read in full, is the same as another one,
// or is a default folder the host does not have.
func (n *ScanNote) Complete() bool {
	return len(n.Skipped) == 0 && !slices.ContainsFunc(n.Folders, func(f NoteFolder) bool {
		return !oneOf(f.State, FolderRead, FolderSame, FolderAbsent)
	})
}
