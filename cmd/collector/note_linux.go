//go:build linux

package main

import (
	"slices"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

// scanNote says what a scan of the target covered and skipped, from what
// the merged scan counted. It names folders by handle, never by path.
func scanNote(t target, folders []contracts.NoteFolder, wire host.WireScan) *contracts.ScanNote {
	note := &contracts.ScanNote{Folders: folders, Detectors: []contracts.NoteDetector{}, NotLookedFor: []string{},
		Skipped: wire.Skips, PassedOver: wire.PassedOver}
	for _, d := range supportedDetectors() {
		if t.detectors != nil && !slices.Contains(t.detectors, d) {
			note.NotLookedFor = append(note.NotLookedFor, d)
			continue
		}
		detector := contracts.NoteDetector{Detector: d, Reads: host.Reads(d)}
		for _, u := range wire.Coverage {
			if u.Detector == d {
				detector.Files = u.Terminal()
			}
		}
		note.Detectors = append(note.Detectors, detector)
	}
	// A managed scan never reads the memory maps of running processes.
	note.NotLookedFor = append(note.NotLookedFor, "proc-maps")
	return note
}

// notOpened names the folders a scan could not open.
func notOpened(note *contracts.ScanNote) []string {
	var out []string
	for _, f := range note.Folders {
		if f.State == contracts.FolderFailed {
			out = append(out, f.Name)
		}
	}
	return out
}
