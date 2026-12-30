import type { NoteDetector, NoteFolder, NoteSkip, ScanNote as Note, ScanStatus } from "../api";
import { detectorLabel, noteText as text } from "../labels";
import { List, Muted, Section, Stack, StateBadge, Table, Text, type State, type TableColumn } from "../ui";

const sentence = (parts: string[]) => {
  const all = parts.join("; ");
  return all && `${all.charAt(0).toUpperCase()}${all.slice(1)}.`;
};

// noteReason says from its note why a scan did not cover everything, as one
// sentence: the folders it could not open first, then what it skipped.
export function noteReason(note: Note): string {
  const parts = note.folders.filter((f) => f.state === "failed").map((f) => text.notOpened(f.name));
  parts.push(...note.skipped.map((s) => text.because[s.reason] ?? s.reason));
  if (parts.length === 0 && note.folders.every((f) => f.state === "absent")) parts.push(text.nothingHere);
  return sentence(parts);
}

const tones: Record<string, State> = { read: "ok", same: "ok", absent: "muted", partial: "warn", failed: "bad", not_reached: "warn" };

const folderColumns: TableColumn<NoteFolder>[] = [
  { key: "folder", header: text.folder, heading: true, cell: (f) => f.name },
  {
    key: "state",
    header: text.result,
    cell: (f) => (
      <StateBadge state={tones[f.state] ?? "warn"}>{f.sameAs === null ? (text.states[f.state] ?? f.state) : text.same(f.sameAs)}</StateBadge>
    ),
  },
];

const detectorColumns: TableColumn<NoteDetector>[] = [
  { key: "detector", header: text.lookedFor, heading: true, cell: (d) => detectorLabel(d.detector) },
  { key: "reads", header: text.reads, cell: (d) => <List items={d.reads.map((r) => ({ key: r, body: r }))} /> },
  {
    key: "files",
    header: text.files,
    numeric: true,
    cell: (d) => (d.files ? d.files.toLocaleString("en") : <Muted>{d.detector === "dpkg-installed" ? text.noPackages : text.noFiles}</Muted>),
  },
];

const skipColumns: TableColumn<NoteSkip>[] = [
  { key: "reason", header: text.reason, heading: true, cell: (s) => text.reasons[s.reason] ?? s.reason },
  { key: "count", header: text.howMany, numeric: true, cell: (s) => s.count.toLocaleString("en") },
];

// ScanNote shows what a host scan covered and what it skipped, as its
// collector recorded it. A finished scan without a note says so; it is
// never shown as if nothing had been skipped.
export function ScanNote({ scan }: { scan: ScanStatus }) {
  if (scan.source !== "host" || scan.state !== "sealed") return null;
  const note = scan.note;
  if (!note)
    return (
      <Section title={text.title}>
        <Text tone="muted">{text.none}</Text>
      </Section>
    );
  return (
    <Section title={text.title}>
      <Stack>
        <Table caption={text.folders} columns={folderColumns} rows={note.folders} rowKey={(f) => f.name} empty={null} />
        <Table caption={text.types} columns={detectorColumns} rows={note.detectors} rowKey={(d) => d.detector} empty={null} />
        <Table
          caption={text.skipped}
          columns={skipColumns}
          rows={note.skipped}
          rowKey={(s) => s.reason}
          empty={<Text tone="muted">{text.nothingSkipped}</Text>}
        />
        <Text>{text.passedOver(note.passedOver)}</Text>
        <Text>{text.notLookedFor(note.notLookedFor.map(detectorLabel))}</Text>
      </Stack>
    </Section>
  );
}
