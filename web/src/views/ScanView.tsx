import { useCallback } from "react";
import { api, isUUID, roleRank, type ReadOptions, type Role, type ScanFilters, type ScanState, type ScanStatus, type CoverageUnit } from "../api";
import { Ago, Status } from "../Status";
import { detectorLabel, omissionText, routeText, scansText as text, sharedText } from "../labels";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { usePoll } from "../usePoll";
import { OutcomeLine, useAction } from "../useAction";
import {
  Banner,
  Button,
  CopyField,
  DescriptionList,
  Disclosure,
  FilterBar,
  Inline,
  Muted,
  PageHeader,
  Progress,
  Section,
  Stack,
  StateBadge,
  Table,
  Text,
  type State,
  type TableColumn,
} from "../ui";
import { noteReason, ScanNote } from "./ScanNote";
import { NextStep, PagedTable } from "./shared";

// refreshMs is how often the scans pages read again while open.
export const refreshMs = 15_000;

const shows = Object.entries(text.shows).map(([value, label]) => ({ value, label }));

// scanFiltersFrom reads the list's filters from the fragment's query.
// Values it does not know are dropped rather than sent.
export function scanFiltersFrom(query: string): ScanFilters {
  const p = new URLSearchParams(query);
  const assetId = (p.get("assetId") ?? "").toLowerCase();
  const state = p.get("state") ?? "";
  return {
    assetId: isUUID(assetId) ? assetId : "",
    state: shows.some((s) => s.value === state) ? (state as ScanState | "") : "",
  };
}

export function listHash(f: ScanFilters): string {
  const p = new URLSearchParams();
  if (f.assetId) p.set("assetId", f.assetId);
  if (f.state) p.set("state", f.state);
  const q = p.toString();
  return q ? `#/scan?${q}` : "#/scan";
}

// scanChips names where a scan is, in words: whether it is still running,
// how it ended, and whether its results have reached the findings yet.
export function scanChips(s: ScanStatus): { text: string; tone: State }[] {
  if (s.state === "open") return [{ text: text.running, tone: "running" }];
  if (s.state === "expired") return [{ text: text.timedOut, tone: "bad" }];
  const chips: { text: string; tone: State }[] = [];
  if (s.outcome === "complete") chips.push({ text: text.complete, tone: "ok" });
  else if (s.outcome === "partial") chips.push({ text: text.partial, tone: "warn" });
  else chips.push({ text: text.failed, tone: "bad" });
  if (s.projection === "pending") chips.push({ text: text.updating, tone: "running" });
  else if (s.projection === "failed") chips.push({ text: text.notUpdated, tone: "bad" });
  return chips;
}

// partialReason says why a partial scan missed part of its scope, as one
// sentence, or nothing when the scan is not partial or gave no reason.
export function partialReason(s: ScanStatus): string {
  if (s.outcome !== "partial") return "";
  const noted = s.note && noteReason(s.note);
  if (noted) return noted;
  if (s.omissions.length === 0) return "";
  const why = s.omissions.map(omissionText).join("; ");
  return `${why.charAt(0).toUpperCase()}${why.slice(1)}.`;
}

// shortfall says why a scan did not end well, in words: a partial one from
// what it missed, a failed one from what its collector said, or that it
// gave no reason.
export function shortfall(s: ScanStatus): string {
  if (s.state === "expired") return text.stopped;
  if (s.state !== "sealed" || s.outcome === "complete") return "";
  return partialReason({ ...s, outcome: "partial" }) || text.noReason;
}

export function Chips({ scan }: { scan: ScanStatus }) {
  const reason = shortfall(scan);
  return (
    <Stack gap="1">
      <Inline>
        {scanChips(scan).map((c) => (
          <StateBadge key={c.text} state={c.tone}>
            {c.text}
          </StateBadge>
        ))}
      </Inline>
      {reason && <Muted>{reason}</Muted>}
    </Stack>
  );
}

const count = (n: number, one: string, many: string) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

// progressText says how far a scan got. While it runs the server knows
// only what has arrived; the items read and their total come when it ends.
export function progressText(s: ScanStatus): string {
  if (s.state === "open") return `${count(s.batches, "batch", "batches")} and ${count(s.observations, "item", "items")} received so far`;
  if (s.state === "expired") return `Stopped after ${count(s.batches, "batch", "batches")}; nothing from it was kept`;
  if (s.eligible === null) return `Read ${s.visited.toLocaleString("en")}; the total was not known`;
  return `Read ${s.visited.toLocaleString("en")} of ${s.eligible.toLocaleString("en")}`;
}

// ScanProgress is the same as a bar, where there is something to measure. A
// scan with nothing to read is done, not empty.
export function ScanProgress({ scan: s }: { scan: ScanStatus }) {
  const words = progressText(s);
  if (s.state === "open") return <Progress text={words} />;
  if (s.state === "sealed" && s.eligible !== null) return <Progress text={words} value={s.eligible === 0 ? 1 : s.visited} max={s.eligible || 1} />;
  return <span>{words}</span>;
}

export function scanGuidance(scan: ScanStatus | undefined): string {
  if (!scan) return "Waiting for the first scan. Check that the collector is running and connected to this server.";
  if (scan.state === "open") return "Receiving results. Keep this page open to follow the scan.";
  if (scan.state === "expired") return "The scan timed out. Check collector connectivity before the next scan.";
  if (scan.outcome === "failed") return "Collection failed. Open the scan details and check the collector logs.";
  if (scan.projection === "failed") return "Findings could not be updated. Open the scan details to review the failure.";
  if (scan.projection === "pending") return "Processing results. The findings list may still show earlier data.";
  if (scan.outcome === "partial") {
    const reason = partialReason(scan);
    return reason
      ? `Coverage was partial: ${reason.charAt(0).toLowerCase()}${reason.slice(1)}`
      : "Coverage was partial. Check the scan details for skipped items.";
  }
  if (!scan.observations) return "No items were reported. Check the scan scope before drawing conclusions.";
  return "Results processed. Open this host’s findings to review priorities.";
}

function openScan(s: ScanStatus) {
  window.location.hash = `#/scan/${encodeURIComponent(s.id)}`;
}

const columns: TableColumn<ScanStatus>[] = [
  { key: "host", header: text.columns.host, heading: true, cell: (s) => s.assetName },
  { key: "started", header: text.columns.started, cell: (s) => <Ago value={s.receivedAt} /> },
  { key: "state", header: text.columns.state, cell: (s) => <Chips scan={s} /> },
  { key: "progress", header: text.columns.progress, cell: (s) => <ScanProgress scan={s} /> },
];

function ScanList({ query }: { query: string }) {
  const { assetId, state } = scanFiltersFrom(query);
  const pager = usePager();
  const cursor = pager.cursor;
  const fetcher = useCallback((o: ReadOptions) => api.scans({ assetId, state }, cursor, o), [assetId, state, cursor]);
  const [load, retry, refresh] = useLoad(fetcher, `scans:${assetId}:${state}:${cursor ?? ""}`);
  usePoll(refresh, refreshMs);
  const hostName = load.state === "ok" ? load.value.items.find((s) => s.assetId === assetId)?.assetName : undefined;
  const show = (f: ScanFilters) => {
    window.location.hash = listHash(f);
  };
  const active = [
    ...(state ? [{ label: text.show, value: text.shows[state] ?? state, onRemove: () => show({ assetId, state: "" }) }] : []),
    ...(assetId ? [{ label: text.columns.host, value: hostName ?? text.chosenHost, onRemove: () => show({ assetId: "", state }) }] : []),
  ];
  const all = () => show({ assetId: "", state: "" });
  return (
    <>
      <FilterBar
        label={text.filters}
        selects={[{ label: text.show, value: state, options: shows, onChange: (v) => show({ assetId, state: v as ScanState | "" }) }]}
        active={active}
        onClear={all}
      />
      {assetId && !state && pager.page === 1 && load.state === "ok" && (
        <Banner action={<a href={`#/findings?assetId=${encodeURIComponent(assetId)}`}>{text.hostFindings}</a>}>
          {scanGuidance(load.value.items[0])}
        </Banner>
      )}
      <PagedTable
        load={load}
        retry={retry}
        pager={pager}
        caption={text.caption}
        columns={columns}
        rowKey={(s) => s.id}
        onOpen={openScan}
        actions={(s) => ({
          label: sharedText.more(text.oneOf(s.assetName)),
          items: [
            { label: text.onlyHost(s.assetName), href: listHash({ assetId: s.assetId, state }) },
            { label: text.hostFindings, href: `#/findings?assetId=${encodeURIComponent(s.assetId)}` },
          ],
        })}
        empty={
          state || assetId ? (
            <NextStep title={text.noMatch} action={text.showAll} onClick={all}>
              {text.noMatchHelp}
            </NextStep>
          ) : (
            <NextStep title={text.none} action={text.goHome} href="#/home">
              {text.noneHelp}
            </NextStep>
          )
        }
      />
      <Text tone="muted">{sharedText.updates(refreshMs / 1000)}</Text>
    </>
  );
}

// nextSteps says, for a scan that did not go to plan, what happens now and
// what anyone can do. Scans are started by collectors on their own
// schedule, so the console cannot start one; it can only queue a failed
// findings update again, and only for an operator.
function NextSteps({ scan, role, onRetried }: { scan: ScanStatus; role: Role; onRetried: () => void }) {
  const [outcome, run] = useAction();
  const lines: string[] = [];
  if (scan.state === "expired")
    lines.push("The collector stopped sending before this scan finished, so it was set aside. A new scan starts at the collector's next check-in.");
  else if (scan.outcome === "failed")
    lines.push(
      `The collector reported that this scan failed. It tries again at the collector's next check-in. If this keeps happening, look at the collector's log on the host.`,
    );
  else if (scan.outcome === "partial") {
    const reason = partialReason(scan);
    lines.push(
      `${reason ? `This scan did not read all of its scope: ${reason.charAt(0).toLowerCase()}${reason.slice(1)}` : "Some of what this scan should have read was not read (see the table below)."} What it found is kept, but a partial scan never marks a finding as removed. The next scheduled run tries again.`,
    );
  }
  const failed = scan.projection === "failed";
  if (failed) lines.push("The scan finished, but the findings could not be updated from it, even after several tries.");
  if (!lines.length) return null;
  const operator = roleRank[role] >= roleRank.operator;
  const retry = () =>
    run(async () => {
      // Read the scan again either way: after a refusal it shows why,
      // for example that someone else already queued it.
      try {
        await api.retryProjection(scan.id);
      } finally {
        onRetried();
      }
      return text.queued;
    });
  return (
    <Section title={text.next}>
      {lines.map((l) => (
        <Text key={l}>{l}</Text>
      ))}
      {failed &&
        (operator ? (
          <div>
            <Button variant="primary" disabled={outcome.busy} onClick={() => void retry()}>
              {text.updateAgain}
            </Button>
          </div>
        ) : (
          <Text tone="muted">{text.askOperator}</Text>
        ))}
      <OutcomeLine outcome={outcome} />
    </Section>
  );
}

const coverageColumns: TableColumn<CoverageUnit>[] = [
  {
    key: "detector",
    header: text.coverage.detector,
    heading: true,
    cell: (u) => <span title={`${u.detector}@${u.detectorVersion}`}>{detectorLabel(u.detector)}</span>,
  },
  { key: "eligible", header: text.coverage.eligible, numeric: true, cell: (u) => u.eligible ?? <Muted>{text.notKnown}</Muted> },
  { key: "visited", header: text.coverage.visited, numeric: true, cell: (u) => u.visited },
  { key: "skipped", header: text.coverage.skipped, numeric: true, cell: (u) => u.skipped },
  { key: "inaccessible", header: text.coverage.inaccessible, numeric: true, cell: (u) => u.inaccessible },
  { key: "unsupported", header: text.coverage.unsupported, numeric: true, cell: (u) => u.unsupported },
  { key: "budget", header: text.coverage.budget, numeric: true, cell: (u) => u.budgetExceeded },
];

function ScanDetail({ id, role }: { id: string; role: Role }) {
  const fetcher = useCallback((o: ReadOptions) => api.scan(id, o), [id]);
  const [load, retry, refresh] = useLoad<ScanStatus>(fetcher, `scan:${id}`);
  // A scan changes only while it runs or its findings are being updated.
  const live = load.state === "ok" && (load.value.state === "open" || load.value.projection === "pending");
  usePoll(refresh, refreshMs, live);
  if (load.state !== "ok") return <Status load={load} retry={retry} />;
  const s = load.value;
  return (
    <>
      {live && <Text tone="muted">{sharedText.updates(refreshMs / 1000)}</Text>}
      <DescriptionList
        facts={[
          { label: text.columns.host, value: <a href={listHash({ assetId: s.assetId, state: "" })}>{s.assetName}</a> },
          { label: text.columns.state, value: <Chips scan={s} /> },
          { label: text.columns.progress, value: <ScanProgress scan={s} /> },
          { label: text.columns.started, value: <Ago value={s.startedAt} /> },
          { label: text.finished, value: <Ago value={s.finishedAt} never={s.state === "open" ? text.stillRunning : text.didNotFinish} /> },
          { label: text.read, value: `${text.sources[s.source] ?? s.source}, ${s.mode === "full" ? text.everything : text.changes}` },
        ]}
      />
      <NextSteps scan={s} role={role} onRetried={refresh} />
      <ScanNote scan={s} />
      <Table
        caption={text.detectors}
        columns={coverageColumns}
        rows={s.coverage}
        rowKey={(u) => u.detector}
        empty={<Text tone="muted">{text.noDetectors}</Text>}
      />
      <Disclosure title={sharedText.technical}>
        <DescriptionList
          facts={[
            { label: text.scanID, value: <CopyField value={s.id} label={sharedText.copyID(text.scanID)} /> },
            { label: text.collectorID, value: <CopyField value={s.collectorId} label={sharedText.copyID(text.collectorID)} /> },
          ]}
        />
      </Disclosure>
    </>
  );
}

// ScanView lists scans, newest first, or shows one scan when the address
// names it. Both refresh themselves while something is still changing.
export function ScanView({ scanId, query = "", role = "viewer" }: { scanId: string; query?: string; role?: Role }) {
  const id = scanId.toLowerCase();
  if (!scanId)
    return (
      <Stack>
        <PageHeader title={routeText.pages.scan} description={text.about} />
        <ScanList key={query} query={query} />
      </Stack>
    );
  return (
    <Stack>
      <a href="#/scan">{text.allScans}</a>
      <PageHeader title={text.one} />
      {isUUID(id) ? (
        <ScanDetail key={id} id={id} role={role} />
      ) : (
        <Banner tone="error" action={<a href="#/scan">{text.seeAll}</a>}>
          {text.badLink}
        </Banner>
      )}
    </Stack>
  );
}
