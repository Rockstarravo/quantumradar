import { useCallback } from "react";
import { api, isUUID, roleRank, type Role, type ScanFilters, type ScanState, type ScanStatus } from "../api";
import { Ago, Id, Status } from "../Status";
import { detectorLabel, omissionText } from "../labels";
import { CopyButton } from "../CopyButton";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { usePoll } from "../usePoll";
import { OutcomeLine, useAction } from "../useAction";

// refreshMs is how often the scans pages read again while open.
export const refreshMs = 15_000;

const shows: { value: ScanState | ""; label: string }[] = [
  { value: "", label: "All scans" },
  { value: "open", label: "Running" },
  { value: "sealed", label: "Finished" },
  { value: "expired", label: "Timed out" },
];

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

type Tone = "running" | "ok" | "warn" | "bad";

// scanChips names where a scan is, in words: whether it is still running,
// how it ended, and whether its results have reached the findings yet.
export function scanChips(s: ScanStatus): { text: string; tone: Tone }[] {
  if (s.state === "open") return [{ text: "Running", tone: "running" }];
  if (s.state === "expired") return [{ text: "Timed out", tone: "bad" }];
  const chips: { text: string; tone: Tone }[] = [];
  if (s.outcome === "complete") chips.push({ text: "Complete", tone: "ok" });
  else if (s.outcome === "partial") chips.push({ text: "Partial", tone: "warn" });
  else chips.push({ text: "Failed", tone: "bad" });
  if (s.projection === "pending") chips.push({ text: "Updating findings", tone: "running" });
  else if (s.projection === "failed") chips.push({ text: "Findings not updated", tone: "bad" });
  return chips;
}

// partialReason says why a partial scan missed part of its scope, as one
// sentence, or nothing when the scan is not partial or gave no reason.
export function partialReason(s: ScanStatus): string {
  if (s.outcome !== "partial" || s.omissions.length === 0) return "";
  const text = s.omissions.map(omissionText).join("; ");
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}.`;
}

function Chips({ scan }: { scan: ScanStatus }) {
  const reason = partialReason(scan);
  return (
    <>
      <span className="chips">
        {scanChips(scan).map((c) => (
          <span key={c.text} className={`chip chip-${c.tone}`}>
            {c.text}
          </span>
        ))}
      </span>
      {reason && <small className="muted">{reason}</small>}
    </>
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

function Progress({ scan }: { scan: ScanStatus }) {
  const text = progressText(scan);
  const known = scan.state === "sealed" && scan.eligible !== null;
  return (
    <span className="scan-progress">
      {scan.state === "open" && <progress aria-label={text} />}
      {known && <progress aria-label={text} value={scan.eligible === 0 ? 1 : scan.visited} max={scan.eligible || 1} />}
      <small>{text}</small>
    </span>
  );
}

// Live says the page refreshes itself.
function Live() {
  return <p className="muted live">Updates every {refreshMs / 1000} seconds while this page is open.</p>;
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

function ScanList({ query }: { query: string }) {
  const { assetId, state } = scanFiltersFrom(query);
  const pager = usePager();
  const cursor = pager.cursor;
  const fetcher = useCallback((background: boolean) => api.scans({ assetId, state }, cursor, background), [assetId, state, cursor]);
  const [load, retry, refresh] = useLoad(fetcher, `scans:${assetId}:${state}:${cursor ?? ""}`);
  usePoll(refresh, refreshMs);
  const hostName = load.state === "ok" ? load.value.items.find((s) => s.assetId === assetId)?.assetName : undefined;
  return (
    <>
      <div className="filters">
        <label>
          <span>Show</span>
          <select value={state} onChange={(e) => (window.location.hash = listHash({ assetId, state: e.target.value as ScanState | "" }))}>
            {shows.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
        {assetId && (
          <p>
            Host <strong>{hostName ?? <Id value={assetId} />}</strong> <a href={listHash({ assetId: "", state })}>Show all hosts</a>
          </p>
        )}
      </div>
      <Live />
      {assetId && !state && pager.page === 1 && load.state === "ok" && (
        <p aria-live="polite">
          {scanGuidance(load.value.items[0])} <a href={`#/findings?assetId=${encodeURIComponent(assetId)}`}>View host findings</a>
        </p>
      )}
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        !(assetId && !state && pager.page === 1 && load.value.items.length === 0) &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          <p className="muted">
            {state || assetId
              ? "No scans match. Show all scans to see the rest."
              : "No scans yet. Collectors check for due scans every 15 minutes by default. Check the schedule in Fleet."}
          </p>
        ) : (
          <>
            <table className="stack">
              <thead>
                <tr>
                  <th scope="col">Host</th>
                  <th scope="col">Started</th>
                  <th scope="col">State</th>
                  <th scope="col">Progress</th>
                  <th scope="col">
                    <span className="visually-hidden">Details</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((s) => (
                  <tr key={s.id}>
                    <td data-label="Host">
                      <a href={listHash({ assetId: s.assetId, state })}>{s.assetName}</a>
                    </td>
                    <td data-label="Started">
                      <Ago value={s.receivedAt} />
                    </td>
                    <td data-label="State">
                      <Chips scan={s} />
                    </td>
                    <td data-label="Progress">
                      <Progress scan={s} />
                    </td>
                    <td>
                      <a href={`#/scan/${encodeURIComponent(s.id)}`} aria-label={`Details of the scan of ${s.assetName}`}>
                        Details
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <nav className="pager" aria-label="Pages">
              <button type="button" onClick={pager.back} disabled={!pager.canGoBack}>
                Previous
              </button>
              <span>Page {pager.page}</span>
              <button type="button" onClick={() => load.value.nextCursor && pager.next(load.value.nextCursor)} disabled={!load.value.nextCursor}>
                Next
              </button>
            </nav>
          </>
        ))}
    </>
  );
}

const sources: Record<string, string> = { host: "Files on the host", git: "A Git repository" };

// nextSteps says, for a scan that did not go to plan, what happens now and
// what anyone can do. Scans are started by collectors on their own
// schedule, so the console cannot start one; it can only queue a failed
// findings update again, and only for an operator.
function NextSteps({ scan, role, onRetried }: { scan: ScanStatus; role: Role; onRetried: () => void }) {
  const [outcome, run] = useAction();
  const lines: string[] = [];
  if (scan.state === "expired")
    lines.push("The collector stopped sending before this scan finished, so it was set aside. Its next scheduled run starts a new scan.");
  else if (scan.outcome === "failed")
    lines.push(
      "The collector reported that this scan failed. It tries again on its next scheduled run. If this keeps happening, look at the collector's log on the host.",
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
      return "Queued again. The findings will update shortly.";
    });
  return (
    <section className="next-steps" aria-labelledby="next-title">
      <h2 id="next-title">What happens next</h2>
      {lines.map((l) => (
        <p key={l}>{l}</p>
      ))}
      {failed &&
        (operator ? (
          <p>
            <button type="button" disabled={outcome.busy} onClick={() => void retry()}>
              Update the findings again
            </button>
          </p>
        ) : (
          <p className="muted">Ask an operator to update the findings again from this scan.</p>
        ))}
      <OutcomeLine outcome={outcome} />
    </section>
  );
}

function ScanDetail({ id, role }: { id: string; role: Role }) {
  const fetcher = useCallback((background: boolean) => api.scan(id, background), [id]);
  const [load, retry, refresh] = useLoad<ScanStatus>(fetcher, `scan:${id}`);
  // A scan changes only while it runs or its findings are being updated.
  const live = load.state === "ok" && (load.value.state === "open" || load.value.projection === "pending");
  usePoll(refresh, refreshMs, live);
  return (
    <>
      <p>
        <a href="#/scan">All scans</a>
      </p>
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <>
          {live && <Live />}
          <dl>
            <dt>Host</dt>
            <dd>
              <a href={listHash({ assetId: load.value.assetId, state: "" })}>{load.value.assetName}</a>
            </dd>
            <dt>State</dt>
            <dd>
              <Chips scan={load.value} />
            </dd>
            <dt>Progress</dt>
            <dd>
              <Progress scan={load.value} />
            </dd>
            <dt>Started</dt>
            <dd>
              <Ago value={load.value.startedAt} />
            </dd>
            <dt>Finished</dt>
            <dd>
              <Ago value={load.value.finishedAt} never={load.value.state === "open" ? "still running" : "did not finish"} />
            </dd>
            <dt>What it read</dt>
            <dd>
              {sources[load.value.source] ?? load.value.source}, {load.value.mode === "full" ? "everything" : "only what changed"}
            </dd>
            <dt>Collector</dt>
            <dd>
              <Id value={load.value.collectorId} copy />
            </dd>
            <dt>Scan ID</dt>
            <dd>
              <code>{load.value.id}</code> <CopyButton text={load.value.id} ariaLabel="Copy the scan ID" small />
            </dd>
          </dl>
          <NextSteps scan={load.value} role={role} onRetried={refresh} />
          {load.value.coverage.length > 0 && (
            <table className="stack">
              <caption>What each detector read</caption>
              <thead>
                <tr>
                  <th scope="col">Detector</th>
                  <th scope="col" className="num">
                    To read
                  </th>
                  <th scope="col" className="num">
                    Read
                  </th>
                  <th scope="col" className="num">
                    Skipped
                  </th>
                  <th scope="col" className="num">
                    No access
                  </th>
                  <th scope="col" className="num">
                    Unsupported
                  </th>
                  <th scope="col" className="num">
                    Over budget
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.coverage.map((u) => (
                  <tr key={u.detector}>
                    <th scope="row" title={`${u.detector}@${u.detectorVersion}`}>
                      {detectorLabel(u.detector)}
                    </th>
                    <td data-label="To read" className="num">
                      {u.eligible ?? <span className="muted">unknown</span>}
                    </td>
                    <td data-label="Read" className="num">
                      {u.visited}
                    </td>
                    <td data-label="Skipped" className="num">
                      {u.skipped}
                    </td>
                    <td data-label="No access" className="num">
                      {u.inaccessible}
                    </td>
                    <td data-label="Unsupported" className="num">
                      {u.unsupported}
                    </td>
                    <td data-label="Over budget" className="num">
                      {u.budgetExceeded}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </>
  );
}

// ScanView lists scans, newest first, or shows one scan when the address
// names it. Both refresh themselves while something is still changing.
export function ScanView({ scanId, query = "", role = "viewer" }: { scanId: string; query?: string; role?: Role }) {
  const id = scanId.toLowerCase();
  return (
    <section aria-labelledby="scan-title">
      <h1 id="scan-title">{scanId ? "Scan" : "Scans"}</h1>
      {scanId ? (
        isUUID(id) ? (
          <ScanDetail key={id} id={id} role={role} />
        ) : (
          <p className="error" role="alert">
            This link does not name a scan. <a href="#/scan">See all scans</a>
          </p>
        )
      ) : (
        <ScanList key={query} query={query} />
      )}
    </section>
  );
}
