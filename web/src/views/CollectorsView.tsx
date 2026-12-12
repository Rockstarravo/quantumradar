import { useCallback, useId, useState, type FormEvent } from "react";
import { api, isToken, type Collector, type CollectorState } from "../api";
import { Ago, Id, Status, useNow } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { usePoll } from "../usePoll";
import { refreshMs } from "./ScanView";
import { OutcomeLine, saved, useAction } from "../useAction";
import { NextStep } from "./HomeView";
import { detectorLabel } from "../labels";
import { Drawer } from "../Drawer";

// onlineWithinMs is how recent a heartbeat must be for a collector to count
// as online. A collector reports once a run, every 15 minutes by default,
// so an hour allows for a slow run or a missed one; a collector installed
// with a longer --interval shows as offline between its runs.
export const onlineWithinMs = 60 * 60 * 1000;

// connection says whether a collector has been heard from lately.
export function connection(heartbeat: string | null, now: number): "online" | "offline" | "never" {
  if (!heartbeat) return "never";
  // An unreadable time compares false, so it reads as offline.
  return now - new Date(heartbeat).getTime() <= onlineWithinMs ? "online" : "offline";
}

const statusText: Record<string, string> = { active: "Active", suspended: "Suspended", revoked: "Revoked" };

// capabilityLabel names a reported detector, such as x509-certificate:1,
// in words; the exact report stays on hover.
export function capabilityLabel(capability: string): string {
  return detectorLabel(capability.split(":")[0] ?? capability);
}

const connectionText = { online: "Online", offline: "Offline", never: "Never connected" };
const connectionTone = { online: "ok", offline: "bad", never: "muted" };

export function CollectorsView() {
  const pager = usePager();
  const cursor = pager.cursor;
  const fetcher = useCallback((background: boolean) => api.collectors(cursor, background), [cursor]);
  const [load, retry, refresh] = useLoad(fetcher, `collectors:${cursor ?? ""}`);
  usePoll(refresh, refreshMs);
  const now = useNow();
  const [selected, setSelected] = useState<Collector | null>(null);
  return (
    <section aria-labelledby="collectors-title">
      <h1 id="collectors-title">Collectors</h1>
      <p className="muted live">Updates every {refreshMs / 1000} seconds while this page is open.</p>
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          <NextStep
            message="No collectors are enrolled yet. Issue an enrollment for a host, then run the install command on it."
            href="#/fleet"
            action="Go to Fleet"
          />
        ) : (
          <>
            <table className="stack">
              <thead>
                <tr>
                  <th scope="col">Collector</th>
                  <th scope="col">Assigned to</th>
                  <th scope="col">Connection</th>
                  <th scope="col">Status</th>
                  <th scope="col">Version</th>
                  <th scope="col">Last heard from</th>
                  <th scope="col">Last scan</th>
                  <th scope="col">Detectors</th>
                  <th scope="col">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((c) => (
                  <tr key={c.id}>
                    <td data-label="Collector">
                      <Id value={c.id} copy />
                    </td>
                    <td data-label="Assigned to">
                      <AssetNames collector={c} />
                    </td>
                    <td data-label="Connection">
                      <span className={`chip chip-${connectionTone[connection(c.heartbeat, now)]}`}>
                        {connectionText[connection(c.heartbeat, now)]}
                      </span>
                    </td>
                    <td data-label="Status">
                      <span className={`state state-${c.status}`}>{statusText[c.status] ?? c.status}</span>
                    </td>
                    <td data-label="Version">{c.version || <span className="muted">unknown</span>}</td>
                    <td data-label="Last heard from">
                      <Ago value={c.heartbeat} />
                    </td>
                    <td data-label="Last scan">
                      {c.lastScanId ? (
                        <a href={`#/scan/${encodeURIComponent(c.lastScanId)}`} aria-label={`Latest scan by collector ${c.id.slice(0, 8)}`}>
                          Latest scan
                        </a>
                      ) : (
                        <span className="muted">none</span>
                      )}
                    </td>
                    <td data-label="Detectors" title={c.capabilities.join(", ")}>
                      {c.capabilities.length ? c.capabilities.map(capabilityLabel).join(", ") : <span className="muted">none reported</span>}
                    </td>
                    <td>
                      {c.status !== "revoked" && (
                        <button type="button" onClick={() => setSelected(c)} aria-label={`Change status of ${c.id}`}>
                          Change status
                        </button>
                      )}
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
      {selected && <StatusForm key={selected.id} collector={selected} onChanged={refresh} onClose={() => setSelected(null)} />}
    </section>
  );
}

// AssetNames lists the hosts a collector is assigned to, each linked to
// its scans, and says when an assignment ends.
function AssetNames({ collector: c }: { collector: Collector }) {
  if (c.assets.length === 0) return <span className="muted">no host</span>;
  return (
    <ul className="plain">
      {c.assets.map((a) => (
        <li key={a.assetId}>
          <a href={`#/scan?assetId=${encodeURIComponent(a.assetId)}`}>{a.name}</a>
          {a.expiresAt && (
            <span className="muted">
              {" "}
              · assignment ends <Ago value={a.expiresAt} />
            </span>
          )}
        </li>
      ))}
      {c.assetsTruncated && <li className="muted">and more not shown</li>}
    </ul>
  );
}

// StatusForm changes one collector's status. Revoking is final: the server
// refuses any later change and revokes the collector's certificates, so it
// needs an explicit confirmation.
function StatusForm({ collector, onChanged, onClose }: { collector: Collector; onChanged: () => void; onClose: () => void }) {
  const choices = (["active", "suspended", "revoked"] as CollectorState[]).filter((s) => s !== collector.status);
  const [status, setStatus] = useState<CollectorState>(choices[0] ?? "suspended");
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [tried, setTried] = useState(false);
  const [outcome, run] = useAction();
  const reasonId = useId();
  const badReason = !isToken(reason);
  const needsConfirm = status === "revoked" && !confirmed;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (badReason || needsConfirm) return;
    if (await run(async () => saved(await api.setCollectorStatus(collector.id, status, reason)))) onChanged();
  };
  return (
    <Drawer
      title={
        <>
          Change status of <Id value={collector.id} />
        </>
      }
      onClose={onClose}
    >
      <form className="grid" onSubmit={submit} noValidate>
        <label>
          <span>New status</span>
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as CollectorState);
              setConfirmed(false);
            }}
          >
            {choices.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <div className="field">
          <label htmlFor={reasonId}>Reason code</label>
          <input
            id={reasonId}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            aria-invalid={tried && badReason ? "true" : undefined}
            aria-describedby={`${reasonId}-hint`}
          />
          <small id={`${reasonId}-hint`} className="muted">
            Recorded in the audit log. Letters, digits and _ . : - only.
          </small>
        </div>
        {status === "revoked" && (
          <label className="check">
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
            <span>I understand that a revoked collector can never upload again and its certificates stop working.</span>
          </label>
        )}
        <div>
          <button type="submit" disabled={outcome.busy}>
            {status === "revoked" ? "Revoke for good" : "Change status"}
          </button>
        </div>
        {tried && (badReason || needsConfirm) && (
          <p className="error" role="alert">
            {badReason ? "Enter a reason code." : "Confirm the revocation first."}
          </p>
        )}
      </form>
      <OutcomeLine outcome={outcome} />
    </Drawer>
  );
}
