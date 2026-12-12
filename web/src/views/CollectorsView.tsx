import { useCallback, useId, useState, type FormEvent } from "react";
import { api, isToken, type Collector, type CollectorState } from "../api";
import { Ago, Id, Status, useNow } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { usePoll } from "../usePoll";
import { refreshMs } from "./ScanView";
import { OutcomeLine, saved, useAction } from "../useAction";
import { NextStep } from "./HomeView";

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
            <table>
              <thead>
                <tr>
                  <th scope="col">Collector</th>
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
                    <td>
                      <Id value={c.id} />
                    </td>
                    <td>
                      <span className={`chip chip-${connectionTone[connection(c.heartbeat, now)]}`}>
                        {connectionText[connection(c.heartbeat, now)]}
                      </span>
                    </td>
                    <td>
                      <span className={`state state-${c.status}`}>{c.status}</span>
                    </td>
                    <td>{c.version || <span className="muted">unknown</span>}</td>
                    <td>
                      <Ago value={c.heartbeat} />
                    </td>
                    <td>
                      {c.lastScanId ? (
                        <a href={`#/scan/${encodeURIComponent(c.lastScanId)}`}>{c.lastScanId.slice(0, 8)}…</a>
                      ) : (
                        <span className="muted">none</span>
                      )}
                    </td>
                    <td>{c.capabilities.length ? c.capabilities.join(", ") : <span className="muted">none reported</span>}</td>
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
      {selected && <StatusForm key={selected.id} collector={selected} onChanged={retry} onClose={() => setSelected(null)} />}
    </section>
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
    <section className="panel" aria-labelledby="status-title">
      <h2 id="status-title">
        Change status of <Id value={collector.id} />
      </h2>
      <button type="button" onClick={onClose}>
        Close
      </button>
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
    </section>
  );
}
