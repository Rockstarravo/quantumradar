import { useCallback, useId, useState, type FormEvent } from "react";
import { api, isToken, type Collector, type CollectorState } from "../api";
import { Ago, Id, Status, relativeTime, useNow } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { usePoll } from "../usePoll";
import { refreshMs } from "./ScanView";
import { OutcomeLine, saved, useAction } from "../useAction";
import { NextStep } from "./shared";
import {
  collectorAdvice,
  collectorErrorLabel,
  collectorStateCodes,
  collectorStateLabel,
  collectorStateTone,
  detectorLabel,
  type CollectorStep,
} from "../labels";
import { Drawer, CopyButton, Confirm, StateBadge } from "../ui";

const statusText: Record<string, string> = { active: "Active", suspended: "Suspended", revoked: "Revoked" };

// capabilityLabel names a reported detector, such as x509-certificate:1,
// in words; the exact report stays on hover.
export function capabilityLabel(capability: string): string {
  return detectorLabel(capability.split(":")[0] ?? capability);
}

// stateFilter reads the state filter from the fragment's query: a comma
// list of states or "attention". Anything else is passed on for the
// server to refuse, so a mistyped link says so instead of showing all.
export function stateFilter(query: string): string {
  return new URLSearchParams(query).get("state") ?? "";
}

// filterLabel says which collectors a filter shows.
export function filterLabel(filter: string): string {
  if (filter === "attention") return "collectors that need attention";
  return `collectors that are ${filter
    .split(",")
    .map((s) => collectorStateLabel(s).toLowerCase())
    .join(" or ")}`;
}

// StateChip is a collector's state as a word with a tone.
export function StateChip({ state }: { state: string }) {
  return <StateBadge state={collectorStateTone(state)}>{collectorStateLabel(state)}</StateBadge>;
}

export function CollectorsView({ query = "" }: { query?: string }) {
  const filter = stateFilter(query);
  const pager = usePager();
  // A new filter starts at the first page. This is done while rendering,
  // so the old filter's cursor is never sent with the new one.
  const [shown, setShown] = useState(filter);
  if (shown !== filter) {
    setShown(filter);
    pager.reset();
  }
  const cursor = pager.cursor;
  const fetcher = useCallback((background: boolean) => api.collectors(cursor, background, filter), [cursor, filter]);
  const [load, retry, refresh] = useLoad(fetcher, `collectors:${filter}:${cursor ?? ""}`);
  usePoll(refresh, refreshMs);
  const [selected, setSelected] = useState<Collector | null>(null);
  const [details, setDetails] = useState<string | null>(null);
  // The drawer shows the collector as the list last loaded it, so it
  // follows each refresh.
  const detailed = details && load.state === "ok" ? (load.value.items.find((c) => c.id === details) ?? null) : null;
  return (
    <section aria-labelledby="collectors-title">
      <h1 id="collectors-title">Collectors</h1>
      <p className="muted live">Updates every {refreshMs / 1000} seconds while this page is open.</p>
      <StateFilter filter={filter} />
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          filter ? (
            <NextStep title={`No ${filterLabel(filter)}.`} href="#/collectors" action="Show all collectors">
              {null}
            </NextStep>
          ) : (
            <NextStep
              title="No collectors are enrolled yet. Issue an enrollment for a host, then run the install command on it."
              href="#/fleet"
              action="Go to Fleet"
            >
              {null}
            </NextStep>
          )
        ) : (
          <>
            <table className="stack">
              <thead>
                <tr>
                  <th scope="col">Collector</th>
                  <th scope="col">Assigned to</th>
                  <th scope="col">Health</th>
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
                    <td data-label="Health">
                      <StateChip state={c.state} />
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
                    <td className="actions">
                      <button type="button" onClick={() => setDetails(c.id)} aria-label={`Details of collector ${c.id}`}>
                        Details
                      </button>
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
      {detailed && <CollectorDetails key={detailed.id} collector={detailed} onChanged={refresh} onClose={() => setDetails(null)} />}
    </section>
  );
}

// StateFilter picks which collectors the list shows. The choice lives in
// the fragment, so Home, Fleet and System health can link to it.
function StateFilter({ filter }: { filter: string }) {
  const known = filter === "" || filter === "attention" || collectorStateCodes.includes(filter);
  return (
    <form className="filters" onSubmit={(e) => e.preventDefault()} aria-label="Filter collectors">
      <label>
        <span>Show</span>
        <select
          value={filter}
          onChange={(e) => {
            window.location.hash = e.target.value ? `#/collectors?state=${encodeURIComponent(e.target.value)}` : "#/collectors";
          }}
        >
          <option value="">All collectors</option>
          <option value="attention">Needing attention</option>
          {collectorStateCodes.map((s) => (
            <option key={s} value={s}>
              {collectorStateLabel(s)}
            </option>
          ))}
          {!known && <option value={filter}>{filterLabel(filter)}</option>}
        </select>
      </label>
    </form>
  );
}

// hostHref is the scans page of the first host a collector is assigned to.
function hostHref(c: Collector): string | null {
  const first = c.assets[0];
  return first ? `#/scan?assetId=${encodeURIComponent(first.assetId)}` : null;
}

// CollectorDetails says what is wrong with one collector, what Quantum
// Radar is already doing about it and the one thing to do next.
function CollectorDetails({ collector: c, onChanged, onClose }: { collector: Collector; onChanged: () => void; onClose: () => void }) {
  const now = useNow();
  const advice = collectorAdvice({ ...c, hostHref: hostHref(c) }, now, (t) => relativeTime(t, now));
  const [outcome, run] = useAction();
  const reactivate = async () => {
    if (
      await run(async () =>
        (await api.setCollectorStatus(c.id, "active", "reactivated")).replayed ? "It was already active." : "Collector reactivated.",
      )
    )
      onChanged();
  };
  return (
    <Drawer
      title={
        <>
          Collector <Id value={c.id} />
        </>
      }
      onClose={onClose}
    >
      <p>
        <StateChip state={c.state} />
      </p>
      <dl className="advice">
        <dt>What is wrong</dt>
        <dd>{advice.problem}</dd>
        <dt>What Quantum Radar is doing</dt>
        <dd>{advice.doing}</dd>
        {advice.steps.length > 0 && <dt>Next step</dt>}
        {advice.steps.map((s) => (
          <dd key={s.text}>
            <NextAction step={s} collector={c} onReactivate={() => void reactivate()} busy={outcome.busy} />
          </dd>
        ))}
      </dl>
      <OutcomeLine outcome={outcome} />
      <h3>Last report</h3>
      <dl className="facts">
        <dt>Last heard from</dt>
        <dd>
          <Ago value={c.heartbeat} />
        </dd>
        <dt>Scans waiting to send</dt>
        <dd>{c.scansWaiting === null ? <span className="muted">not reported by this version</span> : c.scansWaiting}</dd>
        <dt>Scans dropped in the last 7 days</dt>
        <dd>{c.scansDropped.dropped}</dd>
        {c.lastError && (
          <>
            <dt>Last problem it reported</dt>
            <dd>{collectorErrorLabel(c.lastError)}</dd>
          </>
        )}
        <dt>Assigned to</dt>
        <dd>
          <AssetNames collector={c} />
        </dd>
      </dl>
    </Drawer>
  );
}

// NextAction renders one next step: a command with a Copy button, a link,
// or reactivating the collector after a confirmation.
function NextAction({ step, collector, onReactivate, busy }: { step: CollectorStep; collector: Collector; onReactivate: () => void; busy: boolean }) {
  switch (step.kind) {
    case "command":
      return (
        <>
          <span>{step.text}</span>
          <span className="command">
            <code>{step.command}</code> <CopyButton text={step.command} ariaLabel={`Copy the command ${step.command}`} small />
          </span>
        </>
      );
    case "link":
      return (
        <>
          <span>{step.text}</span>{" "}
          <a className="button" href={step.href}>
            {step.action}
          </a>
        </>
      );
    case "reactivate":
      return (
        <>
          <span>{step.text}</span>{" "}
          <Confirm
            label="Reactivate"
            ariaLabel={`Reactivate collector ${collector.id}`}
            question={`Let collector ${collector.id.slice(0, 8)} send scans again?`}
            action="Reactivate"
            disabled={busy}
            onConfirm={onReactivate}
          />
        </>
      );
  }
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
