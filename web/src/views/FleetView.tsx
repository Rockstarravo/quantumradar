import { useId, useState, type FormEvent } from "react";
import { api, ApiError, isDisplayName, isToken, tidyName, type Asset, type AssetInput, type Collector, type HostContext } from "../api";
import { Field } from "../ui";
import { hostDetectors } from "../hostScope";
import { Id, Status, Time } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { OutcomeLine, saved, useAction, words } from "../useAction";
import { AddHost } from "./AddHost";
import { defaultSchedule, Schedule, scheduleFields } from "./Schedule";
import { Enrollment } from "./Enrollment";
import { AttentionCount, NextStep } from "./shared";
import { contextSummary, reachChoices, reachLabel, scaleChoices, scaleLabel } from "../priority";
import { Drawer, Confirm } from "../ui";

// FleetView lists assets with their scopes and assigned collectors, and
// lets an operator register assets and manage one asset at a time. The
// server checks every write again; the checks here only explain mistakes
// before anything is sent. With add set (the #/fleet/add link), the Add a
// host wizard opens.
export function FleetView({ add = false }: { add?: boolean }) {
  const pager = usePager();
  const [load, retry, refresh] = useLoad(() => api.assets(pager.cursor), `assets:${pager.cursor ?? ""}`);
  // The managed asset is kept apart from the page, so reloading the list
  // after a write does not close the panel or lose what it shows.
  const [selected, setSelected] = useState<Asset | null>(null);
  const [adding, setAdding] = useState(add);
  // Following the link again opens the wizard. This is done while rendering,
  // not in an effect: an effect can run after a quick Cancel and reopen it.
  const [linkOpen, setLinkOpen] = useState(add);
  if (add !== linkOpen) {
    setLinkOpen(add);
    if (add) setAdding(true);
  }
  const closeWizard = () => {
    setAdding(false);
    // Leave #/fleet/add, so the same link opens the wizard again.
    if (window.location.hash === "#/fleet/add") window.location.hash = "#/fleet";
  };
  // The panel shows the asset as the list last loaded it, in the same
  // render, so a save never uses a revision the list has already replaced.
  const managed = selected && load.state === "ok" ? (load.value.items.find((a) => a.id === selected.id) ?? selected) : selected;
  // The count is a hint: if it cannot be read, the page goes on without it.
  const [summary] = useLoad(() => api.collectorSummary(), "collector-summary");

  return (
    <section aria-labelledby="fleet-title">
      <h1 id="fleet-title">Fleet</h1>
      <AttentionCount summary={summary.state === "ok" ? summary.value : null} />
      {adding ? (
        <AddHost onChanged={retry} onClose={closeWizard} />
      ) : (
        // An empty list offers the same button in its empty state.
        !(load.state === "ok" && load.value.items.length === 0 && pager.page === 1) && (
          <p className="actions">
            <button type="button" className="primary" onClick={() => setAdding(true)}>
              Add a host
            </button>
          </p>
        )
      )}
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          !adding && (
            <NextStep
              title="No hosts are registered yet. Add the first one to start the inventory."
              action="Add a host"
              onClick={() => setAdding(true)}
            >
              {null}
            </NextStep>
          )
        ) : (
          <>
            <table className="stack">
              <thead>
                <tr>
                  <th scope="col">Asset</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Identity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Scopes</th>
                  <th scope="col">Collectors</th>
                  <th scope="col">For ranking</th>
                  <th scope="col">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((a) => (
                  <tr key={a.id}>
                    <td data-label="Asset">
                      <span>
                        {a.displayHandle} <Id value={a.id} copy />
                      </span>
                    </td>
                    <td data-label="Kind">{kindText[a.kind] ?? a.kind}</td>
                    <td data-label="Identity">
                      <span>
                        {a.namespace} / {a.externalIdentity}
                      </span>
                    </td>
                    <td data-label="Status">
                      <span className={`state state-${a.status}`}>{assetStatusText[a.status] ?? a.status}</span>
                    </td>
                    <td data-label="Scopes">
                      <ScopeList asset={a} />
                    </td>
                    <td data-label="Collectors">
                      <CollectorList asset={a} />
                    </td>
                    <td data-label="For ranking">
                      <span className={a.context.revision === 0 ? "muted" : undefined}>{contextSummary(a.context)}</span>
                    </td>
                    <td className="row-actions">
                      <button type="button" onClick={() => setSelected(a)} aria-label={`Manage ${a.displayHandle}`}>
                        Manage
                      </button>
                      <a href={`#/scan?assetId=${encodeURIComponent(a.id)}`} aria-label={`Scans of ${a.displayHandle}`}>
                        Scans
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
      {/* A save reloads the list quietly, so the table behind the drawer, and
          the button focus returns to, stay in place. */}
      {managed && <AssetPanel key={managed.id} asset={managed} onChanged={refresh} onClose={() => setSelected(null)} />}
      <RegisterAsset onSaved={retry} />
    </section>
  );
}

const kindText: Record<string, string> = { host: "Host", repository: "Repository" };
// The schema allows only these two; Coverage counts "expected" assets too.
const assetStatusText: Record<string, string> = { expected: "Expected", retired: "Retired" };

function ScanNow({ assetId, scopeId }: { assetId: string; scopeId: string }) {
  const [outcome, run] = useAction();
  const request = () =>
    run(async () => {
      await api.requestScan(assetId, scopeId);
      return "Scan queued for the next collector check-in. The default check-in interval is 15 minutes.";
    });
  return (
    <div>
      <button type="button" disabled={outcome.busy} onClick={request}>
        Scan now
      </button>
      <OutcomeLine outcome={outcome} />
    </div>
  );
}

function ScopeList({ asset }: { asset: Asset }) {
  const canQueue = asset.kind === "host" && asset.status === "expected" && asset.collectors.length > 0;
  if (asset.scopes.length === 0) return <span className="muted">none</span>;
  return (
    <ul className="plain">
      {asset.scopes.map((s) => (
        <li key={s.scopeId}>
          {s.selectorHandles.join(", ")} → {s.detectors.join(", ")} · revision {s.revision} ·{" "}
          {s.dailyUTC ? `daily at ${s.dailyUTC} UTC` : s.scanHours ? `every ${s.scanHours} h` : "legacy schedule"} ·{" "}
          {s.freshnessHours ? `stale after ${s.freshnessHours} h` : "no freshness limit"}
          {canQueue && <ScanNow assetId={asset.id} scopeId={s.scopeId} />}
        </li>
      ))}
      {asset.scopesTruncated && <li className="muted">and more not shown</li>}
    </ul>
  );
}

function CollectorList({ asset }: { asset: Asset }) {
  if (asset.collectors.length === 0) return <span className="muted">none</span>;
  return (
    <ul className="plain">
      {asset.collectors.map((c) => (
        <li key={c.collectorId}>
          <Id value={c.collectorId} />{" "}
          {c.expiresAt ? (
            <>
              until <Time value={c.expiresAt} />
            </>
          ) : (
            "with no end"
          )}
        </li>
      ))}
      {asset.collectorsTruncated && <li className="muted">and more not shown</li>}
    </ul>
  );
}

const tokenHint = "Letters, digits and _ . : - only, up to 96 characters.";
export const nameHint = "How it appears in QuantumRadar. Spaces are fine, such as Web server 1.";

// RegisterAsset registers any kind of asset by its raw fields, for
// repositories and for hosts the wizard does not fit.
function RegisterAsset({ onSaved }: { onSaved: () => void }) {
  // One ID per asset being entered: sending the same form again after a
  // lost answer is then a replay, not a second asset.
  const [id, setId] = useState(() => crypto.randomUUID());
  const [form, setForm] = useState<AssetInput>({ kind: "host", namespace: "", externalIdentity: "", displayHandle: "" });
  const [tried, setTried] = useState(false);
  const [outcome, run] = useAction();
  const bad = {
    namespace: !isToken(form.namespace),
    externalIdentity: !isToken(form.externalIdentity),
    displayHandle: !isDisplayName(tidyName(form.displayHandle)),
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (bad.namespace || bad.externalIdentity || bad.displayHandle) return;
    const ok = await run(async () => saved(await api.registerAsset(id, { ...form, displayHandle: tidyName(form.displayHandle) })));
    if (ok) {
      onSaved();
      setId(crypto.randomUUID());
      setForm({ kind: form.kind, namespace: form.namespace, externalIdentity: "", displayHandle: "" });
      setTried(false);
    }
  };
  return (
    <details className="panel">
      <summary>Register a repository or another asset</summary>
      <form className="grid" onSubmit={submit} noValidate>
        <label>
          <span>Kind</span>
          <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as AssetInput["kind"] })}>
            <option value="host">host</option>
            <option value="repository">repository</option>
          </select>
        </label>
        <Field
          label="Namespace"
          value={form.namespace}
          onChange={(v) => setForm({ ...form, namespace: v })}
          invalid={tried && bad.namespace}
          hint={tokenHint}
        />
        <Field
          label="Identifier"
          value={form.externalIdentity}
          onChange={(v) => setForm({ ...form, externalIdentity: v })}
          invalid={tried && bad.externalIdentity}
          hint={`Unique within the namespace, such as the repository's path. ${tokenHint}`}
        />
        <Field
          label="Display name"
          value={form.displayHandle}
          onChange={(v) => setForm({ ...form, displayHandle: v })}
          invalid={tried && bad.displayHandle}
          hint={nameHint}
        />
        <div>
          <button type="submit" disabled={outcome.busy}>
            Register
          </button>
        </div>
      </form>
      {tried && (bad.namespace || bad.externalIdentity || bad.displayHandle) && (
        <p className="error" role="alert">
          {bad.namespace || bad.externalIdentity
            ? `The namespace and identifier use letters, digits and _ . : - only, up to 96 characters.`
            : "The display name has a character it may not hold, or is too long."}
        </p>
      )}
      <OutcomeLine outcome={outcome} />
    </details>
  );
}

function AssetPanel({ asset, onChanged, onClose }: { asset: Asset; onChanged: () => void; onClose: () => void }) {
  return (
    <Drawer
      title={
        <>
          Manage {asset.displayHandle} <Id value={asset.id} />
        </>
      }
      onClose={onClose}
    >
      <HostForm asset={asset} onChanged={onChanged} />
      <ScopeForm asset={asset} onChanged={onChanged} />
      <Assignments asset={asset} onChanged={onChanged} />
      <Enrollment assetId={asset.id} onEnrolled={onChanged} />
    </Drawer>
  );
}

// HostForm records what an operator knows about a host, which the ranking
// uses in place of its defaults. The draft is bound to the revision it
// started from, and a save is that revision plus one. When a newer one is
// saved (the list reloads with it, or the server refuses the save), the
// form shows the saved values beside the draft and sends nothing until the
// operator reloads: a refused save is never retried over someone's work.
function HostForm({ asset, onChanged }: { asset: Asset; onChanged: () => void }) {
  const c = asset.context;
  const [base, setBase] = useState(c);
  const [sensitivity, setSensitivity] = useState(c.sensitivity);
  const [exposure, setExposure] = useState(c.exposure);
  const [criticality, setCriticality] = useState(c.criticality);
  const [years, setYears] = useState(yearsText(c.confidentialityYears));
  const [refused, setRefused] = useState(false);
  const [tried, setTried] = useState(false);
  const [outcome, run, clear] = useAction();
  const y = years.trim();
  const badYears = y !== "" && !(/^\d{1,3}$/.test(y) && Number(y) <= 200);
  const conflict = refused || c.revision !== base.revision;
  const draft = { sensitivity, confidentialityYears: y === "" ? null : Number(y), exposure, criticality };
  const reload = () => {
    // Read again, in case the list has not caught up with the refusal.
    onChanged();
    // Until it has, the draft keeps its revision: loading the older values
    // would hide the newer save.
    if (c.revision === base.revision) return;
    setBase(c);
    setSensitivity(c.sensitivity);
    setExposure(c.exposure);
    setCriticality(c.criticality);
    setYears(yearsText(c.confidentialityYears));
    setRefused(false);
    setTried(false);
    clear();
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (conflict) return;
    setTried(true);
    if (badYears) return;
    const next = { ...draft, revision: base.revision + 1 };
    let stale = false;
    const ok = await run(async () => {
      try {
        return saved(await api.describeHost(asset.id, next));
      } catch (err) {
        stale = err instanceof ApiError && err.status === 409;
        throw err;
      }
    });
    if (ok) setBase(next);
    if (stale) setRefused(true);
    onChanged();
  };
  return (
    <section aria-labelledby="host-form-title">
      <h3 id="host-form-title">Describe for ranking</h3>
      <p className="muted">Findings are ranked by what you say here. Findings that rest on a default are marked assumed.</p>
      {conflict && (
        <HostConflict current={c} draft={draft} draftYears={y === "" ? "Not known" : y} waiting={c.revision === base.revision} onReload={reload} />
      )}
      <form className="grid" onSubmit={submit} noValidate>
        <Choice
          label="Reachable from"
          value={exposure}
          set={setExposure}
          choices={reachChoices}
          text={reachLabel}
          hint="Can the internet reach this host? If not known, ranking assumes the internet can reach it."
        />
        <Choice
          label="Criticality"
          value={criticality}
          set={setCriticality}
          choices={scaleChoices}
          text={scaleLabel}
          hint="How much would it matter if this host were compromised? If not known, nothing is assumed: internet-facing signatures stay Medium."
        />
        <Choice
          label="Sensitivity"
          value={sensitivity}
          set={setSensitivity}
          choices={scaleChoices}
          text={scaleLabel}
          hint="Recorded for reference. Does not affect Policy v1."
        />
        <Field
          label="Years the data must stay secret"
          value={years}
          onChange={setYears}
          invalid={tried && badYears}
          hint="A whole number from 0 to 200. 5 or more ranks its key exchange High. If empty, ranking assumes 2 years."
        />
        <div>
          <button type="submit" disabled={outcome.busy || conflict}>
            Save description
          </button>
        </div>
      </form>
      {tried && badYears && (
        <p className="error" role="alert">
          The years must be a whole number from 0 to 200, or empty.
        </p>
      )}
      <OutcomeLine outcome={outcome} />
      {outcome.message && <a href={`#/findings?assetId=${asset.id}`}>Check updated priorities for this host</a>}
    </section>
  );
}

function yearsText(years: number | null): string {
  return years === null ? "" : String(years);
}

function yearsLabel(years: number | null): string {
  return years === null ? "Not known" : String(years);
}

// HostConflict shows a newer saved description beside the draft. Only
// reloading, which replaces the draft with the saved values, lets the
// operator save again.
function HostConflict({
  current,
  draft,
  draftYears,
  waiting,
  onReload,
}: {
  current: HostContext;
  draft: Omit<HostContext, "revision" | "confidentialityYears">;
  draftYears: string;
  waiting: boolean;
  onReload: () => void;
}) {
  const id = useId();
  const rows: [string, string, string][] = [
    ["Reachable from", reachLabel(current.exposure), reachLabel(draft.exposure)],
    ["Criticality", scaleLabel(current.criticality), scaleLabel(draft.criticality)],
    ["Sensitivity", scaleLabel(current.sensitivity), scaleLabel(draft.sensitivity)],
    ["Years the data must stay secret", yearsLabel(current.confidentialityYears), draftYears],
  ];
  return (
    <section className="conflict" aria-labelledby={id}>
      <h4 id={id}>Someone else saved this host&apos;s description</h4>
      {waiting ? (
        <p className="muted">Your save was refused because a newer description is saved. Reload to see it.</p>
      ) : (
        <>
          <p>It changed after you started. Your draft was not saved. Compare, reload, then make your change again.</p>
          <table>
            <thead>
              <tr>
                <th scope="col">
                  <span className="visually-hidden">Field</span>
                </th>
                <th scope="col">Saved (revision {current.revision})</th>
                <th scope="col">Your draft</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(([label, a, b]) => (
                <tr key={label} className={a === b ? undefined : "changed"}>
                  <th scope="row">{label}</th>
                  <td>{a}</td>
                  <td>{b}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <p className="actions">
        <button type="button" className="primary" onClick={onReload}>
          Reload the saved description
        </button>
      </p>
    </section>
  );
}

// Choice is a labelled select with a hint.
function Choice({
  label,
  value,
  set,
  choices,
  text,
  hint,
}: {
  label: string;
  value: string;
  set: (v: string) => void;
  choices: readonly string[];
  text: (v: string) => string;
  hint: string;
}) {
  const id = useId();
  // A value this console does not offer stays selectable, so saving never
  // changes it silently.
  const all = choices.includes(value) ? choices : [...choices, value];
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => set(e.target.value)} aria-describedby={`${id}-hint`}>
        {all.map((v) => (
          <option key={v} value={v}>
            {text(v)}
          </option>
        ))}
      </select>
      <small id={`${id}-hint`} className="muted">
        {hint}
      </small>
    </div>
  );
}

const newScope = "new";

// ScopeForm adds a scope or revises one. The revision is the active one
// plus one, so nobody types it; if another operator saved in between, the
// server refuses and the list reloads.
function ScopeForm({ asset, onChanged }: { asset: Asset; onChanged: () => void }) {
  const host = asset.kind === "host";
  const [target, setTarget] = useState(newScope);
  const [baseRevision, setBaseRevision] = useState(0);
  const [newID, setNewID] = useState(() => crypto.randomUUID());
  const [handles, setHandles] = useState("");
  const [chosen, setChosen] = useState<string[]>(() => (host ? hostDetectors.filter((d) => d.byDefault).map((d) => d.id) : []));
  const [typed, setTyped] = useState("");
  const [schedule, setSchedule] = useState(defaultSchedule);
  const [freshness, setFreshness] = useState(24);
  const [tried, setTried] = useState(false);
  const [outcome, run, reset] = useAction();
  const current = asset.scopes.find((x) => x.scopeId === target);

  const stale = target !== newScope && current?.revision !== baseRevision;
  const choose = (scopeId: string) => {
    setTarget(scopeId);
    setTried(false);
    reset();
    const s = asset.scopes.find((x) => x.scopeId === scopeId);
    setBaseRevision(s?.revision ?? 0);
    setHandles(s ? s.selectorHandles.join(", ") : "");
    setChosen(s ? s.detectors : host ? hostDetectors.filter((d) => d.byDefault).map((d) => d.id) : []);
    setTyped(s ? s.detectors.join(", ") : "");
    setSchedule(s ? { scanHours: s.scanHours ?? 0, dailyUTC: s.dailyUTC ?? "", freshnessHours: s.freshnessHours } : defaultSchedule);
    setFreshness(s ? s.freshnessHours : 24);
  };

  const h = words(handles);
  const d = host ? chosen : words(typed);
  const bad = {
    handles: h.length === 0 || h.length > 100 || !h.every(isToken),
    detectors: d.length === 0 || d.length > 100 || !d.every(isToken),
  };
  // Detectors this console does not describe stay listed, so a revision
  // never drops them silently.
  const extra = chosen.filter((id) => !hostDetectors.some((x) => x.id === id));
  const choices = [...new Set([6, 12, 24, 168, freshness])];
  const toggle = (id: string, on: boolean) => setChosen((cur) => (on ? [...cur.filter((x) => x !== id), id] : cur.filter((x) => x !== id)));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (stale || bad.handles || bad.detectors) return;
    const scopeId = current ? current.scopeId : newID;
    const revision = current ? current.revision + 1 : 1;
    const timing = host ? scheduleFields(schedule) : { freshnessHours: freshness };
    const input = { revision, selectorHandles: h, detectors: d, ...timing };
    const ok = await run(async () => saved(await api.reviseScope(asset.id, scopeId, input)));
    if (ok && current) setBaseRevision(revision);
    // A refusal may mean another operator saved first: reload to show it.
    onChanged();
    if (ok && !current) {
      setNewID(crypto.randomUUID());
      setHandles("");
      setTried(false);
    }
  };
  return (
    <form className="grid" onSubmit={submit} noValidate aria-labelledby="scope-title">
      <h3 id="scope-title">What to scan</h3>
      <label>
        <span>Scope</span>
        <select value={target} onChange={(e) => choose(e.target.value)}>
          <option value={newScope}>New scope</option>
          {asset.scopes.map((s) => (
            <option key={s.scopeId} value={s.scopeId}>
              {s.selectorHandles.join(", ")}
            </option>
          ))}
        </select>
      </label>
      <Field
        label="Folder names"
        value={handles}
        onChange={setHandles}
        invalid={tried && bad.handles}
        hint="Names from the host's policy.json, separated by commas, such as etc."
      />
      {host ? (
        <fieldset className="checks" aria-invalid={tried && bad.detectors ? "true" : undefined}>
          <legend>Look for</legend>
          {hostDetectors.map((x) => (
            <label key={x.id} className="check">
              <input type="checkbox" checked={chosen.includes(x.id)} onChange={(e) => toggle(x.id, e.target.checked)} />
              <span>
                <strong>{x.label}</strong>
                <small className="muted">{x.description}</small>
              </span>
            </label>
          ))}
          {extra.map((id) => (
            <label key={id} className="check">
              <input type="checkbox" checked onChange={(e) => toggle(id, e.target.checked)} />
              <span>
                <strong>{id}</strong>
              </span>
            </label>
          ))}
        </fieldset>
      ) : (
        <Field label="Detectors" value={typed} onChange={setTyped} invalid={tried && bad.detectors} hint="Separated by commas." />
      )}
      {host ? (
        <Schedule value={schedule} onChange={setSchedule} legacy={current?.scanHours ? undefined : current?.freshnessHours} />
      ) : (
        <label>
          <span>Stale after</span>
          <select value={freshness} onChange={(e) => setFreshness(Number(e.target.value))}>
            {choices.map((hours) => (
              <option key={hours} value={hours}>
                {hours} hours
              </option>
            ))}
          </select>
        </label>
      )}
      <div>
        {stale && (
          <p>
            The scope changed. Review the latest settings before editing again.{" "}
            <button type="button" onClick={() => choose(current ? target : newScope)}>
              Discard draft and reload scope
            </button>
          </p>
        )}
        <button type="submit" disabled={outcome.busy || stale}>
          {current ? "Save changes" : "Add scope"}
        </button>
      </div>
      {tried && (bad.handles || bad.detectors) && (
        <p className="error" role="alert">
          {bad.handles ? "Enter at least one folder name from the host's policy.json." : "Choose at least one thing to look for."}
        </p>
      )}
      <OutcomeLine outcome={outcome} />
    </form>
  );
}

// Assignments lists the asset's collectors and assigns another from the
// enrolled ones; nobody pastes an ID.
function Assignments({ asset, onChanged }: { asset: Asset; onChanged: () => void }) {
  const [collectors] = useLoad(() => api.collectors(), `collectors-for:${asset.id}`);
  const [collectorId, setCollectorId] = useState("");
  const [until, setUntil] = useState("");
  const [tried, setTried] = useState(false);
  const [outcome, run] = useAction();
  const assigned = new Set(asset.collectors.map((c) => c.collectorId));
  const free: Collector[] = collectors.state === "ok" ? collectors.value.items.filter((c) => c.status === "active" && !assigned.has(c.id)) : [];
  const expiry = until === "" ? null : new Date(until);
  const bad = {
    collector: !free.some((c) => c.id === collectorId),
    until: expiry !== null && (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()),
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (bad.collector || bad.until) return;
    const ok = await run(async () => saved(await api.assign(collectorId, asset.id, expiry ? expiry.toISOString() : null)));
    if (ok) {
      onChanged();
      setCollectorId("");
      setUntil("");
      setTried(false);
    }
  };
  const unassign = (cid: string) =>
    run(async () => {
      const ack = await api.unassign(cid, asset.id);
      onChanged();
      return saved(ack);
    });
  return (
    <div>
      <h3>Collectors</h3>
      {asset.collectors.length === 0 ? (
        <p className="muted">No collector is assigned.</p>
      ) : (
        <ul className="plain">
          {asset.collectors.map((c) => (
            <li key={c.collectorId}>
              <Id value={c.collectorId} />{" "}
              {c.expiresAt ? (
                <>
                  until <Time value={c.expiresAt} />
                </>
              ) : (
                "with no end"
              )}{" "}
              <Confirm
                label="End assignment"
                ariaLabel={`End assignment of ${c.collectorId}`}
                question={`Stop collector ${c.collectorId.slice(0, 8)} from scanning ${asset.displayHandle}? A scan it is sending now is refused.`}
                action="End assignment"
                disabled={outcome.busy}
                onConfirm={() => void unassign(c.collectorId)}
              />
            </li>
          ))}
        </ul>
      )}
      {collectors.state === "error" && <Status load={collectors} />}
      {collectors.state === "ok" && free.length === 0 ? (
        <p className="muted">No other active collector is enrolled. Issue an enrollment below and install the collector on the host.</p>
      ) : (
        <form className="grid" onSubmit={submit} noValidate aria-label="Assign a collector">
          <label>
            <span>Collector</span>
            <select value={collectorId} onChange={(e) => setCollectorId(e.target.value)} aria-invalid={tried && bad.collector ? "true" : undefined}>
              <option value="">Choose a collector</option>
              {free.map((c) => (
                <option key={c.id} value={c.id}>
                  {collectorLabel(c)}
                </option>
              ))}
            </select>
          </label>
          <Field
            label="Until (optional)"
            type="datetime-local"
            value={until}
            onChange={setUntil}
            invalid={tried && bad.until}
            hint="Leave empty for no end; otherwise a time in the future."
          />
          <div>
            <button type="submit" disabled={outcome.busy}>
              Assign
            </button>
          </div>
          {tried && (bad.collector || bad.until) && (
            <p className="error" role="alert">
              {bad.collector ? "Choose a collector." : "The end must be in the future."}
            </p>
          )}
        </form>
      )}
      <OutcomeLine outcome={outcome} />
    </div>
  );
}

// collectorLabel names a collector in a list until collectors report host
// names: the start of its ID, its version and when it was last heard.
export function collectorLabel(c: Collector): string {
  const heard = c.heartbeat ? `last heard ${new Date(c.heartbeat).toLocaleString()}` : "not heard from yet";
  return `${c.id.slice(0, 8)} · ${c.version || "unknown version"} · ${heard}`;
}
