import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, isToken, isUUID, type Asset, type AssetInput, type EnrollmentGrant } from "../api";
import { Id, Status, Time } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { OutcomeLine, saved, useAction, words } from "../useAction";
import { NextStep } from "./HomeView";

// FleetView lists assets with their scopes and assigned collectors, and
// lets an operator register assets and manage one asset at a time. The
// server checks every write again; the checks here only explain mistakes
// before anything is sent. With register set (the #/fleet/register link),
// the registration form opens with focus in it.
export function FleetView({ register = false }: { register?: boolean }) {
  const pager = usePager();
  const [load, retry] = useLoad(() => api.assets(pager.cursor), `assets:${pager.cursor ?? ""}`);
  // The managed asset is kept apart from the page, so reloading the list
  // after a write does not close the panel or lose what it shows.
  const [selected, setSelected] = useState<Asset | null>(null);
  // Each increment opens the registration form and focuses it.
  const [openRegister, setOpenRegister] = useState(0);
  useEffect(() => {
    if (register) setOpenRegister((n) => n + 1);
  }, [register]);
  useEffect(() => {
    if (load.state !== "ok") return;
    setSelected((cur) => (cur ? (load.value.items.find((a) => a.id === cur.id) ?? cur) : cur));
  }, [load]);

  return (
    <section aria-labelledby="fleet-title">
      <h1 id="fleet-title">Fleet</h1>
      <RegisterAsset onSaved={retry} open={openRegister} />
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          <NextStep message="No hosts are registered yet. Register the first one to start the inventory." action="Register a host" onClick={() => setOpenRegister((n) => n + 1)} />
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th scope="col">Asset</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Identity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Scopes</th>
                  <th scope="col">Collectors</th>
                  <th scope="col">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((a) => (
                  <tr key={a.id}>
                    <td>
                      {a.displayHandle} <Id value={a.id} />
                    </td>
                    <td>{a.kind}</td>
                    <td>
                      {a.namespace} / {a.externalIdentity}
                    </td>
                    <td>
                      <span className={`state state-${a.status}`}>{a.status}</span>
                    </td>
                    <td>
                      <ScopeList asset={a} />
                    </td>
                    <td>
                      <CollectorList asset={a} />
                    </td>
                    <td>
                      <button type="button" onClick={() => setSelected(a)} aria-label={`Manage ${a.displayHandle}`}>
                        Manage
                      </button>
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
      {selected && <AssetPanel key={selected.id} asset={selected} onChanged={retry} onClose={() => setSelected(null)} />}
    </section>
  );
}

function ScopeList({ asset }: { asset: Asset }) {
  if (asset.scopes.length === 0) return <span className="muted">none</span>;
  return (
    <ul className="plain">
      {asset.scopes.map((s) => (
        <li key={s.scopeId}>
          {s.selectorHandles.join(", ")} → {s.detectors.join(", ")} · revision {s.revision} · every {s.freshnessHours} h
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
          <Id value={c.collectorId} /> {c.expiresAt ? <>until <Time value={c.expiresAt} /></> : "with no end"}
        </li>
      ))}
      {asset.collectorsTruncated && <li className="muted">and more not shown</li>}
    </ul>
  );
}

function Field({ label, value, onChange, invalid, hint, type = "text" }: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  invalid?: boolean;
  hint?: string;
  type?: string;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid ? "true" : undefined}
        aria-describedby={hint ? `${id}-hint` : undefined}
      />
      {hint && (
        <small id={`${id}-hint`} className="muted">
          {hint}
        </small>
      )}
    </div>
  );
}

const tokenHint = "Letters, digits and _ . : - only, up to 96 characters.";

function RegisterAsset({ onSaved, open }: { onSaved: () => void; open: number }) {
  const details = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (open === 0 || !details.current) return;
    details.current.open = true;
    details.current.querySelector("select")?.focus();
  }, [open]);
  // One ID per asset being entered: sending the same form again after a
  // lost answer is then a replay, not a second asset.
  const [id, setId] = useState(() => crypto.randomUUID());
  const [form, setForm] = useState<AssetInput>({ kind: "host", namespace: "", externalIdentity: "", displayHandle: "" });
  const [tried, setTried] = useState(false);
  const [outcome, run] = useAction();
  const bad = { namespace: !isToken(form.namespace), externalIdentity: !isToken(form.externalIdentity), displayHandle: !isToken(form.displayHandle) };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (bad.namespace || bad.externalIdentity || bad.displayHandle) return;
    const ok = await run(async () => saved(await api.registerAsset(id, form)));
    if (ok) {
      onSaved();
      setId(crypto.randomUUID());
      setForm({ kind: form.kind, namespace: form.namespace, externalIdentity: "", displayHandle: "" });
      setTried(false);
    }
  };
  return (
    <details className="panel" ref={details}>
      <summary>Register an asset</summary>
      <form className="grid" onSubmit={submit} noValidate>
        <label>
          <span>Kind</span>
          <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as AssetInput["kind"] })}>
            <option value="host">host</option>
            <option value="repository">repository</option>
          </select>
        </label>
        <Field label="Namespace" value={form.namespace} onChange={(v) => setForm({ ...form, namespace: v })} invalid={tried && bad.namespace} hint={tokenHint} />
        <Field label="External identity" value={form.externalIdentity} onChange={(v) => setForm({ ...form, externalIdentity: v })} invalid={tried && bad.externalIdentity} />
        <Field label="Display handle" value={form.displayHandle} onChange={(v) => setForm({ ...form, displayHandle: v })} invalid={tried && bad.displayHandle} />
        <div>
          <button type="submit" disabled={outcome.busy}>
            Register
          </button>
        </div>
      </form>
      {tried && (bad.namespace || bad.externalIdentity || bad.displayHandle) && (
        <p className="error" role="alert">
          Fix the marked fields. {tokenHint}
        </p>
      )}
      <OutcomeLine outcome={outcome} />
    </details>
  );
}

function AssetPanel({ asset, onChanged, onClose }: { asset: Asset; onChanged: () => void; onClose: () => void }) {
  return (
    <section className="panel" aria-labelledby="manage-title">
      <h2 id="manage-title">
        Manage {asset.displayHandle} <Id value={asset.id} />
      </h2>
      <button type="button" onClick={onClose}>
        Close
      </button>
      <ScopeForm asset={asset} onChanged={onChanged} />
      <Assignments asset={asset} onChanged={onChanged} />
      <Enrollment asset={asset} />
    </section>
  );
}

const newScope = "new";

function ScopeForm({ asset, onChanged }: { asset: Asset; onChanged: () => void }) {
  const [target, setTarget] = useState(newScope);
  const [newID, setNewID] = useState(() => crypto.randomUUID());
  const [handles, setHandles] = useState("");
  const [detectors, setDetectors] = useState("");
  const [freshness, setFreshness] = useState("24");
  const [revision, setRevision] = useState("1");
  const [tried, setTried] = useState(false);
  const [outcome, run, reset] = useAction();

  const choose = (scopeId: string) => {
    setTarget(scopeId);
    setTried(false);
    reset();
    const s = asset.scopes.find((x) => x.scopeId === scopeId);
    setHandles(s ? s.selectorHandles.join(", ") : "");
    setDetectors(s ? s.detectors.join(", ") : "");
    setFreshness(s ? String(s.freshnessHours) : "24");
    setRevision(s ? String(s.revision + 1) : "1");
  };

  const h = words(handles);
  const d = words(detectors);
  const bad = {
    handles: h.length === 0 || h.length > 100 || !h.every(isToken),
    detectors: d.length === 0 || d.length > 100 || !d.every(isToken),
    freshness: !/^\d{1,4}$/.test(freshness) || Number(freshness) > 8760,
    revision: !/^\d{1,9}$/.test(revision) || Number(revision) > 100000000,
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (bad.handles || bad.detectors || bad.freshness || bad.revision) return;
    const scopeId = target === newScope ? newID : target;
    const ok = await run(async () =>
      saved(await api.reviseScope(asset.id, scopeId, { revision: Number(revision), selectorHandles: h, detectors: d, freshnessHours: Number(freshness) })),
    );
    if (ok) {
      onChanged();
      if (target === newScope) {
        setNewID(crypto.randomUUID());
        setHandles("");
        setDetectors("");
        setRevision("1");
        setTried(false);
      }
    }
  };
  return (
    <form className="grid" onSubmit={submit} noValidate aria-labelledby="scope-title">
      <h3 id="scope-title">Scope</h3>
      <label>
        <span>Scope to change</span>
        <select value={target} onChange={(e) => choose(e.target.value)}>
          <option value={newScope}>New scope</option>
          {asset.scopes.map((s) => (
            <option key={s.scopeId} value={s.scopeId}>
              {s.selectorHandles.join(", ")} (revision {s.revision})
            </option>
          ))}
        </select>
      </label>
      <Field label="Selector handles" value={handles} onChange={setHandles} invalid={tried && bad.handles} hint="Handles the collector's local policy maps to roots, separated by commas." />
      <Field label="Detectors" value={detectors} onChange={setDetectors} invalid={tried && bad.detectors} hint="Separated by commas." />
      <Field label="Freshness (hours)" value={freshness} onChange={setFreshness} invalid={tried && bad.freshness} hint="0 to 8760." />
      <Field label="Revision" value={revision} onChange={setRevision} invalid={tried && bad.revision} hint="Higher than the active revision." />
      <div>
        <button type="submit" disabled={outcome.busy}>
          {target === newScope ? "Add scope" : "Save revision"}
        </button>
      </div>
      {tried && (bad.handles || bad.detectors || bad.freshness || bad.revision) && (
        <p className="error" role="alert">
          Fix the marked fields.
        </p>
      )}
      <OutcomeLine outcome={outcome} />
    </form>
  );
}

function Assignments({ asset, onChanged }: { asset: Asset; onChanged: () => void }) {
  const [collectorId, setCollectorId] = useState("");
  const [until, setUntil] = useState("");
  const [tried, setTried] = useState(false);
  const [outcome, run] = useAction();
  const id = collectorId.trim().toLowerCase();
  const expiry = until === "" ? null : new Date(until);
  const bad = {
    collector: !isUUID(id),
    until: expiry !== null && (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()),
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (bad.collector || bad.until) return;
    const ok = await run(async () => saved(await api.assign(id, asset.id, expiry ? expiry.toISOString() : null)));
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
              <Id value={c.collectorId} /> {c.expiresAt ? <>until <Time value={c.expiresAt} /></> : "with no end"}{" "}
              <button type="button" disabled={outcome.busy} onClick={() => unassign(c.collectorId)} aria-label={`End assignment of ${c.collectorId}`}>
                End assignment
              </button>
            </li>
          ))}
        </ul>
      )}
      <form className="grid" onSubmit={submit} noValidate aria-label="Assign a collector">
        <Field label="Collector ID" value={collectorId} onChange={setCollectorId} invalid={tried && bad.collector} hint="From the Collectors section." />
        <Field label="Until (optional)" type="datetime-local" value={until} onChange={setUntil} invalid={tried && bad.until} hint="Leave empty for no end; otherwise a time in the future." />
        <div>
          <button type="submit" disabled={outcome.busy}>
            Assign
          </button>
        </div>
        {tried && (bad.collector || bad.until) && (
          <p className="error" role="alert">
            {bad.collector ? "Enter the collector's full ID." : "The end must be in the future."}
          </p>
        )}
      </form>
      <OutcomeLine outcome={outcome} />
    </div>
  );
}

function Enrollment({ asset }: { asset: Asset }) {
  // The authorization is shown once, kept only in this component's memory,
  // and dropped when hidden, revoked or the panel closes.
  const [grant, setGrant] = useState<EnrollmentGrant | null>(null);
  const [outcome, run] = useAction();
  const issue = () =>
    run(async () => {
      setGrant(await api.issueEnrollment(asset.id));
      return "";
    });
  const revoke = (g: EnrollmentGrant) =>
    run(async () => {
      const ack = await api.revokeEnrollment(asset.id, g.enrollmentId);
      setGrant(null);
      return ack.replayed ? "The enrollment was already revoked." : "The enrollment is revoked.";
    });
  return (
    <div>
      <h3>Enrollment</h3>
      {grant ? (
        <div role="region" aria-label="New enrollment">
          <p>
            Give this authorization to whoever installs the collector, over a trusted channel. It is shown only this once, works once, and expires at{" "}
            <Time value={grant.expiresAt} />.
          </p>
          <code className="secret">{grant.authorization}</code>
          <p>
            <button type="button" onClick={() => setGrant(null)}>
              Hide it
            </button>{" "}
            <button type="button" disabled={outcome.busy} onClick={() => revoke(grant)}>
              Revoke it
            </button>
          </p>
        </div>
      ) : (
        <button type="button" disabled={outcome.busy} onClick={issue}>
          Issue an enrollment
        </button>
      )}
      <OutcomeLine outcome={outcome} />
    </div>
  );
}
