import { useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  isDisplayName,
  isToken,
  tidyName,
  type Asset,
  type AssetInput,
  type Collector,
  type HostContext,
  type Page,
  type ScanStatus,
} from "../api";
import { hostDetectors } from "../hostScope";
import {
  assignText,
  collectorName,
  detectorLabel,
  fleetText as text,
  freshnessText,
  hostText,
  nameHint,
  routeText,
  scheduleText,
  scopeText,
  sharedText,
  enrollText,
  tokenHint,
} from "../labels";
import { Ago, relativeTime, Status, useNow } from "../Status";
import { useLoad, type Load } from "../useLoad";
import { usePager } from "../usePager";
import { OutcomeLine, saved, useAction, words } from "../useAction";
import { AddHost } from "./AddHost";
import { defaultSchedule, Schedule, scheduleFields } from "./Schedule";
import { Enrollment } from "./Enrollment";
import { Chips } from "./ScanView";
import { AttentionCount, NextStep, PagedTable, PriorityCounts } from "./shared";
import { contextSummary, reachChoices, reachLabel, scaleChoices, scaleLabel } from "../priority";
import {
  Banner,
  Button,
  CheckField,
  Confirm,
  CopyField,
  DescriptionList,
  Disclosure,
  Drawer,
  Field,
  FieldGroup,
  Inline,
  List,
  Muted,
  PageHeader,
  Section,
  SelectField,
  Stack,
  Table,
  Text,
  type TableColumn,
} from "../ui";

// FleetView lists assets with their scopes and assigned collectors, and
// lets an operator register assets and manage one asset at a time. The
// server checks every write again; the checks here only explain mistakes
// before anything is sent. With add set (the #/fleet/add link), the Add a
// host wizard opens.
export function FleetView({ add = false }: { add?: boolean }) {
  const pager = usePager();
  const [load, retry, refreshList] = useLoad(({ signal }) => api.assets(pager.cursor, { signal }), `assets:${pager.cursor ?? ""}`);
  // The newest scans of all hosts in one read, for the Last scan column.
  const [scans, , refreshScans] = useLoad(({ signal }) => api.scans({ assetId: "", state: "" }, undefined, { signal }, latestScans), "latest-scans");
  const refresh = () => {
    refreshList();
    refreshScans();
  };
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
    // The new host may have been scanned while the wizard was open.
    refresh();
    // Leave #/fleet/add, so the same link opens the wizard again.
    if (window.location.hash === "#/fleet/add") window.location.hash = "#/fleet";
  };
  // The panel shows the asset as the list last loaded it, in the same
  // render, so a save never uses a revision the list has already replaced.
  const managed = selected && load.state === "ok" ? (load.value.items.find((a) => a.id === selected.id) ?? selected) : selected;
  // The count is a hint: if it cannot be read, the page goes on without it.
  const [summary] = useLoad((o) => api.collectorSummary(o), "collector-summary");
  const empty = load.state === "ok" && load.value.items.length === 0 && pager.page === 1;

  const columns = fleetColumns(scans, setSelected);
  return (
    <Stack>
      <PageHeader
        title={routeText.pages.fleet}
        description={text.about}
        // An empty list offers the same button in its empty state.
        action={
          !adding &&
          !empty && (
            <Button variant="primary" icon="plus" onClick={() => setAdding(true)}>
              {text.add}
            </Button>
          )
        }
      />
      <AttentionCount summary={summary.state === "ok" ? summary.value : null} />
      {adding && <AddHost onChanged={refresh} onClose={closeWizard} />}
      {!(adding && empty) && (
        <PagedTable
          load={load}
          retry={retry}
          pager={pager}
          caption={text.caption}
          columns={columns}
          rowKey={(a) => a.id}
          onOpen={setSelected}
          actions={(a) => ({
            label: sharedText.more(a.displayHandle),
            items: [
              { label: text.openHost, onSelect: () => setSelected(a) },
              { label: text.viewScans, href: `#/scan?assetId=${encodeURIComponent(a.id)}` },
              { label: text.viewFindings, href: `#/findings?assetId=${encodeURIComponent(a.id)}` },
            ],
          })}
          empty={
            <NextStep title={text.none} action={text.add} onClick={() => setAdding(true)}>
              {text.noneHelp}
            </NextStep>
          }
        />
      )}
      {/* A save reloads the list quietly, so the table behind the drawer, and
          the button focus returns to, stay in place. */}
      {managed && <AssetPanel key={managed.id} asset={managed} onChanged={refresh} onClose={() => setSelected(null)} />}
      <RegisterAsset onSaved={refresh} />
    </Stack>
  );
}

const fleetColumns = (scans: Load<Page<ScanStatus>>, open: (a: Asset) => void): TableColumn<Asset>[] => [
  { key: "name", header: text.columns.name, heading: true, cell: (a) => a.displayHandle },
  { key: "kind", header: text.columns.kind, cell: (a) => text.kinds[a.kind] ?? a.kind },
  { key: "status", header: text.columns.status, cell: (a) => text.statuses[a.status] ?? a.status },
  { key: "lastScan", header: text.columns.lastScan, cell: (a) => LastScan({ asset: a, scans }) },
  { key: "findings", header: text.columns.findings, cell: findingsCell },
  { key: "details", header: text.columns.details, cell: (a) => DetailsCell({ asset: a, open }) },
];

function findingsCell(a: Asset) {
  return <PriorityCounts label={text.findingsOn(a.displayHandle)} counts={a.findingsByPriority} />;
}

function DetailsCell({ asset: a, open }: { asset: Asset; open: (a: Asset) => void }) {
  return (
    <Inline>
      <Muted>{contextSummary(a.context)}</Muted>
      {a.context.revision === 0 && (
        <Button size="sm" onClick={() => open(a)} aria-label={text.setDetailsOf(a.displayHandle)}>
          {text.setDetails}
        </Button>
      )}
    </Inline>
  );
}

// The most scans one read returns.
const latestScans = 100;

// LastScan is how a host's newest scan went, from the newest scans of all
// hosts. A host that is not among them has not been scanned only when that
// list is whole; otherwise it links to the host's own scans.
function LastScan({ asset, scans }: { asset: Asset; scans: Load<Page<ScanStatus>> }) {
  if (scans.state === "loading") return null;
  if (scans.state === "error") return <Muted>{text.scanUnknown}</Muted>;
  const scan = scans.value.items.find((s) => s.assetId === asset.id);
  if (scan)
    return (
      <Stack gap="1">
        <Chips scan={scan} />
        <Muted>
          <Ago value={scan.receivedAt} />
        </Muted>
      </Stack>
    );
  if (!scans.value.nextCursor) return <Muted>{text.notScanned}</Muted>;
  return (
    <a href={`#/scan?assetId=${encodeURIComponent(asset.id)}`} aria-label={text.scansOf(asset.displayHandle)}>
      {text.notRecent}
    </a>
  );
}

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
  const badField = bad.namespace || bad.externalIdentity;
  return (
    <Disclosure title={text.register}>
      <form onSubmit={submit} noValidate>
        <Stack>
          <SelectField
            label={text.kind}
            value={form.kind}
            options={Object.entries(text.kinds).map(([value, label]) => ({ value, label }))}
            onChange={(v) => setForm({ ...form, kind: v as AssetInput["kind"] })}
          />
          <Field
            label={text.namespace}
            value={form.namespace}
            onChange={(v) => setForm({ ...form, namespace: v })}
            invalid={tried && bad.namespace}
            hint={tokenHint}
          />
          <Field
            label={text.identifier}
            value={form.externalIdentity}
            onChange={(v) => setForm({ ...form, externalIdentity: v })}
            invalid={tried && bad.externalIdentity}
            hint={text.identifierHint}
          />
          <Field
            label={text.displayName}
            value={form.displayHandle}
            onChange={(v) => setForm({ ...form, displayHandle: v })}
            invalid={tried && bad.displayHandle}
            hint={nameHint}
          />
          {tried && (badField || bad.displayHandle) && <Banner tone="error">{badField ? text.badToken : text.badName}</Banner>}
          <div>
            <Button type="submit" disabled={outcome.busy}>
              {text.registerButton}
            </Button>
          </div>
          <OutcomeLine outcome={outcome} />
        </Stack>
      </form>
    </Disclosure>
  );
}

function AssetPanel({ asset, onChanged, onClose }: { asset: Asset; onChanged: () => void; onClose: () => void }) {
  return (
    <Drawer title={asset.displayHandle} onClose={onClose}>
      <Stack gap="5">
        <HostForm asset={asset} onChanged={onChanged} />
        <Section title={scopeText.scanned} level={3}>
          <Scopes asset={asset} />
        </Section>
        <ScopeForm asset={asset} onChanged={onChanged} />
        <Assignments asset={asset} onChanged={onChanged} />
        <Section title={enrollText.title} level={3}>
          <Enrollment assetId={asset.id} onEnrolled={onChanged} />
        </Section>
        <Disclosure title={sharedText.technical}>
          <DescriptionList
            facts={[
              { label: text.hostID, value: <CopyField value={asset.id} label={sharedText.copyID(text.hostID)} /> },
              { label: text.namespace, value: asset.namespace },
              { label: text.identifier, value: asset.externalIdentity },
              ...asset.scopes.map((s) => ({
                label: text.scopeOf(s.selectorHandles.join(", ")),
                value: (
                  <Inline>
                    <span>{text.revision(s.revision)}</span>
                    <CopyField value={s.scopeId} label={sharedText.copyID(text.scopeOf(s.selectorHandles.join(", ")))} />
                  </Inline>
                ),
              })),
              ...asset.collectors.map((c, i) => ({
                label: text.collectorN(i + 1),
                value: <CopyField value={c.collectorId} label={sharedText.copyID(text.collectorN(i + 1))} />,
              })),
            ]}
          />
        </Disclosure>
      </Stack>
    </Drawer>
  );
}

function ScanNow({ assetId, scopeId }: { assetId: string; scopeId: string }) {
  const [outcome, run] = useAction();
  const request = () =>
    run(async () => {
      await api.requestScan(assetId, scopeId);
      return scopeText.queued;
    });
  return (
    <Stack gap="2">
      <div>
        <Button disabled={outcome.busy} onClick={request}>
          {scopeText.scanNow}
        </Button>
      </div>
      <OutcomeLine outcome={outcome} />
    </Stack>
  );
}

// Scopes says what is scanned on a host and when, with a button to scan
// now where a collector can take it.
function Scopes({ asset }: { asset: Asset }) {
  const canQueue = asset.kind === "host" && asset.status === "expected" && asset.collectors.length > 0;
  if (asset.scopes.length === 0) return <Text tone="muted">{scopeText.none}</Text>;
  return (
    <>
      {asset.scopes.map((s) => (
        <Stack key={s.scopeId} gap="3">
          <DescriptionList
            facts={[
              { label: scopeText.folders, value: s.selectorHandles.join(", ") },
              { label: scopeText.looksFor, value: s.detectors.map(detectorLabel).join(", ") },
              {
                label: scopeText.when,
                value: (
                  <>
                    {asset.kind === "host" ? scheduleText(s) : scopeText.uploaded}
                    {". "}
                    <Muted>{freshnessText(s.freshnessHours)}</Muted>
                  </>
                ),
              },
            ]}
          />
          {canQueue && <ScanNow assetId={asset.id} scopeId={s.scopeId} />}
        </Stack>
      ))}
      {asset.scopesTruncated && <Text tone="muted">{sharedText.notShown}</Text>}
    </>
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
  // A value this console does not offer stays selectable, so saving never
  // changes it silently.
  const offered = (choices: readonly string[], value: string, label: (v: string) => string) =>
    [...new Set([...choices, value])].map((v) => ({ value: v, label: label(v) }));
  return (
    <Section title={hostText.title} level={3}>
      <DescriptionList facts={[{ label: hostText.now, value: contextSummary(c) }]} />
      <Text tone="muted">{hostText.about}</Text>
      {conflict && (
        <HostConflict
          current={c}
          draft={draft}
          draftYears={y === "" ? hostText.notKnown : y}
          waiting={c.revision === base.revision}
          onReload={reload}
        />
      )}
      <form onSubmit={submit} noValidate>
        <Stack>
          <SelectField
            label={hostText.reach}
            value={exposure}
            options={offered(reachChoices, exposure, reachLabel)}
            onChange={setExposure}
            hint={hostText.reachHint}
          />
          <SelectField
            label={hostText.criticality}
            value={criticality}
            options={offered(scaleChoices, criticality, scaleLabel)}
            onChange={setCriticality}
            hint={hostText.criticalityHint}
          />
          <SelectField
            label={hostText.sensitivity}
            value={sensitivity}
            options={offered(scaleChoices, sensitivity, scaleLabel)}
            onChange={setSensitivity}
            hint={hostText.sensitivityHint}
          />
          <Field label={hostText.years} value={years} onChange={setYears} invalid={tried && badYears} hint={hostText.yearsHint} />
          {tried && badYears && <Banner tone="error">{hostText.badYears}</Banner>}
          <div>
            <Button type="submit" variant="primary" disabled={outcome.busy || conflict}>
              {hostText.save}
            </Button>
          </div>
        </Stack>
      </form>
      <OutcomeLine outcome={outcome} />
      {outcome.message && <a href={`#/findings?assetId=${encodeURIComponent(asset.id)}`}>{hostText.check}</a>}
    </Section>
  );
}

function yearsText(years: number | null): string {
  return years === null ? "" : String(years);
}

interface Differing {
  label: string;
  saved: string;
  draft: string;
}

const conflictColumns = (revision: number): TableColumn<Differing>[] => [
  { key: "field", header: hostText.field, heading: true, cell: (r) => r.label },
  { key: "saved", header: hostText.saved(revision), cell: (r) => r.saved },
  { key: "draft", header: hostText.draft, cell: draftCell },
];

// What differs from the saved value stands out.
function draftCell(r: Differing) {
  return r.saved === r.draft ? r.draft : <strong>{r.draft}</strong>;
}

// HostConflict shows newer saved details beside the draft. Only reloading,
// which replaces the draft with the saved values, lets the operator save
// again.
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
  const rows = [
    { label: hostText.reach, saved: reachLabel(current.exposure), draft: reachLabel(draft.exposure) },
    { label: hostText.criticality, saved: scaleLabel(current.criticality), draft: scaleLabel(draft.criticality) },
    { label: hostText.sensitivity, saved: scaleLabel(current.sensitivity), draft: scaleLabel(draft.sensitivity) },
    { label: hostText.years, saved: yearsText(current.confidentialityYears) || hostText.notKnown, draft: draftYears },
  ];
  return (
    <Section title={hostText.conflict} level={4}>
      <Banner tone="warning">{waiting ? hostText.refused : hostText.changed}</Banner>
      {!waiting && (
        <Table caption={hostText.conflict} hideCaption columns={conflictColumns(current.revision)} rows={rows} rowKey={(r) => r.label} empty={null} />
      )}
      <div>
        <Button variant="primary" onClick={onReload}>
          {hostText.reload}
        </Button>
      </div>
    </Section>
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
  const problem = bad.handles ? scopeText.needFolder : bad.detectors ? scopeText.needDetector : "";
  return (
    <Section title={scopeText.title} level={3}>
      <form onSubmit={submit} noValidate>
        <Stack>
          <SelectField
            label={scopeText.scope}
            value={target}
            options={[
              { value: newScope, label: scopeText.newScope },
              ...asset.scopes.map((s) => ({ value: s.scopeId, label: s.selectorHandles.join(", ") })),
            ]}
            onChange={choose}
          />
          <Field label={scopeText.folderNames} value={handles} onChange={setHandles} invalid={tried && bad.handles} hint={scopeText.folderHint} />
          {host ? (
            <>
              <FieldGroup legend={scopeText.lookFor} invalid={tried && bad.detectors}>
                {hostDetectors.map((x) => (
                  <CheckField
                    key={x.id}
                    label={x.label}
                    description={x.description}
                    checked={chosen.includes(x.id)}
                    onChange={(on) => toggle(x.id, on)}
                  />
                ))}
                {extra.map((id) => (
                  <CheckField key={id} label={id} checked onChange={(on) => toggle(id, on)} />
                ))}
              </FieldGroup>
              <Schedule value={schedule} onChange={setSchedule} legacy={current?.scanHours ? undefined : current?.freshnessHours} />
            </>
          ) : (
            <>
              <Field label={scopeText.detectors} value={typed} onChange={setTyped} invalid={tried && bad.detectors} hint={scopeText.detectorsHint} />
              <SelectField
                label={scopeText.staleAfter}
                value={String(freshness)}
                options={choices.map((hours) => ({ value: String(hours), label: scopeText.hours(hours) }))}
                onChange={(v) => setFreshness(Number(v))}
              />
            </>
          )}
          {stale && (
            <Banner tone="warning" action={<Button onClick={() => choose(current ? target : newScope)}>{scopeText.discard}</Button>}>
              {scopeText.changed}
            </Banner>
          )}
          {tried && problem && <Banner tone="error">{problem}</Banner>}
          <div>
            <Button type="submit" disabled={outcome.busy || stale}>
              {current ? scopeText.save : scopeText.add}
            </Button>
          </div>
          <OutcomeLine outcome={outcome} />
        </Stack>
      </form>
    </Section>
  );
}

// Assignments lists the asset's collectors and assigns another from the
// enrolled ones; nobody pastes an ID.
function Assignments({ asset, onChanged }: { asset: Asset; onChanged: () => void }) {
  const [collectors] = useLoad((o) => api.collectors(undefined, o), `collectors-for:${asset.id}`);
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
  const now = useNow();
  const known = collectors.state === "ok" ? collectors.value.items : [];
  return (
    <Section title={assignText.title} level={3}>
      {asset.collectors.length === 0 ? (
        <Text tone="muted">{assignText.none}</Text>
      ) : (
        <List
          items={asset.collectors.map((c, i) => {
            const info = known.find((k) => k.id === c.collectorId);
            return {
              key: c.collectorId,
              body: (
                <Inline between>
                  <span>
                    {text.collectorN(i + 1)}{" "}
                    <Muted>
                      {info && (
                        <>
                          {`${assignText.version(info.version)}, ${assignText.heard}`} <Ago value={info.heartbeat} />
                        </>
                      )}{" "}
                      {c.expiresAt && (
                        <>
                          {assignText.until} <Ago value={c.expiresAt} />
                        </>
                      )}
                    </Muted>
                  </span>
                  <Confirm
                    label={assignText.end}
                    ariaLabel={assignText.endOf(i + 1)}
                    question={assignText.endAsk(asset.displayHandle)}
                    action={assignText.end}
                    disabled={outcome.busy}
                    onConfirm={() => void unassign(c.collectorId)}
                  />
                </Inline>
              ),
            };
          })}
        />
      )}
      {asset.collectorsTruncated && <Text tone="muted">{sharedText.notShown}</Text>}
      {collectors.state === "error" && <Status load={collectors} />}
      {collectors.state === "ok" && free.length === 0 ? (
        <Text tone="muted">{assignText.noOther}</Text>
      ) : (
        <form onSubmit={submit} noValidate aria-label={assignText.form}>
          <Stack>
            <SelectField
              label={assignText.collector}
              value={collectorId}
              options={[{ value: "", label: assignText.choose }, ...collectorOptions(free, now)]}
              onChange={setCollectorId}
              invalid={tried && bad.collector}
            />
            <Field
              label={assignText.untilOptional}
              type="datetime-local"
              value={until}
              onChange={setUntil}
              invalid={tried && bad.until}
              hint={assignText.untilHint}
            />
            {tried && (bad.collector || bad.until) && (
              <Banner tone="error">{bad.collector ? assignText.needCollector : assignText.needFuture}</Banner>
            )}
            <div>
              <Button type="submit" disabled={outcome.busy}>
                {assignText.assign}
              </Button>
            </div>
          </Stack>
        </form>
      )}
      <OutcomeLine outcome={outcome} />
    </Section>
  );
}

// collectorOptions names collectors by the hosts they scan, their version
// and when they were last heard from. The start of the ID is added only to
// tell apart two that would read the same.
export function collectorOptions(list: Collector[], now: number): { value: string; label: string }[] {
  const label = (c: Collector) =>
    `${collectorName(c)} · ${assignText.version(c.version).toLowerCase()} · ${assignText.heard} ${c.heartbeat ? relativeTime(c.heartbeat, now) : sharedText.never}`;
  const labels = list.map(label);
  return list.map((c, i) => {
    const own = labels[i] ?? "";
    return { value: c.id, label: labels.filter((l) => l === own).length > 1 ? `${own} · ${c.id.slice(0, 8)}` : own };
  });
}
