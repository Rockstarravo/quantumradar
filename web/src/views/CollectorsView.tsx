import { useCallback, useState, type FormEvent } from "react";
import { api, isToken, type Collector, type CollectorState, type ReadOptions } from "../api";
import { Ago, relativeTime, useNow } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { usePoll } from "../usePoll";
import { refreshMs } from "./ScanView";
import { OutcomeLine, saved, useAction } from "../useAction";
import {
  collectorAdvice,
  collectorErrorLabel,
  collectorName,
  collectorsText as text,
  collectorStateCodes,
  collectorStateLabel,
  collectorStateTone,
  collectorStatusText,
  detectorLabel,
  routeText,
  sharedText,
  type CollectorStep,
} from "../labels";
import {
  Banner,
  Button,
  ButtonLink,
  CheckField,
  Command,
  Confirm,
  CopyField,
  DescriptionList,
  Disclosure,
  Drawer,
  Field,
  FilterBar,
  List,
  Muted,
  PageHeader,
  Section,
  SelectField,
  Stack,
  StateBadge,
  Text,
  type TableColumn,
} from "../ui";
import { NextStep, PagedTable } from "./shared";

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

const columns: TableColumn<Collector>[] = [
  { key: "collector", header: text.columns.collector, heading: true, cell: collectorName },
  { key: "health", header: text.columns.health, cell: (c) => <StateChip state={c.state} /> },
  { key: "status", header: text.columns.status, cell: (c) => collectorStatusText[c.status] ?? c.status },
  { key: "version", header: text.columns.version, cell: (c) => c.version || <Muted>{text.unknownVersion}</Muted> },
  { key: "heard", header: text.columns.heard, cell: (c) => <Ago value={c.heartbeat} /> },
  {
    key: "scan",
    header: text.columns.scan,
    cell: (c) =>
      c.lastScanId ? (
        <a href={`#/scan/${encodeURIComponent(c.lastScanId)}`} aria-label={text.latestScanBy(collectorName(c))}>
          {text.latestScan}
        </a>
      ) : (
        <Muted>{text.noScan}</Muted>
      ),
  },
  {
    key: "detectors",
    header: text.columns.detectors,
    cell: (c) => <Muted help={c.capabilities.join(", ")}>{c.capabilities.map(capabilityLabel).join(", ") || text.noDetectors}</Muted>,
  },
];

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
  const fetcher = useCallback((o: ReadOptions) => api.collectors(cursor, o, filter), [cursor, filter]);
  const [load, retry, refresh] = useLoad(fetcher, `collectors:${filter}:${cursor ?? ""}`);
  usePoll(refresh, refreshMs);
  const [selected, setSelected] = useState<Collector | null>(null);
  const [details, setDetails] = useState<string | null>(null);
  // The drawer shows the collector as the list last loaded it, so it
  // follows each refresh.
  const detailed = details && load.state === "ok" ? (load.value.items.find((c) => c.id === details) ?? null) : null;
  return (
    <Stack>
      <PageHeader title={routeText.pages.collectors} description={text.about} />
      <StateFilter filter={filter} />
      <PagedTable
        load={load}
        retry={retry}
        pager={pager}
        caption={text.caption}
        columns={columns}
        rowKey={(c) => c.id}
        onOpen={(c) => setDetails(c.id)}
        actions={(c) => ({
          label: sharedText.more(collectorName(c)),
          // A revoked collector can never change again.
          items: c.status === "revoked" ? [] : [{ label: text.changeStatus, onSelect: () => setSelected(c) }],
        })}
        empty={
          filter ? (
            <NextStep title={text.noneMatch(filterLabel(filter))} action={text.showAll} href="#/collectors">
              {text.noneMatchHelp}
            </NextStep>
          ) : (
            <NextStep title={text.none} action={text.goToFleet} href="#/fleet">
              {text.noneHelp}
            </NextStep>
          )
        }
      />
      <Text tone="muted">{sharedText.updates(refreshMs / 1000)}</Text>
      {selected && <StatusForm key={selected.id} collector={selected} onChanged={refresh} onClose={() => setSelected(null)} />}
      {detailed && <CollectorDetails key={detailed.id} collector={detailed} onChanged={refresh} onClose={() => setDetails(null)} />}
    </Stack>
  );
}

// StateFilter picks which collectors the list shows. The choice lives in
// the fragment, so Home, Fleet and System health can link to it.
function StateFilter({ filter }: { filter: string }) {
  const known = filter === "" || filter === "attention" || collectorStateCodes.includes(filter);
  const show = (state: string) => {
    window.location.hash = state ? `#/collectors?state=${encodeURIComponent(state)}` : "#/collectors";
  };
  const options = [
    { value: "", label: text.all },
    { value: "attention", label: text.attention },
    ...collectorStateCodes.map((s) => ({ value: s, label: collectorStateLabel(s) })),
    ...(known ? [] : [{ value: filter, label: filterLabel(filter) }]),
  ];
  const chosen = options.find((o) => o.value === filter && o.value !== "");
  return (
    <FilterBar
      label={text.filters}
      selects={[{ label: text.show, value: filter, options, onChange: show }]}
      active={chosen ? [{ label: text.show, value: chosen.label, onRemove: () => show("") }] : []}
      onClear={() => show("")}
    />
  );
}

// hostHref is the scans page of the first host a collector is assigned to.
function hostHref(c: Collector): string | null {
  const first = c.assets[0];
  return first ? `#/scan?assetId=${encodeURIComponent(first.assetId)}` : null;
}

// CollectorDetails says what is wrong with one collector, what QuantumRadar
// is already doing about it and the one thing to do next.
function CollectorDetails({ collector: c, onChanged, onClose }: { collector: Collector; onChanged: () => void; onClose: () => void }) {
  const now = useNow();
  const advice = collectorAdvice({ ...c, hostHref: hostHref(c) }, now, (t) => relativeTime(t, now));
  const [outcome, run] = useAction();
  const reactivate = async () => {
    if (await run(async () => ((await api.setCollectorStatus(c.id, "active", "reactivated")).replayed ? text.alreadyActive : text.reactivated)))
      onChanged();
  };
  return (
    <Drawer title={collectorName(c)} onClose={onClose}>
      <Stack gap="5">
        <div>
          <StateChip state={c.state} />
        </div>
        <Section title={text.wrong} level={3}>
          <Text>{advice.problem}</Text>
        </Section>
        <Section title={text.doing} level={3}>
          <Text>{advice.doing}</Text>
        </Section>
        {advice.steps.length > 0 && (
          <Section title={text.next} level={3}>
            {advice.steps.map((s) => (
              <NextAction key={s.text} step={s} collector={c} onReactivate={() => void reactivate()} busy={outcome.busy} />
            ))}
          </Section>
        )}
        <OutcomeLine outcome={outcome} />
        <Section title={text.report} level={3}>
          <DescriptionList
            facts={[
              { label: text.columns.heard, value: <Ago value={c.heartbeat} /> },
              { label: text.waiting, value: c.scansWaiting ?? <Muted>{text.notReported}</Muted> },
              { label: text.dropped, value: c.scansDropped.dropped },
              { label: text.problem, value: c.lastError && collectorErrorLabel(c.lastError) },
              { label: text.assigned, value: <AssetNames collector={c} /> },
            ]}
          />
        </Section>
        <Disclosure title={sharedText.technical}>
          <DescriptionList facts={[{ label: text.collectorID, value: <CopyField value={c.id} label={sharedText.copyID(text.collectorID)} /> }]} />
        </Disclosure>
      </Stack>
    </Drawer>
  );
}

// NextAction renders one next step: a command with a Copy button, a link,
// or reactivating the collector after a confirmation.
function NextAction({ step, collector, onReactivate, busy }: { step: CollectorStep; collector: Collector; onReactivate: () => void; busy: boolean }) {
  return (
    <Stack gap="2">
      <Text>{step.text}</Text>
      {step.kind === "command" && <Command text={step.command} label={text.copyCommand(step.command)} />}
      {step.kind === "link" && (
        <div>
          <ButtonLink href={step.href}>{step.action}</ButtonLink>
        </div>
      )}
      {step.kind === "reactivate" && (
        <div>
          <Confirm
            label={text.reactivate}
            ariaLabel={text.reactivateName(collectorName(collector))}
            question={text.reactivateAsk(collectorName(collector))}
            action={text.reactivate}
            disabled={busy}
            onConfirm={onReactivate}
          />
        </div>
      )}
    </Stack>
  );
}

// AssetNames lists the hosts a collector is assigned to, each linked to
// its scans, and says when an assignment ends.
function AssetNames({ collector: c }: { collector: Collector }) {
  if (c.assets.length === 0) return <Muted>{text.noHost}</Muted>;
  const names = c.assets.map((a) => ({
    key: a.assetId,
    body: (
      <>
        <a href={`#/scan?assetId=${encodeURIComponent(a.assetId)}`}>{a.name}</a>
        {a.expiresAt && (
          <Muted>
            {" "}
            {text.ends} <Ago value={a.expiresAt} />
          </Muted>
        )}
      </>
    ),
  }));
  return <List items={[...names, ...(c.assetsTruncated ? [{ key: "more", body: <Muted>{sharedText.notShown}</Muted> }] : [])]} />;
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
  const badReason = !isToken(reason);
  const needsConfirm = status === "revoked" && !confirmed;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (badReason || needsConfirm) return;
    if (await run(async () => saved(await api.setCollectorStatus(collector.id, status, reason)))) onChanged();
  };
  return (
    <Drawer title={text.changeStatusOf(collectorName(collector))} onClose={onClose}>
      <form onSubmit={submit} noValidate>
        <Stack>
          <SelectField
            label={text.newStatus}
            value={status}
            options={choices.map((s) => ({ value: s, label: collectorStatusText[s] ?? s }))}
            onChange={(v) => {
              setStatus(v as CollectorState);
              setConfirmed(false);
            }}
          />
          <Field label={text.reason} value={reason} onChange={setReason} invalid={tried && badReason} hint={text.reasonHint} />
          {status === "revoked" && <CheckField label={text.understand} checked={confirmed} onChange={setConfirmed} />}
          {tried && (badReason || needsConfirm) && <Banner tone="error">{badReason ? text.needReason : text.needConfirm}</Banner>}
          <div>
            <Button type="submit" variant={status === "revoked" ? "danger" : "primary"} disabled={outcome.busy}>
              {status === "revoked" ? text.revoke : text.changeStatus}
            </Button>
          </div>
          <OutcomeLine outcome={outcome} />
        </Stack>
      </form>
    </Drawer>
  );
}
