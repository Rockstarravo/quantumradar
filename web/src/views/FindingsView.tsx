import { useEffect, useRef, useState } from "react";
import { api, type Finding, type FindingEvidence, type FindingFilters, type FindingSummary, type SummaryCount } from "../api";
import { affectedHosts, concernLabel, findingsText as text, kindLabel, ratingLabel, routeText, stateLabel, ui } from "../labels";
import { algorithmLabel, pending, priorityHelp, priorityLabel, priorityOrder, purposeLabel } from "../priority";
import { Ago, Status } from "../Status";
import { useLoad, type Load } from "../useLoad";
import { usePager } from "../usePager";
import { Button, ButtonLink, EmptyState, FilterBar, Muted, PageHeader, Pagination, Stack, StateBadge, StatTile, Table, Text, Tiles } from "../ui";
import type { TableColumn } from "../ui";
import { defaults, filtersFrom, queryOf, sorts } from "./findingFilters";
import { FindingDetails } from "./FindingDetails";
import { RatingCell } from "./Ratings";
import { findingName, PriorityCell } from "./shared";

// searchDelayMs waits for typing to pause before searching.
export const searchDelayMs = 300;

// The Show filter's choices, by the words its select uses.
const stateChoices: Record<string, string> = {
  current: "Current",
  new: stateLabel("new"),
  changed: stateLabel("changed"),
  stale: stateLabel("stale"),
  confirmed_removed: stateLabel("confirmed_removed"),
  "": text.everything,
};

const ratings = ["broken", "disallowed", "deprecated", "acceptable", "unknown"];
const ratingName = (r: string) => (r === pending ? text.notRatedYet : ratingLabel(r));

const columns: TableColumn<Finding>[] = [
  { key: "priority", header: text.columns.priority, cell: (f) => <PriorityCell finding={f} /> },
  {
    key: "rating",
    header: text.columns.rating,
    cell: (f) => (f.assessment ? <RatingCell assessment={f.assessment} /> : <Muted>{text.notRatedYet}</Muted>),
  },
  {
    key: "finding",
    header: text.columns.finding,
    heading: true,
    cell: (f) => (
      <>
        {findingName(f)}{" "}
        <Muted help={f.evidence ? summarize(f.evidence) : text.evidenceGone}>
          {kindLabel(f.artifactKind)}
          {f.evidence?.line != null && text.line(f.evidence.line)}
        </Muted>
      </>
    ),
  },
  { key: "host", header: text.columns.host, cell: (f) => f.assetName },
  {
    key: "state",
    header: text.columns.state,
    // New and changed ask for a look; the rest only say where it stands.
    cell: (f) => <StateBadge state={f.state === "new" || f.state === "changed" ? "warn" : "muted"}>{stateLabel(f.state)}</StateBadge>,
  },
  { key: "lastSeen", header: text.columns.lastSeen, cell: (f) => <Ago value={f.lastSeen} /> },
];

// useFilters keeps the filters in the address, without a new history entry,
// so a reload or a shared link shows the same list. A change of address this
// view did not write (a link from elsewhere, or one typed in) replaces them.
function useFilters(query: string, reset: () => void) {
  const [filters, setFilters] = useState(() => filtersFrom(query));
  const [typed, setTyped] = useState(filters.q);
  const key = queryOf(filters);
  const written = useRef(window.location.hash);
  useEffect(() => {
    const hash = key ? `#/findings?${key}` : "#/findings";
    written.current = hash;
    if (window.location.hash !== hash) window.history.replaceState(null, "", hash);
  }, [key]);
  useEffect(() => {
    const onChange = () => {
      const hash = window.location.hash;
      if (hash === written.current || !/^#\/?findings(\?|$)/.test(hash)) return;
      written.current = hash;
      const next = filtersFrom(hash.split("?")[1] ?? "");
      setFilters(next);
      setTyped(next.q);
      reset();
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, [reset]);

  const change = (next: Partial<FindingFilters>) => {
    setFilters((f) => ({ ...f, ...next }));
    if (next.q !== undefined && next.q !== typed.trim()) setTyped(next.q);
    reset();
  };
  // Search once typing pauses.
  useEffect(() => {
    const q = typed.trim();
    if (q === filters.q) return;
    const t = window.setTimeout(() => change({ q }), searchDelayMs);
    return () => window.clearTimeout(t);
  });
  return { filters, key, typed, setTyped, change };
}

export function FindingsView({ query = "" }: { query?: string }) {
  const pager = usePager();
  const { filters, key, typed, setTyped, change } = useFilters(query, pager.reset);
  const [open, setOpen] = useState<Finding | null>(null);
  const [summary, retrySummary] = useLoad(api.findingSummary, "summary");
  const [load, retry] = useLoad(() => api.findings(filters, pager.cursor), `findings:${key}:${pager.cursor ?? ""}`);
  const narrowed = queryOf({ ...filters, sort: defaults.sort }) !== "";
  const clear = () => change({ ...defaults, sort: filters.sort });
  const next = load.state === "ok" ? load.value.nextCursor : null;
  return (
    <Stack>
      <PageHeader title={routeText.pages.findings} description={text.about} />
      <Status load={summary} retry={retrySummary} />
      {summary.state === "ok" && <Summary summary={summary.value} filters={filters} change={change} />}
      <Filters summary={summary} findings={load} filters={filters} typed={typed} setTyped={setTyped} change={change} onClear={clear} />
      <Text tone="muted">{text.legend}</Text>
      {load.state === "error" ? (
        <Status load={load} retry={retry} />
      ) : (
        <Table
          caption={routeText.pages.findings}
          hideCaption
          columns={columns}
          rows={load.state === "ok" ? load.value.items : []}
          rowKey={(f) => `${f.assetId}/${f.scopeId}/${f.fingerprint}`}
          loading={load.state === "loading"}
          onOpen={setOpen}
          empty={
            narrowed ? (
              <EmptyState icon="search" title={text.noMatch} action={<Button onClick={clear}>{ui.clearFilters}</Button>}>
                {text.noMatchHelp}
              </EmptyState>
            ) : (
              <EmptyState
                title={text.none}
                action={
                  <ButtonLink variant="primary" href="#/home">
                    {text.setUp}
                  </ButtonLink>
                }
              >
                {text.noneHelp}
              </EmptyState>
            )
          }
        />
      )}
      {load.state === "ok" && (load.value.items.length > 0 || pager.page > 1) && (
        <Pagination page={pager.page} onPrevious={pager.canGoBack ? pager.back : undefined} onNext={next ? () => pager.next(next) : undefined} />
      )}
      {open && <FindingDetails finding={open} onClose={() => setOpen(null)} />}
    </Stack>
  );
}

type Change = (next: Partial<FindingFilters>) => void;

// Summary is the size of the problem and the findings by priority. Each
// count is also a filter; pressing it again takes the filter off.
function Summary({ summary, filters, change }: { summary: FindingSummary; filters: FindingFilters; change: Change }) {
  const count = new Map(summary.byPriority.map((c) => [c.key, c.count]));
  // Not ranked yet shows only while the worker catches up, so it never
  // looks like a level of risk.
  const levels = [...priorityOrder, ...((count.get(pending) ?? 0) > 0 ? [pending] : [])];
  return (
    <>
      {summary.hosts.total > 0 && <Text>{affectedHosts(summary.hosts.affected, summary.hosts.total)}</Text>}
      <Tiles label={text.byPriority}>
        {levels.map((p) => {
          const pressed = filters.priority === p && filters.state === defaults.state;
          return (
            <StatTile
              key={p}
              label={priorityLabel(p)}
              value={count.get(p) ?? 0}
              help={priorityHelp[p]}
              pressed={pressed}
              onSelect={() => change({ state: defaults.state, priority: pressed ? "" : p })}
            />
          );
        })}
      </Tiles>
    </>
  );
}

// Filters is one row of filters, with the active ones as chips by name. The
// counts in the lists are of all current findings, whatever is filtered.
function Filters({
  summary,
  findings,
  filters,
  typed,
  setTyped,
  change,
  onClear,
}: {
  summary: Load<FindingSummary>;
  findings: Load<{ items: Finding[] }>;
  filters: FindingFilters;
  typed: string;
  setTyped: (v: string) => void;
  change: Change;
  onClear: () => void;
}) {
  const s = summary.state === "ok" ? summary.value : null;
  const listed = findings.state === "ok" ? findings.value.items : [];
  const counted = (label: string, n: number | undefined) => (n === undefined ? label : text.counted(label, n));
  const of = (counts: SummaryCount[] | undefined, key: string) => counts?.find((c) => c.key === key)?.count;

  // A chosen host or algorithm by its name: from the summary, else from a
  // finding on the page, else plainly, never by its ID.
  const hostName = (id: string) => s?.byAsset.find((a) => a.key === id)?.name || listed.find((f) => f.assetId === id)?.assetName || text.chosenHost;
  const algorithm = filters.algorithm.toUpperCase();
  const algorithmName = (key: string) =>
    algorithmLabel(s?.byAlgorithm.find((a) => a.key === key)?.name || (key === algorithm ? filters.algorithm : key));
  // What is chosen stays in its list even when the summary leaves it out.
  const keys = (counts: SummaryCount[] | undefined, chosen: string) => [
    ...new Set([...(counts ?? []).map((c) => c.key), ...(chosen ? [chosen] : [])]),
  ];
  const states: Record<string, number | undefined> = { current: s?.total, new: s?.new, changed: s?.changed, stale: s?.stale };
  const concerns: Record<string, number | undefined> = { weak_key: s?.weakKeys, legacy_algorithm: s?.legacyAlgorithms };
  const any = { value: "", label: text.any };

  const fields: { field: keyof FindingFilters; label: string; options: { value: string; label: string }[]; name: string }[] = [
    {
      field: "state",
      label: text.show,
      options: Object.entries(stateChoices).map(([value, label]) => ({ value, label: counted(label, states[value]) })),
      name: stateChoices[filters.state] ?? filters.state,
    },
    {
      field: "priority",
      label: text.columns.priority,
      options: [any, ...[...priorityOrder, pending].map((p) => ({ value: p, label: counted(priorityLabel(p), of(s?.byPriority, p)) }))],
      name: priorityLabel(filters.priority),
    },
    {
      field: "rating",
      label: text.columns.rating,
      options: [any, ...[...ratings, pending].map((r) => ({ value: r, label: counted(ratingName(r), of(s?.byHeadline, r)) }))],
      name: ratingName(filters.rating),
    },
    {
      field: "concern",
      label: text.concern,
      options: [any, ...Object.entries(concerns).map(([value, n]) => ({ value, label: counted(concernLabel(value), n) }))],
      name: concernLabel(filters.concern),
    },
    {
      field: "assetId",
      label: text.columns.host,
      options: [
        { value: "", label: text.allHosts },
        ...keys(s?.byAsset, filters.assetId).map((k) => ({ value: k, label: counted(hostName(k), of(s?.byAsset, k)) })),
      ],
      name: hostName(filters.assetId),
    },
    {
      field: "algorithm",
      label: text.algorithm,
      options: [any, ...keys(s?.byAlgorithm, algorithm).map((k) => ({ value: k, label: counted(algorithmName(k), of(s?.byAlgorithm, k)) }))],
      name: algorithmName(algorithm),
    },
  ];
  const active = fields.map(({ field, label, name }) => ({ field, label, value: name }));
  return (
    <FilterBar
      label={text.filters}
      search={{ label: text.search, value: typed, placeholder: text.searchHint, onChange: setTyped }}
      selects={[
        ...fields.map(({ field, label, options }) => ({
          label,
          value: field === "algorithm" ? algorithm : filters[field],
          options,
          onChange: (v: string) => change({ [field]: v }),
        })),
        {
          label: text.sort,
          value: filters.sort,
          options: sorts.map((value) => ({ value, label: text.sorts[value] })),
          onChange: (v) => change({ sort: v as FindingFilters["sort"] }),
        },
      ]}
      active={[...active, { field: "q" as const, label: text.search, value: filters.q }]
        .filter(({ field }) => filters[field] !== defaults[field])
        .map(({ field, label, value }) => ({ label, value, onRemove: () => change({ [field]: defaults[field] }) }))}
      onClear={onClear}
    />
  );
}

// summarize sums up what the finding's latest evidence says, leaving out
// whatever the detector did not report.
export function summarize(e: FindingEvidence): string {
  const parts = [
    e.algorithm && algorithmLabel(e.algorithm),
    e.keyBits !== null ? `${e.keyBits}-bit` : null,
    e.curve,
    e.purpose && purposeLabel(e.purpose),
    e.library !== null ? (e.libraryVersion !== null ? `${e.library} ${e.libraryVersion}` : e.library) : null,
    `${e.confidence} confidence`,
    e.line !== null ? `line ${e.line}` : null,
  ];
  return parts.filter((p) => p !== null && p !== "").join(" · ");
}
