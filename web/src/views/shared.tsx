import { api, authorities, type CollectorSummary, type Finding, type FindingSummary } from "../api";
import { findingsText, homeText, kindLabel, rulesText, sharedText } from "../labels";
import { algorithmLabel, factLabel, pending, priorityHelp, priorityHelpFor, priorityReason } from "../priority";
import { Status } from "../Status";
import { useLoad } from "../useLoad";
import { Banner, CountList, DescriptionList, EmptyState, Inline, Muted, PriorityBadge, Stack, Table, Text, type TableColumn } from "../ui";
import { filtersFrom, queryOf } from "./findingFilters";
import { authorityName } from "./Ratings";

// findingName says what a finding is: its algorithm and key size, or the
// library or package it is about.
export function findingName(f: Finding): string {
  const e = f.evidence;
  const name = e?.algorithm ?? f.identity ?? e?.library;
  if (!name) return kindLabel(f.artifactKind);
  return e?.keyBits ? `${algorithmLabel(name)} ${e.keyBits}-bit` : algorithmLabel(name);
}

// PriorityCell shows a finding's priority, marking one that rests on an
// assumption or waits to be ranked again.
export function PriorityCell({ finding: f }: { finding: Finding }) {
  const a = f.assessment;
  if (!a) return <PriorityBadge level={pending} help={priorityHelp[pending]} />;
  return (
    <Inline gap="1">
      <PriorityBadge level={a.priority} help={priorityHelpFor(a)} />
      {a.assumed && <Muted help={sharedText.assumedHelp(a.assumedFacts.map(factLabel).join(", "))}>{sharedText.assumed}</Muted>}
      {f.rankingPending && <Muted help={sharedText.updatingHelp}>{sharedText.updating}</Muted>}
    </Inline>
  );
}

// reason is why a finding has its priority, without repeating the priority.
function reason(f: Finding): string | undefined {
  const a = f.assessment;
  if (!a) return priorityHelp[pending];
  const text = priorityReason(a, a.headlineAuthority ? authorityName(a.headlineAuthority) : "").replace(/^(High|Medium|Low|Unknown): /, "");
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}`;
}

// findingHref opens the findings list narrowed to findings like this one
// on its host.
function findingHref(f: Finding): string {
  const like = { assetId: f.assetId, algorithm: f.evidence?.algorithm ?? "", priority: f.assessment?.priority ?? pending };
  return `#/findings?${queryOf({ ...filtersFrom(""), ...like })}`;
}

const columns: TableColumn<Finding>[] = [
  { key: "priority", header: findingsText.columns.priority, cell: (f) => <PriorityCell finding={f} /> },
  {
    key: "finding",
    header: findingsText.columns.finding,
    heading: true,
    cell: (f) => (
      <>
        <a href={findingHref(f)}>{findingName(f)}</a> <Muted>{kindLabel(f.artifactKind)}</Muted>
      </>
    ),
  },
  { key: "host", header: findingsText.columns.host, cell: (f) => f.assetName },
  { key: "why", header: findingsText.columns.why, cell: reason },
];

// TopFindings is a short list of findings, highest priority first, each
// with the reason it is there and a link to it.
export function TopFindings({ caption, findings }: { caption: string; findings: Finding[] }) {
  return (
    <Table
      caption={caption}
      hideCaption
      columns={columns}
      rows={findings}
      rowKey={(f) => `${f.assetId}/${f.scopeId}/${f.fingerprint}`}
      empty={<EmptyState icon="circle-check" title={homeText.nothingToFix} action={<a href="#/coverage">{homeText.seeCoverage}</a>} />}
    />
  );
}

// HostTopFindings is one host's first findings, once a scan has reported.
export function HostTopFindings({ assetId }: { assetId: string }) {
  const [load, retry] = useLoad(() => api.findings({ assetId, state: "current", sort: "priority" }, undefined, 5), `host-findings:${assetId}`);
  if (load.state !== "ok") return <Status load={load} retry={retry} />;
  return <TopFindings caption={sharedText.firstFindings} findings={load.value.items} />;
}

// AttentionCount says how many collectors need attention, linking to the
// Collectors page filtered to them, or nothing when none do.
export function AttentionCount({ summary }: { summary: CollectorSummary | null }) {
  if (!summary || summary.attention === 0) return null;
  return (
    <Banner tone="warning">
      <strong>{sharedText.attention(summary.attention)}</strong> <a href="#/collectors?state=attention">{sharedText.openCollectors}</a>
    </Banner>
  );
}

// PriorityCounts is a count beside each priority a host has findings of.
export function PriorityCounts({ label, counts }: { label: string; counts: { key: string; count: number }[] }) {
  const some = counts.filter((c) => c.count > 0);
  if (some.length === 0) return <Muted>{sharedText.noFindings}</Muted>;
  return <CountList label={label} inline items={some.map(({ key, count }) => ({ key, count, badge: <PriorityBadge level={key} /> }))} />;
}

// RulesInUse names the release of the rules the server rates with and the
// sources they quote.
export function RulesInUse({ summary }: { summary: FindingSummary | null }) {
  if (!summary) return <Text tone="muted">{rulesText.missing}</Text>;
  return (
    <Stack gap="2">
      <DescriptionList
        facts={[
          { label: rulesText.version, value: summary.rulesVersion },
          { label: rulesText.sources, value: authorities.map(authorityName).join(", ") },
        ]}
      />
      <Text tone="muted">{rulesText.help}</Text>
    </Stack>
  );
}
