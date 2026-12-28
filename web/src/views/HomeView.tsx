import {
  api,
  roleRank,
  type Asset,
  type Collector,
  type CollectorSummary,
  type Coverage,
  type Finding,
  type FindingSummary,
  type Page,
  type ReadOptions,
  type Role,
} from "../api";
import {
  affectedHosts,
  collectorStateCodes,
  collectorStateLabel,
  collectorStateTone,
  coverageRows,
  homeText as text,
  ratingLabel,
  routeText,
  rulesText,
  setupSteps,
} from "../labels";
import { pending, priorityLabel, quantumSafe } from "../priority";
import { Status } from "../Status";
import { useLoad } from "../useLoad";
import {
  Banner,
  ButtonLink,
  Card,
  Checklist,
  Column,
  CountList,
  EmptyState,
  Grid,
  PageHeader,
  PriorityBadge,
  PriorityBar,
  Progress as ProgressBar,
  RatingBadge,
  Stack,
  StateBadge,
  Text,
} from "../ui";
import { AttentionCount, NothingToFix, RulesInUse, TopFindings } from "./shared";

// What Home reads. Assets and collectors are visible to operators only; for
// other roles they are null and later steps fill the gaps.
export interface Progress {
  coverage: Coverage;
  // Any one finding, which proves a scan reported.
  findings: Page<Finding>;
  assets: Page<Asset> | null;
  collectors: Page<Collector> | null;
  // What to fix next.
  top?: FixNext;
  // How many collectors there are in each state, for operators.
  summary?: CollectorSummary | null;
  // Current findings by priority and rating, for everyone.
  findingSummary?: FindingSummary | null;
}

// FixNext is the first current findings to fix, in priority order.
export interface FixNext {
  findings: Finding[];
  // Findings were left out because they are quantum-safe.
  safe: boolean;
  // Low findings were left unread, so one to fix may be missing.
  unread: boolean;
}

export interface Step {
  key: string;
  title: string;
  // What doing the step means, in one sentence.
  detail: string;
  // Where the user goes to do it, and the button's words.
  href: string;
  action: string;
  done: boolean;
}

// steps derives the setup checklist from the inventory. A step is done
// when its own evidence is there or a later step proves it: findings prove
// a scan ran; a scan proves a scope and a collector; a scope or a
// collector proves a host. An enrolled collector does not prove a scope.
// That also gives viewers, who cannot list assets or collectors, an honest
// checklist.
export function steps(p: Progress): Step[] {
  const c = p.coverage;
  const findings = p.findings.items.length > 0;
  const scan = findings || c.complete + c.partial + c.failed + c.stale > 0 || (p.collectors?.items.some((x) => x.lastScanId !== null) ?? false);
  const collector = scan || (p.collectors?.items.length ?? 0) > 0;
  const scope = scan || c.registered > 0 || (p.assets?.items.some((a) => a.scopes.length > 0) ?? false);
  const asset = scope || collector || (p.assets?.items.length ?? 0) > 0;
  return [
    { key: "asset", ...setupSteps.asset, href: "#/fleet/add", done: asset },
    { key: "scope", ...setupSteps.scope, href: "#/fleet", done: scope },
    { key: "collector", ...setupSteps.collector, href: "#/fleet", done: collector },
    { key: "scan", ...setupSteps.scan, href: "#/collectors", done: scan },
    { key: "findings", ...setupSteps.findings, href: "#/findings", done: findings },
  ];
}

const fixNext = 5;

// How many Low findings Fix next reads to find those that are not safe: at
// most lowPages pages of the longest list the server gives.
const lowPage = 100;
const lowPages = 5;

// loadFixNext reads the first findings to fix, leaving out those that are
// quantum-safe. The server puts Low before unknown and not ranked yet, so
// those two are read on their own: safe findings never hide them.
async function loadFixNext(o: ReadOptions): Promise<FixNext> {
  const read = (priority: string, limit: number, cursor?: string) => api.findings({ sort: "priority", state: "current", priority }, cursor, limit, o);
  const first = (await read("", fixNext)).items;
  if (!first.some((f) => quantumSafe(f.assessment))) return { findings: first, safe: false, unread: false };
  // A Low finding is among the first, so every High and Medium one is too.
  const above = first.filter((f) => f.assessment && !["low", "unknown"].includes(f.assessment.priority));
  // Each page is asked for with the cursor of the one before it.
  const readLow = async (pagesLeft: number, before: Finding[] = [], cursor?: string): Promise<{ found: Finding[]; unread: boolean }> => {
    const page = await read("low", lowPage, cursor);
    const found = [...before, ...page.items.filter((f) => !quantumSafe(f.assessment))];
    if (!page.nextCursor || above.length + found.length >= fixNext) return { found, unread: false };
    return pagesLeft > 1 ? readLow(pagesLeft - 1, found, page.nextCursor) : { found, unread: true };
  };
  const [low, unknown, unranked] = await Promise.all([readLow(lowPages), read("unknown", fixNext), read(pending, fixNext)]);
  return {
    findings: [...above, ...low.found, ...unknown.items, ...unranked.items].slice(0, fixNext),
    safe: true,
    unread: low.unread,
  };
}

async function loadProgress(role: Role, o: ReadOptions): Promise<Progress> {
  const operator = roleRank[role] >= roleRank.operator;
  const [coverage, findings, top, assets, collectors, summary, findingSummary] = await Promise.all([
    api.coverage(o),
    api.findings({}, undefined, 1, o),
    loadFixNext(o),
    operator ? api.assets(undefined, o) : Promise.resolve(null),
    operator ? api.collectors(undefined, o) : Promise.resolve(null),
    // The counts are hints: without them the rest still shows.
    operator ? api.collectorSummary(o).catch(() => null) : Promise.resolve(null),
    api.findingSummary(o).catch(() => null),
  ]);
  return { coverage, findings, top, assets, collectors, summary, findingSummary };
}

export function HomeView({ role }: { role: Role }) {
  const [load, retry] = useLoad((o) => loadProgress(role, o), `home:${role}`);
  const p = load.state === "ok" ? load.value : null;
  const list = p ? steps(p) : [];
  const hosts = p?.findingSummary?.hosts;
  const scanned = list.some((s) => s.key === "scan" && s.done);
  return (
    <Stack gap="5">
      <PageHeader
        title={routeText.pages.home}
        description={scanned && hosts && hosts.total > 0 ? affectedHosts(hosts.affected, hosts.total) : text.about}
      />
      <Status load={load} retry={retry} />
      {p && (
        <>
          <AttentionCount summary={p.summary ?? null} />
          {list.some((s) => !s.done) && <Setup list={list} canAct={roleRank[role] >= roleRank.operator} />}
          {scanned && <Dashboard progress={p} operator={roleRank[role] >= roleRank.operator} />}
        </>
      )}
    </Stack>
  );
}

// Setup is the one thing a new install shows: what to do, in order.
function Setup({ list, canAct }: { list: Step[]; canAct: boolean }) {
  const done = list.filter((s) => s.done).length;
  const act = (key: string) => {
    const step = list.find((s) => s.key === key);
    if (!step) return null;
    if (!canAct && key !== "findings") return <Text tone="muted">{text.operatorStep}</Text>;
    return (
      <ButtonLink variant="primary" href={step.href}>
        {step.action}
      </ButtonLink>
    );
  };
  return (
    <Card title={text.getStarted}>
      <Stack>
        <ProgressBar text={text.stepsDone(done, list.length)} value={done} max={list.length} />
        <Checklist label={text.getStarted} tasks={list} action={act} />
      </Stack>
    </Card>
  );
}

// Dashboard is what to fix next, then what the scans cover.
function Dashboard({ progress: p, operator }: { progress: Progress; operator: boolean }) {
  const counts = p.findingSummary;
  return (
    <>
      {!counts && <Banner tone="warning">{text.countsMissing}</Banner>}
      <Grid>
        <Column span={counts ? 8 : 12}>
          <Card title={text.fixNext} action={<a href="#/findings?sort=priority">{text.allFindings}</a>}>
            {p.top && <FixNextList top={p.top} />}
          </Card>
        </Column>
        {counts && (
          <Column span={4}>
            <Stack>
              <PriorityCard summary={counts} />
              <RatingCard summary={counts} />
            </Stack>
          </Column>
        )}
      </Grid>
      <Grid>
        <Column span={operator ? 4 : 6}>
          <CoverageCard coverage={p.coverage} />
        </Column>
        {operator && (
          <Column span={4}>
            <CollectorCard summary={p.summary ?? null} />
          </Column>
        )}
        <Column span={operator ? 4 : 6}>
          <Card title={rulesText.title}>
            <RulesInUse summary={counts ?? null} />
          </Card>
        </Column>
      </Grid>
    </>
  );
}

// FixNextList never says there is nothing to fix while Low findings are
// unread.
function FixNextList({ top }: { top: FixNext }) {
  const checked = text.lowUnchecked(lowPage * lowPages);
  const open = <a href="#/findings?priority=low">{text.openLow}</a>;
  if (top.unread && top.findings.length === 0) {
    return (
      <EmptyState title={text.noneChecked} action={open}>
        {checked}
      </EmptyState>
    );
  }
  return (
    <Stack gap="3">
      <TopFindings caption={text.fixNext} findings={top.findings} empty={<NothingToFix title={top.safe ? text.allSafe : text.nothingToFix} />} />
      {top.unread && (
        <Text tone="muted">
          {checked} {open}
        </Text>
      )}
    </Stack>
  );
}

// started leaves out what is not ranked yet unless there is some: it shows
// only while the worker catches up.
const started = (counts: { key: string; count: number }[]) => counts.filter((c) => c.key !== pending || c.count > 0);

function PriorityCard({ summary }: { summary: FindingSummary }) {
  const counts = started(summary.byPriority);
  return (
    <Card title={text.byPriority}>
      <Stack gap="3">
        <PriorityBar counts={counts} />
        <CountList
          label={text.byPriority}
          items={counts.map(({ key, count }) => ({ key, count, href: `#/findings?priority=${key}`, badge: <PriorityBadge level={key} /> }))}
        />
      </Stack>
    </Card>
  );
}

function RatingCard({ summary }: { summary: FindingSummary }) {
  return (
    <Card title={text.byRating}>
      <CountList
        label={text.byRating}
        items={started(summary.byHeadline).map(({ key, count }) => ({
          key,
          count,
          href: `#/findings?rating=${key}`,
          badge: <RatingBadge rating={key}>{key === pending ? priorityLabel(pending) : ratingLabel(key)}</RatingBadge>,
        }))}
      />
    </Card>
  );
}

function CoverageCard({ coverage: c }: { coverage: Coverage }) {
  return (
    <Card title={text.coverage} action={<a href="#/coverage">{text.openCoverage}</a>}>
      <Stack gap="3">
        <Text>{text.coverageOf(c.complete, c.expected)}</Text>
        <CountList
          label={text.coverage}
          items={coverageRows.map((r) => ({ key: r.key, count: c[r.key], badge: <StateBadge state={r.tone}>{r.label}</StateBadge> }))}
        />
      </Stack>
    </Card>
  );
}

function CollectorCard({ summary }: { summary: CollectorSummary | null }) {
  const states = collectorStateCodes.filter((s) => (summary?.byState[s] ?? 0) > 0);
  return (
    <Card title={text.collectors} action={<a href="#/collectors">{text.openCollectors}</a>}>
      {!summary && <Text tone="muted">{text.countsMissing}</Text>}
      {summary && states.length === 0 && <Text tone="muted">{text.noCollectors}</Text>}
      {summary && states.length > 0 && (
        <CountList
          label={text.collectors}
          items={states.map((s) => ({
            key: s,
            count: summary.byState[s] ?? 0,
            href: `#/collectors?state=${s}`,
            badge: <StateBadge state={collectorStateTone(s)}>{collectorStateLabel(s)}</StateBadge>,
          }))}
        />
      )}
    </Card>
  );
}
