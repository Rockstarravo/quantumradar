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
  type Role,
} from "../api";
import { pending, priorityLabel } from "../priority";
import { ratingLabel } from "../labels";
import { RatingBadge } from "../ui";
import { Status } from "../Status";
import { useLoad } from "../useLoad";

// What the checklist reads. Assets and collectors are visible to operators
// only; for other roles they are null and later steps fill the gaps.
export interface Progress {
  coverage: Coverage;
  findings: Page<Finding>;
  assets: Page<Asset> | null;
  collectors: Page<Collector> | null;
  // How many collectors need attention, for operators.
  summary?: CollectorSummary | null;
  // Current findings by headline rating, for everyone.
  findingSummary?: FindingSummary | null;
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
    {
      key: "asset",
      title: "Add a host",
      detail: "Name the machine you want to inventory and choose what to scan on it.",
      href: "#/fleet/add",
      action: "Add a host",
      done: asset,
    },
    {
      key: "scope",
      title: "Choose what to scan",
      detail: "Add a scope to the host: which detectors run and which folders they read.",
      href: "#/fleet",
      action: "Add a scope",
      done: scope,
    },
    {
      key: "collector",
      title: "Install a collector",
      detail: "Issue an enrollment for the host, then run the install command on it.",
      href: "#/fleet",
      action: "Issue an enrollment",
      done: collector,
    },
    {
      key: "scan",
      title: "Check the first scan",
      detail: "The first scan is automatic. The collector checks for due scans every 15 minutes by default.",
      href: "#/collectors",
      action: "Check the collectors",
      done: scan,
    },
    {
      key: "findings",
      title: "Review the first findings",
      detail: "See the certificates, keys and libraries the scan found.",
      href: "#/findings",
      action: "Open findings",
      done: findings,
    },
  ];
}

async function loadProgress(role: Role): Promise<Progress> {
  const operator = roleRank[role] >= roleRank.operator;
  const [coverage, findings, assets, collectors, summary, findingSummary] = await Promise.all([
    api.coverage(),
    api.findings(),
    operator ? api.assets() : Promise.resolve(null),
    operator ? api.collectors() : Promise.resolve(null),
    // The count is a hint: without it the checklist still shows.
    operator ? api.collectorSummary().catch(() => null) : Promise.resolve(null),
    // So are the rating counts.
    api.findingSummary().catch(() => null),
  ]);
  return { coverage, findings, assets, collectors, summary, findingSummary };
}

export function HomeView({ role }: { role: Role }) {
  const [load, retry] = useLoad(() => loadProgress(role), `home:${role}`);
  return (
    <section aria-labelledby="home-title">
      <h1 id="home-title">Home</h1>
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <>
          <Checklist list={steps(load.value)} canAct={roleRank[role] >= roleRank.operator} />
          <AttentionCount summary={load.value.summary ?? null} />
          <RatingCounts summary={load.value.findingSummary ?? null} />
        </>
      )}
    </section>
  );
}

function Checklist({ list, canAct }: { list: Step[]; canAct: boolean }) {
  const done = list.filter((s) => s.done).length;
  const next = list.find((s) => !s.done);
  if (!next) {
    return (
      <div className="panel">
        <h2>You are set up</h2>
        <p>Scans are reporting. Check how much of the fleet is covered, then review what was found.</p>
        <p className="actions">
          <a className="button primary" href="#/findings">
            Open findings
          </a>
          <a href="#/coverage">See coverage</a>
        </p>
      </div>
    );
  }
  return (
    <div className="panel">
      <h2 id="get-started">Get started</h2>
      <p>
        <label htmlFor="setup-progress">
          {done} of {list.length} steps done
        </label>
        <progress id="setup-progress" className="setup" value={done} max={list.length} />
      </p>
      <ol className="checklist" aria-labelledby="get-started">
        {list.map((s) => {
          const current = s === next;
          return (
            <li key={s.key} className={s.done ? "done" : current ? "current" : "todo"} aria-current={current ? "step" : undefined}>
              <span className="mark" aria-hidden="true">
                {s.done ? "✓" : ""}
              </span>
              <div>
                <strong>{s.title}</strong>
                <span className="visually-hidden">{s.done ? " (done)" : current ? " (next step)" : " (to do)"}</span>
                {!s.done && <p className="muted">{s.detail}</p>}
                {current &&
                  (canAct || s.key === "findings" ? (
                    <a className="button primary" href={s.href}>
                      {s.action}
                    </a>
                  ) : (
                    <p className="muted">An operator or administrator does this step.</p>
                  ))}
              </div>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

// NextStep is an empty state: what is missing and a button to fix it,
// either a link to another page or an action on this one.
export function NextStep({ message, action, href, onClick }: { message: string; action: string; href?: string; onClick?: () => void }) {
  return (
    <div className="empty">
      <p>{message}</p>
      {onClick ? (
        <button type="button" className="primary" onClick={onClick}>
          {action}
        </button>
      ) : (
        <a className="button primary" href={href}>
          {action}
        </a>
      )}
    </div>
  );
}

// RatingCounts counts current findings by headline rating, most severe
// first. Pending shows only while the worker catches up.
export function RatingCounts({ summary }: { summary: FindingSummary | null }) {
  const counts = summary?.byHeadline;
  if (!counts) return null;
  const shown = counts.filter((c) => c.key !== pending || c.count > 0);
  return (
    <section className="panel" aria-labelledby="home-ratings">
      <h2 id="home-ratings">Findings by rating</h2>
      <ul className="rating-counts">
        {shown.map((c) => (
          <li key={c.key}>
            <strong>{c.count.toLocaleString()}</strong>{" "}
            <RatingBadge rating={c.key}>{c.key === pending ? priorityLabel(pending) : ratingLabel(c.key)}</RatingBadge>
          </li>
        ))}
      </ul>
      <a href="#/findings">Open findings</a>
    </section>
  );
}

// AttentionCount says how many collectors need attention, linking to the
// Collectors page filtered to them, or nothing when none do.
export function AttentionCount({ summary }: { summary: CollectorSummary | null }) {
  if (!summary || summary.attention === 0) return null;
  const n = summary.attention;
  return (
    <p className="attention" role="status">
      <strong>
        {n} {n === 1 ? "collector needs" : "collectors need"} attention.
      </strong>{" "}
      <a href="#/collectors?state=attention">Open Collectors</a>
    </p>
  );
}
