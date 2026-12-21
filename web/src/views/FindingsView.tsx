import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";
import { api, type Assessment, type Finding, type FindingEvidence, type FindingFilters, type FindingSummary } from "../api";
import { CopyButton } from "../CopyButton";
import { Drawer } from "../Drawer";
import { concernHelp, concernLabel, detectorLabel, kindLabel, stateLabel } from "../labels";
import {
  classicalLabel,
  deadlineText,
  exposureLabel,
  keySizeText,
  factLabel,
  hostFacts,
  pending,
  priorityHelp,
  priorityLabel,
  priorityOrder,
  purposeLabel,
  reasonText,
  priorityHelpFor,
  priorityReason,
  recommendationText,
  relevantRecommendations,
} from "../priority";
import { Ago, Status, Time } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { NextStep } from "./HomeView";
import { authorityName, RatingCell, RatingDetails } from "./Ratings";

// searchDelayMs waits for typing to pause before searching.
export const searchDelayMs = 300;

// The list opens with the most severe rating first, then by priority.
const defaults: FindingFilters = { sort: "rating", state: "current", priority: "", assetId: "", algorithm: "", concern: "", q: "" };
const sorts = ["rating", "priority", "asset", "recent", "oldest"] as const;

// The Show filter's choices, by the words its select uses.
const stateChoices: Record<string, string> = {
  current: "Current",
  new: "New",
  changed: "Changed",
  stale: "Not seen recently",
  confirmed_removed: "Removed",
};

// filtersFrom reads the filters from the fragment's query, so a link can
// open the list already narrowed. Unknown parameters are ignored; values
// the server refuses come back as an error to retry or clear.
export function filtersFrom(query: string): FindingFilters {
  const p = new URLSearchParams(query);
  const sort = p.get("sort") ?? "";
  return {
    sort: (sorts as readonly string[]).includes(sort) ? (sort as FindingFilters["sort"]) : defaults.sort,
    state: p.has("state") ? (p.get("state") ?? "") : defaults.state,
    priority: p.get("priority") ?? "",
    assetId: p.get("assetId") ?? "",
    algorithm: p.get("algorithm") ?? "",
    concern: p.get("concern") ?? "",
    q: (p.get("q") ?? "").slice(0, 100),
  };
}

// queryOf writes the filters that differ from the defaults.
export function queryOf(f: FindingFilters): string {
  const p = new URLSearchParams();
  for (const k of Object.keys(defaults) as (keyof FindingFilters)[]) {
    if (f[k] !== defaults[k]) p.set(k, f[k]);
  }
  return p.toString();
}

export function FindingsView({ query = "" }: { query?: string }) {
  const [filters, setFilters] = useState(() => filtersFrom(query));
  const [typed, setTyped] = useState(filters.q);
  const [open, setOpen] = useState<Finding | null>(null);
  const pager = usePager();
  const key = queryOf(filters);
  const [summary, retrySummary] = useLoad(api.findingSummary, "summary");

  const [load, retry] = useLoad(() => api.findings(filters, pager.cursor), `findings:${key}:${pager.cursor ?? ""}`);

  // Keep the filters in the address, without a new history entry, so a
  // reload or a shared link shows the same list. A change of address this
  // view did not write (a link from elsewhere, or one typed in) replaces the
  // filters.
  const written = useRef(window.location.hash);
  const reset = pager.reset;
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

  // Search once typing pauses.
  useEffect(() => {
    const q = typed.trim();
    if (q === filters.q) return;
    const t = window.setTimeout(() => change({ q }), searchDelayMs);
    return () => window.clearTimeout(t);
  });

  function change(next: Partial<FindingFilters>) {
    setFilters((f) => ({ ...f, ...next }));
    pager.reset();
  }
  const narrowed = key !== "" && !/^sort=(priority|asset|recent|oldest)$/.test(key);

  // A chosen host or algorithm by its name: from the summary, else from a
  // finding on the page, else plainly, never by its ID.
  function hostName(id: string): string {
    const counted = summary.state === "ok" ? summary.value.byAsset.find((a) => a.key === id)?.name : undefined;
    const listed = load.state === "ok" ? load.value.items.find((f) => f.assetId === id)?.assetName : undefined;
    return counted || listed || "the chosen host";
  }
  function algorithmName(name: string): string {
    const counted = summary.state === "ok" ? summary.value.byAlgorithm.find((a) => a.key === name.toUpperCase())?.name : undefined;
    return counted || name;
  }

  return (
    <section aria-labelledby="findings-title">
      <h1 id="findings-title">Findings</h1>
      <Status load={summary} retry={retrySummary} />
      {summary.state === "ok" && <Summary summary={summary.value} filters={filters} change={change} />}

      {narrowed && <p className="muted">Counts above cover the fleet. The list matches all selected filters. Use Clear filters to start over.</p>}
      <div className="filters" role="search">
        <label>
          Search
          <input type="search" value={typed} maxLength={100} placeholder="Host, algorithm, library…" onChange={(e) => setTyped(e.target.value)} />
        </label>
        <label>
          Show
          <select value={filters.state} onChange={(e) => change({ state: e.target.value })}>
            {Object.entries(stateChoices).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
            <option value="">Everything</option>
          </select>
        </label>
        <label>
          Priority
          <select value={filters.priority} onChange={(e) => change({ priority: e.target.value })}>
            <option value="">Any</option>
            {[...priorityOrder, pending].map((p) => (
              <option key={p} value={p}>
                {priorityLabel(p)}
              </option>
            ))}
          </select>
        </label>
        <label>
          Concern
          <select value={filters.concern} onChange={(e) => change({ concern: e.target.value })}>
            <option value="">Any</option>
            <option value="weak_key">{concernLabel("weak_key")}</option>
            <option value="legacy_algorithm">{concernLabel("legacy_algorithm")}</option>
          </select>
        </label>
        <label>
          Host
          <select value={filters.assetId} onChange={(e) => change({ assetId: e.target.value })}>
            <option value="">All hosts</option>
            {summary.state === "ok" &&
              summary.value.byAsset.map((a) => (
                <option key={a.key} value={a.key}>
                  {a.name || a.key}
                </option>
              ))}
            {filters.assetId && !(summary.state === "ok" && summary.value.byAsset.some((a) => a.key === filters.assetId)) && (
              <option value={filters.assetId}>The chosen host</option>
            )}
          </select>
        </label>
        <label>
          Algorithm
          <select value={filters.algorithm.toUpperCase()} onChange={(e) => change({ algorithm: e.target.value })}>
            <option value="">Any</option>
            {summary.state === "ok" &&
              summary.value.byAlgorithm.map((a) => (
                <option key={a.key} value={a.key}>
                  {a.name || a.key}
                </option>
              ))}
            {filters.algorithm && !(summary.state === "ok" && summary.value.byAlgorithm.some((a) => a.key === filters.algorithm.toUpperCase())) && (
              <option value={filters.algorithm.toUpperCase()}>{filters.algorithm}</option>
            )}
          </select>
        </label>
        <label>
          Sort by
          <select value={filters.sort} onChange={(e) => change({ sort: e.target.value as FindingFilters["sort"] })}>
            <option value="rating">Rating</option>
            <option value="priority">Priority</option>
            <option value="asset">Host name</option>
            <option value="recent">Recently seen</option>
            <option value="oldest">First found</option>
          </select>
        </label>
        {narrowed && (
          <button
            type="button"
            onClick={() => {
              setTyped("");
              change({ ...defaults, sort: filters.sort });
            }}
          >
            Clear filters
          </button>
        )}
      </div>

      {narrowed && (
        <div className="filters" role="group" aria-label="Active filters">
          {(["state", "priority", "concern", "assetId", "algorithm", "q"] as const).map((field) => {
            if (filters[field] === defaults[field]) return null;
            const labels = { state: "show", priority: "priority", concern: "concern", assetId: "host", algorithm: "algorithm", q: "search" };
            const value = filters[field];
            // Each filter by its name, never by an ID or a code.
            const named = {
              state: stateChoices[value] ?? value,
              priority: priorityLabel(value),
              concern: concernLabel(value),
              assetId: hostName(value),
              algorithm: algorithmName(value),
              q: value,
            }[field];
            return (
              <button
                type="button"
                key={field}
                onClick={() => {
                  if (field === "q") setTyped("");
                  change({ [field]: defaults[field] });
                }}
              >
                Reset {labels[field]} · {named || "Everything"}
              </button>
            );
          })}
          <small>Bookmark this page to reopen these filters. The address includes your search terms.</small>
        </div>
      )}
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          narrowed ? (
            <p className="empty muted">No findings match these filters.</p>
          ) : (
            <NextStep message="No findings yet. They appear after a collector's first scan." href="#/home" action="See what is left to set up" />
          )
        ) : (
          <>
            <table className="stack">
              <thead>
                <tr>
                  <th scope="col">Rating</th>
                  <th scope="col">Priority</th>
                  <th scope="col">Host</th>
                  <th scope="col">What was found</th>
                  <th scope="col">Details</th>
                  <th scope="col">Concerns</th>
                  <th scope="col">State</th>
                  <th scope="col">Last seen</th>
                  <th scope="col">
                    <span className="visually-hidden">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((f) => (
                  <tr key={`${f.assetId}/${f.scopeId}/${f.fingerprint}`}>
                    <td data-label="Rating">
                      {f.assessment ? <RatingCell assessment={f.assessment} /> : <span className="muted">Not rated yet</span>}
                    </td>
                    <td data-label="Priority">
                      <PriorityBadge finding={f} />
                    </td>
                    <td data-label="Host">{f.assetName}</td>
                    <td data-label="What was found">
                      {kindLabel(f.artifactKind)}
                      {f.identity && <> · {f.identity}</>}
                    </td>
                    <td data-label="Details">{f.evidence ? summarize(f.evidence) : <span className="muted">no longer kept</span>}</td>
                    <td data-label="Concerns">
                      <Concerns concerns={f.concerns} ranked={f.assessment !== null} />
                    </td>
                    <td data-label="State">
                      <span className={`state state-${f.state}`}>{stateLabel(f.state)}</span>
                    </td>
                    <td data-label="Last seen">
                      <Ago value={f.lastSeen} />
                    </td>
                    <td>
                      <button type="button" onClick={() => setOpen(f)} aria-label={`Details: ${kindLabel(f.artifactKind)} on ${f.assetName}`}>
                        Details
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
      {open && <FindingDetails finding={open} onClose={() => setOpen(null)} />}
    </section>
  );
}

function Summary({ summary, filters, change }: { summary: FindingSummary; filters: FindingFilters; change: (f: Partial<FindingFilters>) => void }) {
  const card = (label: string, count: number, next: Partial<FindingFilters>, help?: string) => {
    const pressed = Object.entries(next).every(([k, v]) => filters[k as keyof FindingFilters] === v);
    return (
      <button type="button" className="card" aria-pressed={pressed} title={help} onClick={() => change(next)}>
        <strong>{count.toLocaleString()}</strong>
        <span>{label}</span>
      </button>
    );
  };
  const byPriority = new Map(summary.byPriority.map((c) => [c.key, c.count]));
  return (
    <>
      <div className="cards priorities" role="group" aria-label="Current findings by priority">
        {priorityOrder.map((p) => (
          <Fragment key={p}>{card(priorityLabel(p), byPriority.get(p) ?? 0, { state: "current", priority: p }, priorityHelp[p])}</Fragment>
        ))}
        {/* Shown only while the worker catches up, so it never looks like a risk level. */}
        {(byPriority.get(pending) ?? 0) > 0 &&
          card(priorityLabel(pending), byPriority.get(pending) ?? 0, { state: "current", priority: pending }, priorityHelp[pending])}
      </div>
      <div className="cards">
        {card("Current findings", summary.total, { state: "current", concern: "", priority: "" })}
        {card("Weak keys", summary.weakKeys, { state: "current", concern: "weak_key" }, concernHelp.weak_key)}
        {card("Legacy algorithms", summary.legacyAlgorithms, { state: "current", concern: "legacy_algorithm" }, concernHelp.legacy_algorithm)}
        {card("New", summary.new, { state: "new", concern: "" })}
        {card("Not seen recently", summary.stale, { state: "stale", concern: "" })}
      </div>
      {(summary.byAlgorithm.length > 0 || summary.byAsset.length > 0) && (
        <div className="breakdowns">
          {summary.byAlgorithm.length > 0 && (
            <div>
              <span className="muted">By algorithm</span>
              <ul>
                {summary.byAlgorithm.map((a) => (
                  <li key={a.key}>
                    <button type="button" aria-pressed={filters.algorithm.toUpperCase() === a.key} onClick={() => change({ algorithm: a.key })}>
                      {a.name || a.key} · {a.count.toLocaleString()}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {summary.byAsset.length > 0 && (
            <div>
              <span className="muted">By host</span>
              <ul>
                {summary.byAsset.map((a) => (
                  <li key={a.key}>
                    <button type="button" aria-pressed={filters.assetId === a.key} onClick={() => change({ assetId: a.key })}>
                      {a.name || a.key} · {a.count.toLocaleString()}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </>
  );
}

// Concerns come from a finding's assessment: before the worker ranks it
// they are not known, which is not the same as none.
function Concerns({ concerns, ranked }: { concerns: string[]; ranked: boolean }) {
  if (concerns.length === 0 && !ranked)
    return (
      <span className="muted" title={concernHelp[pending]}>
        not known yet
      </span>
    );
  if (concerns.length === 0) return <span className="muted">none</span>;
  return (
    <span>
      {concerns.map((c) => (
        <span key={c} className={`concern concern-${c}`} title={concernHelp[c]}>
          {concernLabel(c)}
        </span>
      ))}
    </span>
  );
}

// PriorityBadge shows a finding's priority, marking one that rests on an
// assumption or waits to be ranked again.
export function PriorityBadge({ finding: f }: { finding: Finding }) {
  const a = f.assessment;
  if (!a)
    return (
      <span className="priority priority-pending" title={priorityHelp[pending]}>
        {priorityLabel(pending)}
      </span>
    );
  return (
    <span className="priority-cell">
      <span className={`priority priority-${a.priority}`} title={priorityHelpFor(a)}>
        {priorityLabel(a.priority)}
      </span>
      {a.assumed && (
        <span className="assumed" title={`Rests on a default for ${a.assumedFacts.map(factLabel).join(", ")}.`}>
          assumed
        </span>
      )}
      {f.rankingPending && (
        <span className="muted" title="New facts are waiting to be ranked; this is the previous ranking.">
          updating
        </span>
      )}
    </span>
  );
}

// PriorityDetails explains an assessment: why, what to move to, by when,
// and what it assumed. It says which rules decided, so a reader can check.
function PriorityDetails({ finding: f, assessment: a }: { finding: Finding; assessment: Assessment }) {
  // The same advice for two uses is said once.
  const advice = [...new Set(relevantRecommendations(a).map(recommendationText))];
  const assumedHost = a.assumedFacts.filter((x) => hostFacts.has(x));
  return (
    <>
      <p className="priority-line">
        <PriorityBadge finding={f} />{" "}
        <span className="muted">{priorityReason(a, a.headlineAuthority ? authorityName(a.headlineAuthority) : "")}</span>
      </p>
      <dl>
        <dt>Evidence type</dt>
        <dd>{f.evidenceType.replaceAll("_", " ")}</dd>
        <dt>Quantum computer</dt>
        <dd>{a.exposure === "resistant" ? `${exposureLabel(a.exposure)}, as of rules ${a.rulesetVersion}` : exposureLabel(a.exposure)}</dd>
        <dt>Today</dt>
        <dd>{classicalLabel(a.classical)}</dd>
        {a.purposes.length > 0 && (
          <>
            <dt>Used for</dt>
            <dd>{a.purposes.map(purposeLabel).join(", ")}</dd>
          </>
        )}
        {a.keyBits !== undefined && (
          <>
            <dt>Key size assessed</dt>
            <dd>{keySizeText(a.keyBits, a.keyBitsFromName)}</dd>
          </>
        )}
      </dl>
      {f.artifactKind === "source" && <p>Source evidence does not confirm runtime use.</p>}
      <h4>Why this priority</h4>
      <p>The priority comes from the headline rating plus the host details.</p>
      {a.reasonCodes.length > 0 && (
        <ul className="reasons">
          {a.reasonCodes.map((r) => (
            <li key={r}>{reasonText(r)}</li>
          ))}
        </ul>
      )}
      {a.exposure === "vulnerable" && advice.length === 0 && <p>No specific replacement is available. Verify the algorithm and its purpose.</p>}
      {advice.length > 0 && (
        <>
          <h4>What to move to</h4>
          <ul className="reasons">
            {advice.map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        </>
      )}
      {a.deadlines.length > 0 && (
        <>
          <h4>Deadlines</h4>
          <ul className="reasons">
            {a.deadlines.map((d) => (
              <li key={`${d.code}/${d.purpose ?? ""}`}>{deadlineText(d.code, d.purpose, d.date)}</li>
            ))}
          </ul>
          <p className="muted">Deadlines are shown for planning. They never change the priority.</p>
        </>
      )}
      {a.assumed && (
        <>
          <h4>Assumed</h4>
          <p>
            Nobody has said {a.assumedFacts.map(factLabel).join(", or ")}, so the priority uses a default.
            {assumedHost.length > 0 && <> An operator can describe this host in Fleet to replace it.</>}
          </p>
        </>
      )}
      {a.missingFacts.length > 0 && (
        <>
          <h4>Would help to know</h4>
          <ul className="reasons">
            {a.missingFacts.map((m) => (
              <li key={m}>{factLabel(m)}</li>
            ))}
          </ul>
        </>
      )}
      {a.citations.length > 0 && (
        <>
          <h4>Sources</h4>
          <ul className="reasons">
            {a.citations.map((c) => (
              <li key={c}>
                <a href={c} target="_blank" rel="noopener noreferrer">
                  {c}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}
      <p className="muted">
        Ranked by rule {a.ruleId} in rules {a.rulesetVersion}, policy {a.policyVersion}
        {a.contextRevision > 0 ? `, host description revision ${a.contextRevision}` : ", host not described"}.
      </p>
    </>
  );
}

function FindingDetails({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const e = f.evidence;
  const row = (label: string, value: ReactNode) =>
    value === null || value === undefined || value === "" ? null : (
      <Fragment key={label}>
        <dt>{label}</dt>
        <dd>{value}</dd>
      </Fragment>
    );
  return (
    <Drawer title={`${kindLabel(f.artifactKind)} on ${f.assetName}`} onClose={onClose}>
      {f.assessment && (
        <>
          <h3>Why this rating</h3>
          <RatingDetails finding={f} assessment={f.assessment} />
        </>
      )}
      <h3>Priority</h3>
      {f.assessment ? <PriorityDetails finding={f} assessment={f.assessment} /> : <p className="muted">{priorityHelp[pending]}</p>}
      <h3>Finding</h3>
      <dl>
        {row("Host", f.assetName)}
        {row("What", kindLabel(f.artifactKind) + (f.identity ? ` · ${f.identity}` : ""))}
        {row("State", stateLabel(f.state))}
        {row("Concerns", <Concerns concerns={f.concerns} ranked={f.assessment !== null} />)}
        {f.concerns.map((c) => row(concernLabel(c), concernHelp[c]))}
        {row("First found", <Time value={f.firstSeen} />)}
        {row("Last seen", <Time value={f.lastSeen} />)}
        {row("Found by", `${detectorLabel(f.detector)} (${f.detector}${e ? ` version ${e.detectorVersion}` : ""})`)}
      </dl>
      <h3>Latest evidence</h3>
      {e ? (
        <dl>
          {row("Algorithm", e.algorithm)}
          {row("Key size", e.keyBits !== null ? `${e.keyBits} bits` : null)}
          {row("Curve", e.curve)}
          {row("Purpose", e.purpose)}
          {row("Library", e.library !== null ? (e.libraryVersion !== null ? `${e.library} ${e.libraryVersion}` : e.library) : null)}
          {row("Line", e.line)}
          {row("Confidence", e.confidence)}
          {row("Seen in", e.source === "git" ? "a Git repository" : e.source === "host" ? "a host's files" : e.source)}
          {row("Observed", <Time value={e.observedAt} />)}
        </dl>
      ) : (
        <p className="muted">Retention has removed this finding's evidence. It comes back with the next scan that sees it.</p>
      )}
      <h3>Identifiers</h3>
      <dl>
        {row(
          "Fingerprint",
          <>
            <code className="id">{f.fingerprint}</code> <CopyButton text={f.fingerprint} label="Copy fingerprint" />
          </>,
        )}
        {row("Scope", <code className="id">{f.scopeId}</code>)}
        {row("Host ID", <code className="id">{f.assetId}</code>)}
        {row("Observation", f.observationId && <code className="id">{f.observationId}</code>)}
      </dl>
    </Drawer>
  );
}

// summarize sums up what the finding's latest observation saw, leaving out
// whatever the detector did not report.
export function summarize(e: FindingEvidence): string {
  const parts = [
    e.algorithm,
    e.keyBits !== null ? `${e.keyBits}-bit` : null,
    e.curve,
    e.purpose,
    e.library !== null ? (e.libraryVersion !== null ? `${e.library} ${e.libraryVersion}` : e.library) : null,
    `${e.confidence} confidence`,
    e.line !== null ? `line ${e.line}` : null,
  ];
  return parts.filter((p) => p !== null && p !== "").join(" · ");
}
