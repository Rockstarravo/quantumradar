import { api, type FindingEvidence } from "../api";
import { Id, Status, Time } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";
import { NextStep } from "./HomeView";

export function FindingsView() {
  const pager = usePager();
  const [load, retry] = useLoad(() => api.findings(pager.cursor), `findings:${pager.cursor ?? ""}`);
  return (
    <section aria-labelledby="findings-title">
      <h1 id="findings-title">Findings</h1>
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          <NextStep message="No findings yet. They appear after a collector's first scan." href="#/home" action="See what is left to set up" />
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th scope="col">Asset</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Finding</th>
                  <th scope="col">Evidence</th>
                  <th scope="col">State</th>
                  <th scope="col">First seen</th>
                  <th scope="col">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((f) => (
                  <tr key={`${f.assetId}/${f.scopeId}/${f.fingerprint}`}>
                    <td>
                      <Id value={f.assetId} />
                    </td>
                    <td>
                      <Id value={f.scopeId} />
                    </td>
                    <td>
                      {f.artifactKind} · {f.detector}
                      {f.identity && <> · {f.identity}</>} <Id value={f.fingerprint} />
                    </td>
                    <td>{f.evidence ? summarize(f.evidence) : <span className="muted">no longer kept</span>}</td>
                    <td>
                      <span className={`state state-${f.state}`}>{f.state.replace("_", " ")}</span>
                    </td>
                    <td>
                      <Time value={f.firstSeen} />
                    </td>
                    <td>
                      <Time value={f.lastSeen} />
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
    </section>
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
