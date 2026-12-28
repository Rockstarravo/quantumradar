import { api } from "../api";
import { Ago, Status } from "../Status";
import { useLoad } from "../useLoad";
import { NextStep } from "./shared";

// Each scope is counted once, by the most recent terminal scan of its
// current revision; percentages use the expected scopes as denominator.
const rows: { key: "complete" | "partial" | "failed" | "stale" | "unknown"; label: string; help: string }[] = [
  { key: "complete", label: "Complete", help: "last scan covered the whole scope" },
  { key: "partial", label: "Partial", help: "last scan missed part of the scope" },
  { key: "failed", label: "Failed", help: "last scan failed" },
  { key: "stale", label: "Stale", help: "last result is older than the scope's freshness window" },
  { key: "unknown", label: "Unknown", help: "no finished scan of the current revision" },
];

function percent(part: number, whole: number): string {
  return whole > 0 ? `${Math.round((part / whole) * 1000) / 10}%` : "—";
}

export function CoverageView() {
  const [load, retry] = useLoad(api.coverage, "coverage");
  return (
    <section aria-labelledby="coverage-title">
      <h1 id="coverage-title">Coverage</h1>
      <Status load={load} retry={retry} />
      {load.state === "ok" && load.value.expected === 0 && (
        <NextStep title="Nothing is set up to scan yet, so there is no coverage to show." href="#/home" action="Get started">
          {null}
        </NextStep>
      )}
      {load.state === "ok" && load.value.expected > 0 && (
        <>
          <p>
            <strong>{load.value.registered}</strong> of <strong>{load.value.expected}</strong> expected scopes are registered. Counted{" "}
            <Ago value={load.value.asOf} />.
          </p>
          <p className="muted">Coverage counts scopes that were scanned. It is not a measure of how much cryptography was found.</p>
          <table className="stack">
            <thead>
              <tr>
                <th scope="col">Scopes</th>
                <th scope="col" className="num">
                  Count
                </th>
                <th scope="col" className="num">
                  Of expected
                </th>
                <th scope="col">Meaning</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key}>
                  <th scope="row">{r.label}</th>
                  <td data-label="Count" className="num">
                    {load.value[r.key]}
                  </td>
                  <td data-label="Of expected" className="num">
                    {percent(load.value[r.key], load.value.expected)}
                  </td>
                  <td data-label="Meaning" className="muted">
                    <span>{r.help}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {load.value.projectionFailed > 0 && (
            <p className="error" role="alert">
              The findings could not be updated from {load.value.projectionFailed} finished {load.value.projectionFailed === 1 ? "scan" : "scans"}. In{" "}
              <a href="#/scan">Scans</a>, they are marked "Findings not updated"; an operator can update the findings again from each one.
            </p>
          )}
        </>
      )}
    </section>
  );
}
