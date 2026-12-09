import { useState, type FormEvent } from "react";
import { api, isUUID, type ScanStatus } from "../api";
import { Status, Time } from "../Status";
import { useLoad } from "../useLoad";

function ScanDetail({ id }: { id: string }) {
  const [load, retry] = useLoad<ScanStatus>(() => api.scan(id), `scan:${id}`);
  return (
    <>
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <>
          <dl>
            <dt>Scan</dt>
            <dd>
              <code>{load.value.id}</code>
            </dd>
            <dt>Asset</dt>
            <dd>
              <code>{load.value.assetId}</code>
            </dd>
            <dt>State</dt>
            <dd>{load.value.state}</dd>
            <dt>Outcome</dt>
            <dd>{load.value.outcome ?? <span className="muted">not finished</span>}</dd>
            <dt>Projection</dt>
            <dd>
              {load.value.projection ?? <span className="muted">none</span>}
              {load.value.projectedAt && (
                <>
                  {" "}
                  at <Time value={load.value.projectedAt} />
                </>
              )}
            </dd>
          </dl>
          {load.value.coverage && load.value.coverage.length > 0 && (
            <table>
              <caption>Coverage by detector</caption>
              <thead>
                <tr>
                  <th scope="col">Detector</th>
                  <th scope="col" className="num">
                    Eligible
                  </th>
                  <th scope="col" className="num">
                    Visited
                  </th>
                  <th scope="col" className="num">
                    Skipped
                  </th>
                  <th scope="col" className="num">
                    Inaccessible
                  </th>
                  <th scope="col" className="num">
                    Unsupported
                  </th>
                  <th scope="col" className="num">
                    Over budget
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.value.coverage.map((u) => (
                  <tr key={u.detector}>
                    <th scope="row">
                      {u.detector}@{u.detectorVersion}
                    </th>
                    <td className="num">{u.eligible ?? <span className="muted">unknown</span>}</td>
                    <td className="num">{u.visited}</td>
                    <td className="num">{u.skipped}</td>
                    <td className="num">{u.inaccessible}</td>
                    <td className="num">{u.unsupported}</td>
                    <td className="num">{u.budgetExceeded}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </>
  );
}

export function ScanView({ scanId }: { scanId: string }) {
  const [input, setInput] = useState(scanId);
  const [invalid, setInvalid] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const id = input.trim().toLowerCase();
    if (!isUUID(id)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    window.location.hash = `#/scan/${encodeURIComponent(id)}`;
  };
  return (
    <section aria-labelledby="scan-title">
      <h1 id="scan-title">Scan status</h1>
      <form onSubmit={submit} className="inline">
        <label htmlFor="scan-id">Scan ID</label>
        <input
          id="scan-id"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="00000000-0000-4000-8000-000000000000"
          aria-invalid={invalid}
          aria-describedby={invalid ? "scan-id-error" : undefined}
          autoComplete="off"
          spellCheck={false}
        />
        <button type="submit">Look up</button>
      </form>
      {invalid && (
        <p id="scan-id-error" className="error">
          A scan ID is a UUID such as 3f2b6c1e-8a4d-4e2f-9b1a-0c5d7e9f1a2b.
        </p>
      )}
      {isUUID(scanId) && <ScanDetail key={scanId} id={scanId} />}
    </section>
  );
}
