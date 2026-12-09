import { api } from "../api";
import { Id, Status, Time } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";

export function FindingsView() {
  const pager = usePager();
  const [load, retry] = useLoad(() => api.findings(pager.cursor), `findings:${pager.cursor ?? ""}`);
  return (
    <section aria-labelledby="findings-title">
      <h1 id="findings-title">Findings</h1>
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          <p className="muted">No findings yet.</p>
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th scope="col">Asset</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Finding</th>
                  <th scope="col">State</th>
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
                      <Id value={f.fingerprint} />
                    </td>
                    <td>
                      <span className={`state state-${f.state}`}>{f.state.replace("_", " ")}</span>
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
