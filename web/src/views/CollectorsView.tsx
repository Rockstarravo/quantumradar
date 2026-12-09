import { api } from "../api";
import { Id, Status, Time } from "../Status";
import { useLoad } from "../useLoad";
import { usePager } from "../usePager";

export function CollectorsView() {
  const pager = usePager();
  const [load, retry] = useLoad(() => api.collectors(pager.cursor), `collectors:${pager.cursor ?? ""}`);
  return (
    <section aria-labelledby="collectors-title">
      <h1 id="collectors-title">Collectors</h1>
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.items.length === 0 && pager.page === 1 ? (
          <p className="muted">No collectors are enrolled.</p>
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th scope="col">Collector</th>
                  <th scope="col">Status</th>
                  <th scope="col">Version</th>
                  <th scope="col">Last heartbeat</th>
                  <th scope="col">Last scan</th>
                  <th scope="col">Detectors</th>
                </tr>
              </thead>
              <tbody>
                {load.value.items.map((c) => (
                  <tr key={c.id}>
                    <td>
                      <Id value={c.id} />
                    </td>
                    <td>
                      <span className={`state state-${c.status}`}>{c.status}</span>
                    </td>
                    <td>{c.version || <span className="muted">unknown</span>}</td>
                    <td>
                      <Time value={c.heartbeat} />
                    </td>
                    <td>{c.lastScanId ? <a href={`#/scan/${encodeURIComponent(c.lastScanId)}`}>{c.lastScanId.slice(0, 8)}…</a> : <span className="muted">none</span>}</td>
                    <td>{c.capabilities.length ? c.capabilities.join(", ") : <span className="muted">none reported</span>}</td>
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
