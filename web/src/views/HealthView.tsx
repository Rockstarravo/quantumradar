import { api, type HealthStatus } from "../api";
import { Ago, Status } from "../Status";
import { useLoad } from "../useLoad";

const statusText: Record<HealthStatus, string> = { ok: "OK", warn: "Needs attention", fail: "Failing" };

// A link from the server is used only when it is a console route with a
// simple query, so a check can never point the page anywhere else.
const routePattern = /^[a-z]+(\?[A-Za-z0-9_=,&-]*)?$/;

export function checkLink(link: string | undefined): { href: string; text: string } | null {
  if (!link || !routePattern.test(link)) return null;
  const page = link.split("?")[0] ?? "";
  return { href: `#/${link}`, text: `Open ${page.charAt(0).toUpperCase()}${page.slice(1)}` };
}

const summary: Record<HealthStatus, string> = {
  ok: "Everything the server checks is healthy.",
  warn: "The server is running; some things need attention soon.",
  fail: "Something is failing; fix it to keep scans and sign-in working.",
};

// HealthView shows the server's own checks, the ones `quantumradar doctor`
// prints: its certificates, the database, the worker and the collectors.
export function HealthView() {
  const [load, retry] = useLoad(api.health, "health");
  return (
    <section aria-labelledby="health-title">
      <h1 id="health-title">System health</h1>
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <>
          <p className={`health-summary health-${load.value.status}`}>
            <strong>{statusText[load.value.status] ?? load.value.status}.</strong> {summary[load.value.status]} Checked{" "}
            <Ago value={load.value.asOf} />.{" "}
            <button type="button" onClick={retry}>
              Check again
            </button>
          </p>
          <table className="stack">
            <thead>
              <tr>
                <th scope="col">Area</th>
                <th scope="col">Status</th>
                <th scope="col">What it says</th>
              </tr>
            </thead>
            <tbody>
              {load.value.checks.map((c) => (
                <tr key={`${c.area}: ${c.message}`}>
                  <th scope="row">{c.area.charAt(0).toUpperCase() + c.area.slice(1)}</th>
                  <td data-label="Status">
                    <span className={`state health-${c.status}`}>{statusText[c.status] ?? c.status}</span>
                  </td>
                  <td data-label="What it says">
                    <span>{c.message}</span>
                    {checkLink(c.link) && (
                      <>
                        {" "}
                        <a href={checkLink(c.link)?.href}>{checkLink(c.link)?.text}</a>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">
            For the full check, including Keycloak and the configuration files, run <code>quantumradar doctor</code> beside the server.
          </p>
        </>
      )}
    </section>
  );
}
