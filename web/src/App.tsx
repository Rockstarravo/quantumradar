import { useEffect, useState } from "react";
import { ApiError, api, logout, roleRank, type Session } from "./api";
import { Status } from "./Status";
import { useLoad } from "./useLoad";
import { ToastProvider } from "./Toast";
import { CoverageView } from "./views/CoverageView";
import { FindingsView } from "./views/FindingsView";
import { ScanView } from "./views/ScanView";
import { CollectorsView } from "./views/CollectorsView";
import { FleetView } from "./views/FleetView";
import { HomeView } from "./views/HomeView";
import { HealthView } from "./views/HealthView";
import { SignInLink, takePlace } from "./signin";

interface Route {
  path: string;
  label: string;
  minRole: keyof typeof roleRank;
}

const routes: Route[] = [
  { path: "home", label: "Home", minRole: "viewer" },
  { path: "coverage", label: "Coverage", minRole: "viewer" },
  { path: "findings", label: "Findings", minRole: "viewer" },
  { path: "scan", label: "Scans", minRole: "viewer" },
  { path: "fleet", label: "Fleet", minRole: "operator" },
  { path: "collectors", label: "Collectors", minRole: "operator" },
  { path: "health", label: "System health", minRole: "administrator" },
];

// The route lives in the fragment, so the server only ever serves the page
// itself and the console needs no server-side routes. A view's own state,
// such as the findings filters, follows a "?" in the fragment.
function currentRoute(): { path: string; arg: string; query: string } {
  const [route = "", query = ""] = window.location.hash.replace(/^#\/?/, "").split("?", 2);
  const [path = "", arg = ""] = route.split("/");
  let decoded = "";
  try {
    decoded = decodeURIComponent(arg);
  } catch {
    decoded = "";
  }
  return { path, arg: decoded, query };
}

function useHashRoute() {
  // Back from signing in, start where the user was, before anything
  // renders or loads. A link opened to a particular page wins.
  const [route, setRoute] = useState(() => {
    const back = takePlace();
    if (back && window.location.hash === "") window.history.replaceState(window.history.state, "", back);
    return currentRoute();
  });
  useEffect(() => {
    const onChange = () => setRoute(currentRoute());
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}

function SignIn() {
  return (
    <main className="signin">
      <h1>QuantumRadar</h1>
      <p>Sign in with your organization's account to see the inventory.</p>
      <SignInLink className="button" label="Sign in" />
    </main>
  );
}

export function App() {
  const [session, retry] = useLoad(api.session, "session");
  const route = useHashRoute();
  const [signOutError, setSignOutError] = useState("");

  if (session.state === "error" && session.error instanceof ApiError && session.error.status === 401) {
    return <SignIn />;
  }
  if (session.state !== "ok") {
    return (
      <main>
        <Status load={session} retry={retry} />
      </main>
    );
  }
  const me: Session = session.value;
  const allowed = routes.filter((r) => roleRank[me.role] >= roleRank[r.minRole]);
  const active = allowed.find((r) => r.path === route.path) ?? allowed[0];

  const signOut = async () => {
    try {
      await logout();
      window.location.assign("/");
    } catch {
      setSignOutError("Signing out failed; close the browser to end the session.");
    }
  };

  return (
    <>
      <header>
        <strong>QuantumRadar</strong>
        <nav aria-label="Sections">
          {allowed.map((r) => (
            <a key={r.path} href={`#/${r.path}`} aria-current={r === active ? "page" : undefined}>
              {r.label}
            </a>
          ))}
        </nav>
        <span className="who">
          {me.name || me.subject} · {me.role}
        </span>
        <button type="button" onClick={signOut}>
          Sign out
        </button>
      </header>
      {signOutError && (
        <p className="error" role="alert">
          {signOutError}
        </p>
      )}
      <ToastProvider>
        <main>
          {active?.path === "home" && <HomeView role={me.role} />}
          {active?.path === "coverage" && <CoverageView />}
          {active?.path === "findings" && <FindingsView query={route.query} />}
          {active?.path === "scan" && <ScanView scanId={route.arg} query={route.query} role={me.role} />}
          {active?.path === "fleet" && <FleetView add={route.path === "fleet" && route.arg === "add"} />}
          {active?.path === "collectors" && <CollectorsView query={route.query} />}
          {active?.path === "health" && <HealthView />}
        </main>
      </ToastProvider>
    </>
  );
}
