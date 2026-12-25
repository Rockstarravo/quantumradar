import { useEffect, useState } from "react";
import { ApiError, api, logout, roleRank, type Session } from "./api";
import { Status } from "./Status";
import { useLoad } from "./useLoad";
import { roleLabel, routeText, ui } from "./labels";
import { AppShell, Banner, ToastProvider, UserMenu, type IconName } from "./ui";
import { CoverageView } from "./views/CoverageView";
import { FindingsView } from "./views/FindingsView";
import { ScanView } from "./views/ScanView";
import { CollectorsView } from "./views/CollectorsView";
import { FleetView } from "./views/FleetView";
import { HomeView } from "./views/HomeView";
import { HealthView } from "./views/HealthView";
import { LicencesView } from "./views/LicencesView";
import { SignInButton, takePlace } from "./signin";

interface Route {
  path: string;
  label: string;
  minRole: keyof typeof roleRank;
  // Where the side menu lists it, and with which icon. A page reached from
  // elsewhere has neither.
  menu?: { group: string; icon: IconName };
}

const { pages, groups } = routeText;

const routes: Route[] = [
  { path: "home", label: pages.home, minRole: "viewer", menu: { group: groups.overview, icon: "house" } },
  { path: "coverage", label: pages.coverage, minRole: "viewer", menu: { group: groups.overview, icon: "gauge" } },
  { path: "findings", label: pages.findings, minRole: "viewer", menu: { group: groups.risk, icon: "shield-alert" } },
  { path: "fleet", label: pages.fleet, minRole: "operator", menu: { group: groups.inventory, icon: "server" } },
  { path: "collectors", label: pages.collectors, minRole: "operator", menu: { group: groups.inventory, icon: "activity" } },
  { path: "scan", label: pages.scan, minRole: "viewer", menu: { group: groups.inventory, icon: "scan-search" } },
  { path: "health", label: pages.health, minRole: "administrator", menu: { group: groups.administration, icon: "circle-check" } },
  { path: "licences", label: ui.licences, minRole: "viewer" },
];

// menuFor groups the pages a role may open, leaving out empty groups.
function menuFor(allowed: Route[], active: Route | undefined) {
  return Object.values(groups).flatMap((title) => {
    const links = allowed.flatMap((r) =>
      r.menu?.group === title ? [{ href: `#/${r.path}`, label: r.label, icon: r.menu.icon, current: r === active }] : [],
    );
    return links.length > 0 ? [{ title, links }] : [];
  });
}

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
      <h1>{ui.product}</h1>
      <p>{routeText.signInHelp}</p>
      <SignInButton label={routeText.signIn} />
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
      setSignOutError(routeText.signOutFailed);
    }
  };

  return (
    <ToastProvider>
      <AppShell
        groups={menuFor(allowed, active)}
        user={<UserMenu person={me.name || me.subject} roleName={roleLabel(me.role)} licencesHref="#/licences" onSignOut={() => void signOut()} />}
      >
        {signOutError && <Banner tone="error">{signOutError}</Banner>}
        {active?.path === "home" && <HomeView role={me.role} />}
        {active?.path === "coverage" && <CoverageView />}
        {active?.path === "findings" && <FindingsView query={route.query} />}
        {active?.path === "scan" && <ScanView scanId={route.arg} query={route.query} role={me.role} />}
        {active?.path === "fleet" && <FleetView add={route.path === "fleet" && route.arg === "add"} />}
        {active?.path === "collectors" && <CollectorsView query={route.query} />}
        {active?.path === "health" && <HealthView />}
        {active?.path === "licences" && <LicencesView />}
      </AppShell>
    </ToastProvider>
  );
}
