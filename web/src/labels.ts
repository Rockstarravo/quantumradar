// Plain words for the server's codes. Unknown codes are shown as they are,
// so a newer server never makes the console hide anything.

import { detectorLabel as hostDetectorLabel, hostDetectors } from "./hostScope";

const kinds: Record<string, string> = {
  certificate: "Certificate",
  public_key: "Public key",
  package: "Installed package",
  library: "Program using a crypto library",
  config: "Configuration setting",
  source: "Source code",
  manifest: "Dependency manifest",
};

export function kindLabel(kind: string): string {
  return kinds[kind] ?? kind;
}

const sourceDetectors: Record<string, string> = {
  "go-stdlib": "Go crypto calls",
  "java-api": "Java crypto calls",
  "python-api": "Python crypto calls",
  "dependency-manifest": "Crypto dependencies",
  "source-config": "Crypto settings in code",
  "proc-maps": "Running programs",
};

export function detectorLabel(detector: string): string {
  if (hostDetectors.some((d) => d.id === detector)) return hostDetectorLabel(detector);
  return sourceDetectors[detector] ?? detector;
}

const states: Record<string, string> = {
  new: "New",
  changed: "Changed",
  present: "Present",
  stale: "Not seen recently",
  confirmed_removed: "Removed",
};

export function stateLabel(state: string): string {
  return states[state] ?? state;
}

const concerns: Record<string, string> = {
  weak_key: "Weak key",
  legacy_algorithm: "Legacy algorithm",
};

export function concernLabel(concern: string): string {
  return concerns[concern] ?? concern;
}

// What each concern means, for tooltips and the details drawer.
// Both come from the finding's rating, so they agree with it.
export const concernHelp: Record<string, string> = {
  weak_key: "The rules rate its key too short today: an RSA, DSA or Diffie-Hellman key under 2048 bits, or an elliptic-curve key under 224 bits.",
  legacy_algorithm: "A source deprecates, disallows or rates broken this algorithm or protocol version today, for a reason other than its key size.",
  pending: "Not known until the worker ranks it.",
};

// Collector states, worst first, as the server's rule orders them. The
// tone is for the chip; the word always says it, never the colour alone.
const collectorStates: Record<string, { label: string; tone: "ok" | "warn" | "bad" | "muted" }> = {
  refused: { label: "Refused", tone: "bad" },
  dropping: { label: "Scans dropped", tone: "bad" },
  offline: { label: "Offline", tone: "bad" },
  late: { label: "Late", tone: "warn" },
  behind: { label: "Behind", tone: "warn" },
  never_connected: { label: "Never connected", tone: "muted" },
  healthy: { label: "Healthy", tone: "ok" },
};

export const collectorStateCodes = Object.keys(collectorStates);

export function collectorStateLabel(state: string): string {
  return collectorStates[state]?.label ?? state;
}

export function collectorStateTone(state: string): "ok" | "warn" | "bad" | "muted" {
  return collectorStates[state]?.tone ?? "muted";
}

// Why a host removed a scan unsent.
const dropReasons: Record<string, string> = {
  expired: "too old to send (scans wait at most 7 days)",
  damaged: "damaged on the host's disk",
  refused: "refused by the server",
};

export function dropReasonLabel(reason: string): string {
  return dropReasons[reason] ?? reason;
}

// What went wrong the last time a collector ran, as it reported it.
const collectorErrors: Record<string, string> = {
  rejected: "the server refused this collector",
  server_untrusted: "the server's certificate did not match the CA the host trusts",
  server_refused: "the server refused a scan",
  unavailable: "the server could not be reached",
  stopped: "the run was stopped before it finished",
  spool_full: "the host's space for waiting scans was full",
  failed: "a run failed",
};

export function collectorErrorLabel(code: string): string {
  return collectorErrors[code] ?? code;
}

// Commands a next step offers, run on the host as root. The check runs
// from the folder the install command downloaded the installer to.
export const collectorCommands = {
  check: "sudo sh collector-install.sh --check",
  status: "systemctl status quantumradar-collector",
  scanNow: "sudo systemctl start quantumradar-collector.service",
  start: "sudo systemctl enable --now quantumradar-collector.timer",
};

// A next step: a command to copy, a link, or reactivating the collector.
export type CollectorStep =
  | { kind: "command"; text: string; command: string }
  | { kind: "link"; text: string; href: string; action: string }
  | { kind: "reactivate"; text: string };

// CollectorFacts is what the advice reads from a collector.
export interface CollectorFacts {
  state: string;
  status: string;
  heartbeat: string | null;
  scansWaiting: number | null;
  oldestWaitingAt: string | null;
  lastError: string | null;
  scansDropped: { dropped: number; expired: number; damaged: number; refused: number };
  // The host's scans page, when the collector is assigned to one.
  hostHref: string | null;
}

export interface CollectorAdvice {
  // The problem in one plain sentence.
  problem: string;
  // What QuantumRadar is already doing about it.
  doing: string;
  steps: CollectorStep[];
}

const dayMs = 24 * 60 * 60 * 1000;

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

// droppedReasons says why scans were dropped: "2 too old to send …, 1
// refused by the server".
export function droppedReasons(d: CollectorFacts["scansDropped"]): string {
  const parts = (["expired", "damaged", "refused"] as const).filter((r) => d[r] > 0).map((r) => `${d[r]} ${dropReasonLabel(r)}`);
  const unsaid = d.dropped - d.expired - d.damaged - d.refused;
  if (unsaid > 0) parts.push(`${unsaid} for reasons the host did not keep`);
  return parts.join(", ");
}

// collectorAdvice says what is wrong with a collector, what is already
// happening about it and what to do next. ago turns a time into words
// such as "3 hours ago".
export function collectorAdvice(c: CollectorFacts, now: number, ago: (t: string) => string): CollectorAdvice {
  const check: CollectorStep = { kind: "command", text: "Check the collector on the host:", command: collectorCommands.check };
  switch (c.state) {
    case "refused":
      if (c.status === "suspended")
        return {
          problem: "This collector is suspended, so the server refuses its scans.",
          doing: "Its scans wait on the host until it is reactivated, for at most 7 days.",
          steps: [{ kind: "reactivate", text: "Let it send scans again:" }],
        };
      return {
        problem:
          c.status === "revoked"
            ? "This collector is revoked and can never send scans again."
            : "The server refused this collector's certificate the last time it reported.",
        doing: "Nothing: it stops sending until the host is enrolled again.",
        steps: [{ kind: "link", text: "Enroll the host again with a new collector:", href: "#/fleet/add", action: "Add a host" }],
      };
    case "dropping": {
      const n = c.scansDropped.dropped;
      const steps: CollectorStep[] = [check, { kind: "command", text: "Then scan again now:", command: collectorCommands.scanNow }];
      if (c.hostHref) steps.push({ kind: "link", text: "See the new scan arrive:", href: c.hostHref, action: "Open the host's scans" });
      return {
        problem: `${n} ${n === 1 ? "scan from this host was" : "scans from this host were"} dropped, so its findings may be out of date.`,
        doing: `It keeps scanning on its timer. Why they were dropped: ${droppedReasons(c.scansDropped)}.`,
        steps,
      };
    }
    case "offline":
      return {
        problem: c.heartbeat ? `Last heard from ${ago(c.heartbeat)}.` : "Not heard from.",
        doing: "The server keeps its findings. Scans wait on the host until it reports, for at most 7 days.",
        steps: [check, { kind: "command", text: "Or see whether its service runs:", command: collectorCommands.status }],
      };
    case "late":
      return {
        problem: `It missed its last two runs; last heard from ${c.heartbeat ? ago(c.heartbeat) : "never"}.`,
        doing: "The server waits for its next run. It shows as Offline after a day without a report.",
        steps: [{ kind: "command", text: "See whether its service runs:", command: collectorCommands.status }],
      };
    case "behind": {
      const n = c.scansWaiting ?? 0;
      const oldest = c.oldestWaitingAt;
      const old = oldest !== null && now - Date.parse(oldest) > dayMs;
      return {
        problem: `${plural(n, "scan is", "scans are")} waiting to send${oldest ? `, the oldest from ${ago(oldest)}` : ""}.`,
        doing: "It resends them on every run.",
        steps: old ? [check] : [],
      };
    }
    case "never_connected":
      return {
        problem: "This collector enrolled but has never reported.",
        doing: "The server waits for its first run.",
        steps: [
          { kind: "command", text: "Start its timer on the host:", command: collectorCommands.start },
          { kind: "command", text: "Then check it:", command: collectorCommands.check },
        ],
      };
    case "healthy":
      return { problem: "Nothing needs doing.", doing: "It reports on every run.", steps: [] };
    default:
      return {
        problem: `The server reports the state ${c.state}, which this console does not know yet.`,
        doing: "Update the console to see what it means.",
        steps: [],
      };
  }
}

// Why a scan did not cover all of its scope, from the omission codes its
// collector reported. Unknown codes from a newer collector show as they are.
const omissions: Record<string, string> = {
  inaccessible: "some files could not be read",
  excluded: "some paths are excluded by the scope",
  unsupported: "some items are never read, such as symbolic links and special files",
  budget: "a size, depth or time limit was reached",
  spool: "the collector had no room to keep results",
  unstable: "files changed during the scan",
  cancelled: "the scan was stopped",
};

export function omissionText(code: string): string {
  return omissions[code] ?? code;
}

const ratings: Record<string, string> = {
  broken: "Broken",
  disallowed: "Disallowed",
  deprecated: "Deprecated",
  acceptable: "Acceptable",
  unknown: "Can't tell",
};

// ratingLabel is a rating in one word, as a badge shows it.
export function ratingLabel(rating: string): string {
  return ratings[rating] ?? rating;
}

const roles: Record<string, string> = { viewer: "Viewer", operator: "Operator", administrator: "Administrator" };

export function roleLabel(role: string): string {
  return roles[role] ?? role;
}

// The words the shared components and the frame around every page use.
export const ui = {
  product: "QuantumRadar",
  sections: "Sections",
  skip: "Skip to the page",
  account: "Account",
  licences: "Licences",
  signOut: "Sign out",
  actions: "Actions",
  activeFilters: "Active filters",
  clearFilters: "Clear filters",
  removeFilter: (label: string, value: string) => `Remove filter ${label}: ${value}`,
  close: "Close",
  cancel: "Cancel",
  copy: "Copy",
  copied: "Copied",
  loading: "Loading…",
  pages: "Pages",
  page: (n: number) => `Page ${n}`,
  previous: "Previous",
  next: "Next",
  stepDone: "Done",
  stepNext: "Next step",
  stepToDo: "To do",
};

// The frame's own words: the pages, their groups in the side menu, and
// signing in and out.
export const routeText = {
  pages: {
    home: "Home",
    coverage: "Coverage",
    findings: "Findings",
    fleet: "Fleet",
    collectors: "Collectors",
    scan: "Scans",
    health: "System health",
  },
  groups: { overview: "Overview", risk: "Risk", inventory: "Inventory", administration: "Administration" },
  signIn: "Sign in",
  signInHelp: "Sign in with your organization's account to see the inventory.",
  signOutFailed: "Signing out failed; close the browser to end the session.",
};

export const licencesText = {
  about: "What QuantumRadar is built from, with each part's own licence. The server image holds the same file.",
  text: "Third-party notices",
};

const plenty = (n: number, one: string, many: string) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

// Words several pages use.
export const sharedText = {
  tryAgain: "Try again",
  signInAgain: "Sign in again",
  saving: "Saving…",
  never: "never",
  attention: (n: number) => `${plenty(n, "collector needs", "collectors need")} attention.`,
  openCollectors: "Open Collectors",
  noFindings: "No findings",
  firstFindings: "Its first findings, highest priority first",
  updates: (seconds: number) => `Updates every ${seconds} seconds while this page is open.`,
  technical: "Technical details",
  copyID: (what: string) => `Copy the ${what.charAt(0).toLowerCase()}${what.slice(1)}`,
  more: (name: string) => `More for ${name}`,
  notShown: "and more not shown",
  assumed: "assumed",
  assumedHelp: (facts: string) => `Rests on a default for ${facts}.`,
  updating: "updating",
  updatingHelp: "New facts are waiting to be ranked; this is the previous ranking.",
};

// affectedHosts is the size of the problem in one sentence.
export function affectedHosts(affected: number, total: number): string {
  return `${affected.toLocaleString("en")} of ${plenty(total, "host has", "hosts have")} a current finding that a source rates broken, disallowed or deprecated.`;
}

export const findingsText = {
  about: "The cryptography found on your hosts and in your code, and what to do about it.",
  legend: "Priority is what to fix first. Rating is what a standards body says about the algorithm today.",
  byPriority: "Current findings by priority",
  filters: "Filter findings",
  columns: { priority: "Priority", rating: "Rating", finding: "Finding", host: "Host", state: "State", lastSeen: "Last seen", why: "Why" },
  search: "Search",
  searchHint: "Host, algorithm, library…",
  show: "Show",
  everything: "Everything",
  any: "Any",
  allHosts: "All hosts",
  chosenHost: "the chosen host",
  counted: (label: string, count: number) => `${label} (${count.toLocaleString("en")})`,
  concern: "Concern",
  algorithm: "Algorithm",
  sort: "Sort by",
  sorts: { rating: "Rating", priority: "Priority", asset: "Host name", recent: "Recently seen", oldest: "First found" },
  notRatedYet: "Not rated yet",
  line: (n: number) => `, line ${n}`,
  noMatch: "No findings match these filters.",
  noMatchHelp: "Remove a filter above, or start over.",
  none: "No findings yet",
  noneHelp: "They appear after a collector's first scan.",
  setUp: "See what is left to set up",
  evidenceGone: "The evidence is no longer kept.",
};

export const findingText = {
  title: (what: string, host: string) => `${what} on ${host}`,
  whatToDo: "What to do",
  whyPriority: "Why this priority",
  whyRating: "Why this rating",
  exposure: "Exposure",
  evidence: "Evidence",
  fromRating: "The priority comes from the headline rating plus the host details.",
  sourceOnly: "Evidence in source code does not confirm that the code runs.",
  deadlines: "Deadlines",
  deadlinesHelp: "Deadlines are shown for planning. They never change the priority.",
  nobodySaid: (facts: string) => `Nobody has said ${facts}, so the priority uses a default.`,
  setInFleet: "An operator can set this host's details in Fleet to replace it.",
  assumed: "Assumed",
  helps: "Would help to know",
  sources: "Sources",
  quantum: "Quantum computer",
  asOfRules: (label: string, version: string) => `${label}, as of rules ${version}`,
  today: "Today",
  usedFor: "Used for",
  keyAssessed: "Key size assessed",
  reachable: "Reachable from",
  secrecy: "Data must stay secret",
  host: "Host",
  what: "What",
  state: "State",
  concerns: "Concerns",
  noConcerns: "none",
  notKnownYet: "not known yet",
  firstFound: "First found",
  lastSeen: "Last seen",
  foundBy: "Found by",
  algorithm: "Algorithm",
  keySize: "Key size",
  bits: (n: number) => `${n} bits`,
  curve: "Curve",
  library: "Library",
  line: "Line",
  confidence: "Confidence",
  seenIn: "Seen in",
  seenAt: "Evidence from",
  origins: { git: "a Git repository", host: "a host's files" } as Record<string, string>,
  gone: "This finding's evidence is past the time it is kept. It comes back with the next scan that sees it.",
  rankedBy: (rule: string, rules: string, policy: string, context: number) =>
    `Ranked by rule ${rule} in rules ${rules}, policy ${policy}, ${context > 0 ? `host details revision ${context}` : "host details not set"}.`,
  evidenceType: "Evidence type",
  detector: "Detector",
  detectorVersion: (id: string, version: string) => `${id}, version ${version}`,
  fingerprint: "Fingerprint",
  hostID: "Host ID",
  scopeID: "Scope ID",
  evidenceID: "Evidence ID",
};

export const ratingText = {
  notRated: "Not rated",
  notRatedHelp: "No source used by the rules rates it.",
  needsFact: (facts: string) => `A source covers it but needs ${facts}.`,
  cannotRate: "A source covers it but cannot rate it from what is known.",
  notCovered: (name: string) => `${name}: Not covered`,
  cannotTell: (name: string, facts: string) => `${name}: Can't tell${facts ? `: needs ${facts}` : ""}`,
  says: (name: string, rating: string, headline: boolean) => `${name}: ${rating}${headline ? " · sets the headline" : ""}`,
  readSource: "Read the source",
  supportedBy: "Supported by",
  until: (date: string) => `Date set by the source: ${date}`,
  untilHelp: "Shown for planning. It does not change the rating.",
  quoteLater: "The quoted text returns once this finding is ranked again.",
  headline: "Headline rating:",
  noHeadline: "No source gives a known rating, so the headline is not known.",
  bySource: "Rating by source",
  doesNotRate: (name: string) => `${name} does not rate it.`,
};

export const homeText = {
  about: "What to fix next, and how much of the fleet you can see.",
  getStarted: "Get started",
  stepsDone: (done: number, all: number) => `${done} of ${all} steps done`,
  operatorStep: "An operator or administrator does this step.",
  fixNext: "Fix next",
  nothingToFix: "Nothing to fix: the last scans found no cryptography to report",
  seeCoverage: "Check that the scans covered everything",
  allFindings: "Open findings",
  byPriority: "Findings by priority",
  byRating: "Findings by rating",
  countsMissing: "The counts could not be read just now. Reload the page to try again.",
  coverage: "Coverage",
  coverageOf: (complete: number, expected: number) => `${complete} of ${plenty(expected, "scan scope is", "scan scopes are")} fully covered.`,
  openCoverage: "See coverage",
  collectors: "Collector health",
  noCollectors: "No collector is enrolled yet.",
  openCollectors: "See collectors",
  rules: "Rules in use",
};

export const rulesText = {
  title: "Rules in use",
  version: "Version",
  sources: "Sources",
  help: "Every rating quotes one of these sources.",
  missing: "The rules in use could not be read just now. Reload the page to try again.",
};

export const setupSteps = {
  asset: { title: "Add a host", detail: "Name the machine you want to inventory and choose what to scan on it.", action: "Add a host" },
  scope: { title: "Choose what to scan", detail: "Say what to look for on the host and which folders to read.", action: "Choose in Fleet" },
  collector: {
    title: "Install a collector",
    detail: "Issue an enrollment for the host, then run the install command on it.",
    action: "Issue an enrollment",
  },
  scan: {
    title: "Check the first scan",
    detail: "The first scan is automatic. The collector checks for due scans every 15 minutes by default.",
    action: "Check the collectors",
  },
  findings: { title: "Review the first findings", detail: "See the certificates, keys and libraries the scan found.", action: "Open findings" },
};
