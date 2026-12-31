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
  allSafe: "Nothing to fix: no current finding is weak today or open to a quantum computer",
  noneChecked: "None to fix among the findings checked",
  lowUnchecked: (checked: number) => `Only the first ${checked} Low findings were checked for this list.`,
  openLow: "Open the Low findings",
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

// What each result of a scope's last scan means, in the order shown.
export const coverageRows = [
  { key: "complete", tone: "ok", label: "Complete", help: "The last scan covered everything it should." },
  { key: "partial", tone: "warn", label: "Partial", help: "The last scan missed part of it." },
  { key: "failed", tone: "bad", label: "Failed", help: "The last scan failed." },
  { key: "stale", tone: "warn", label: "Out of date", help: "The last scan is older than the scope allows." },
  { key: "unknown", tone: "muted", label: "Not scanned yet", help: "No scan with the current settings has finished." },
] as const;

export const coverageText = {
  about: "How much of what you asked to scan has been scanned. It does not measure how much cryptography was found.",
  none: "Nothing is set up to scan yet",
  noneHelp: "Add a host first. Its coverage shows here after its first scan.",
  getStarted: "Get started",
  registered: (registered: number, expected: number) =>
    `${registered} of ${plenty(expected, "expected scan scope is", "expected scan scopes are")} registered.`,
  counted: "Counted",
  caption: "Scan scopes by the result of their last scan",
  result: "Last scan",
  count: "Scopes",
  share: "Of expected",
  meaning: "Meaning",
  notUpdated: (n: number) => `The findings could not be updated from ${plenty(n, "finished scan", "finished scans")}.`,
  notUpdatedHelp: "They are marked “Findings not updated” in Scans. An operator can update the findings again from each one.",
  openScans: "Open Scans",
};

export const healthText = {
  about: "What the server checks about itself: its certificates, the database, the worker and the collectors.",
  status: { ok: "OK", warn: "Needs attention", fail: "Failing" } as Record<string, string>,
  summary: {
    ok: "Everything the server checks is healthy.",
    warn: "The server is running; some things need attention soon.",
    fail: "Something is failing; fix it to keep scans and sign-in working.",
  } as Record<string, string>,
  checked: "Checked",
  again: "Check again",
  caption: "Server checks",
  none: "The server reported no checks",
  area: "Area",
  state: "Status",
  says: "What it says",
  open: (page: string) => `Open ${page}`,
  doctor: "For the full check, including Keycloak and the configuration files, run this beside the server:",
  doctorCommand: "quantumradar doctor",
  copyDoctor: "Copy the doctor command",
};

export const collectorStatusText: Record<string, string> = { active: "Active", suspended: "Suspended", revoked: "Revoked" };

// collectorName names a collector by the hosts it scans: it has no name of
// its own, and an ID tells a reader nothing.
export function collectorName(c: { assets: { name: string }[]; assetsTruncated: boolean }): string {
  if (c.assets.length === 0) return "Collector with no host";
  const [first, second] = c.assets;
  const more = c.assets.length > 2 || c.assetsTruncated ? " and more" : "";
  return `Collector on ${[first, second].flatMap((a) => (a ? [a.name] : [])).join(", ")}${more}`;
}

export const collectorsText = {
  about: "The programs on your hosts that scan them and send the results.",
  caption: "Collectors",
  filters: "Filter collectors",
  show: "Show",
  all: "All collectors",
  attention: "Needing attention",
  noneMatch: (filter: string) => `No ${filter}`,
  noneMatchHelp: "Show all collectors to see the rest.",
  showAll: "Show all collectors",
  none: "No collectors are enrolled yet",
  noneHelp: "Issue an enrollment for a host, then run the install command on it.",
  goToFleet: "Go to Fleet",
  columns: {
    collector: "Collector",
    health: "Health",
    status: "Status",
    version: "Version",
    heard: "Last heard from",
    scan: "Last scan",
    detectors: "Looks for",
  },
  unknownVersion: "not known",
  latestScan: "Latest scan",
  latestScanBy: (name: string) => `Latest scan, ${name}`,
  noScan: "none",
  noDetectors: "none reported",
  changeStatus: "Change status",
  changeStatusOf: (name: string) => `Change status: ${name}`,
  wrong: "What is wrong",
  doing: "What QuantumRadar is doing",
  next: "Next step",
  copyCommand: (command: string) => `Copy the command ${command}`,
  reactivate: "Reactivate",
  reactivateName: (name: string) => `Reactivate: ${name}`,
  reactivateAsk: (name: string) => `Let this collector send scans again? (${name})`,
  reactivated: "Collector reactivated.",
  alreadyActive: "It was already active.",
  report: "Last report",
  waiting: "Scans waiting to send",
  notReported: "not reported by this version",
  dropped: "Scans dropped in the last 7 days",
  problem: "Last problem it reported",
  assigned: "Scans",
  noHost: "no host",
  ends: "until",
  collectorID: "Collector ID",
  newStatus: "New status",
  reason: "Reason code",
  reasonHint: "Recorded in the audit log. Letters, digits and _ . : - only.",
  understand: "I understand that a revoked collector can never upload again and its certificates stop working.",
  revoke: "Revoke for good",
  needReason: "Enter a reason code.",
  needConfirm: "Confirm the revocation first.",
};

export const scansText = {
  about: "Each time a collector read a host, and how it went.",
  caption: "Scans",
  filters: "Filter scans",
  show: "Show",
  shows: { "": "All scans", open: "Running", sealed: "Finished", expired: "Timed out" } as Record<string, string>,
  columns: { host: "Host", started: "Started", state: "Result", progress: "Progress" },
  running: "Running",
  timedOut: "Timed out",
  complete: "Complete",
  partial: "Partial",
  failed: "Failed",
  updating: "Updating findings",
  notUpdated: "Findings not updated",
  stopped: "The collector stopped sending before the scan finished.",
  noReason: "The collector gave no reason.",
  noMatch: "No scans match",
  noMatchHelp: "Show all scans to see the rest.",
  showAll: "Show all scans",
  none: "No scans yet",
  noneHelp: "Collectors check for due scans every 15 minutes by default. Check the schedule in Fleet.",
  goHome: "See what is left to set up",
  hostFindings: "View host findings",
  onlyHost: (host: string) => `Only scans of ${host}`,
  chosenHost: "the chosen host",
  one: "Scan",
  oneOf: (host: string) => `Scan of ${host}`,
  allScans: "All scans",
  badLink: "This link does not name a scan.",
  seeAll: "See all scans",
  finished: "Finished",
  stillRunning: "still running",
  didNotFinish: "did not finish",
  read: "What it read",
  sources: { host: "Files on the host", git: "A Git repository" } as Record<string, string>,
  everything: "everything",
  changes: "only what changed",
  collectorID: "Collector ID",
  scanID: "Scan ID",
  next: "What happens next",
  updateAgain: "Update the findings again",
  askOperator: "Ask an operator to update the findings again from this scan.",
  queued: "Queued again. The findings will update shortly.",
  detectors: "What each detector read",
  noDetectors: "The collector has not said what each detector read",
  coverage: {
    detector: "Looked for",
    eligible: "To read",
    visited: "Read",
    skipped: "Skipped",
    inaccessible: "No access",
    unsupported: "Unsupported",
    budget: "Over a limit",
  },
  notKnown: "not known",
};

// What a scan covered and what it skipped, from its collector's note. An
// unknown code from a newer collector shows as it is.
export const noteText = {
  title: "What this scan covered",
  none: "This scan did not record what it covered and skipped. It is from before collectors did, or from an older collector.",
  folders: "Folders",
  folder: "Folder",
  result: "Result",
  states: {
    read: "Read in full",
    partial: "Partly read",
    absent: "Not on this host",
    failed: "Could not be opened",
    not_reached: "Not reached",
  } as Record<string, string>,
  same: (folder: string) => `Same as ${folder}, read there`,
  types: "What it looked for",
  lookedFor: "Looked for",
  reads: "Files it reads",
  files: "Files found",
  noFiles: "None found",
  noPackages: "None found, so packages were not checked",
  skipped: "What it skipped",
  reason: "Why",
  howMany: "How many",
  nothingSkipped: "It skipped nothing it was asked to read.",
  reasons: {
    links: "Symbolic links, never followed",
    mounts: "Other mounted file systems, never entered",
    special: "Devices, pipes and sockets, never read",
    no_access: "No access",
    excluded: "Left out by this host's policy",
    too_large: "Files too large for their type",
    unreadable: "Files not readable as their type",
    partly_read: "Settings files read only in part",
    not_reported: "Results that could not be sent",
    entries: "Folders stopped at the limit on files",
    depth: "Folders too many levels down",
    bytes: "Stopped at the limit on the amount read",
    results: "Stopped at the limit on results",
    time: "Folders stopped at the time limit",
    stopped: "Folders left when the scan was stopped",
  } as Record<string, string>,
  // The same reasons inside a sentence.
  because: {
    links: "symbolic links are never followed",
    mounts: "other mounted file systems are never entered",
    special: "devices, pipes and sockets are never read",
    no_access: "some files or folders could not be read",
    excluded: "this host's policy leaves some paths out",
    too_large: "some files are too large for their type",
    unreadable: "some files could not be read as their type",
    partly_read: "some settings files were read only in part",
    not_reported: "some results could not be sent",
    entries: "a folder holds more files than one scan reads",
    depth: "some folders are too many levels down",
    bytes: "the limit on the amount read was reached",
    results: "the limit on results was reached",
    time: "the time limit was reached",
    stopped: "the scan was stopped",
  } as Record<string, string>,
  notOpened: (folder: string) => `the folder ${folder} could not be opened`,
  nothingHere: "none of the folders to read are on this host",
  passedOver: (n: number) =>
    n === 0
      ? "Every file it met was of a type it reads."
      : `${plenty(n, "file was", "files were")} left alone, because ${n === 1 ? "its type is" : "their types are"} not among those above. This does not make a scan partial.`,
  notLookedFor: (what: string[]) => `Not looked for: ${what.join(", ")}.`,
};

const hoursText = (h: number) => plenty(h, "hour", "hours");

// scheduleText says when a scope is scanned. A scope from before scan times
// could be set is scanned again once half its freshness time has passed.
export function scheduleText(s: { scanHours?: number; dailyUTC?: string; freshnessHours: number }): string {
  if (s.dailyUTC) return `Every day at ${s.dailyUTC} UTC`;
  if (s.scanHours === 168) return "Every week";
  if (s.scanHours) return s.scanHours === 1 ? "Every hour" : `Every ${s.scanHours} hours`;
  if (s.freshnessHours) return `${hoursText(s.freshnessHours / 2)} after its last complete or partial scan`;
  return "Each time the collector checks in";
}

export function freshnessText(hours: number): string {
  return hours ? `Results count as out of date after ${hoursText(hours)}.` : "Results never count as out of date.";
}

export const scheduleWords = {
  frequency: "Scan frequency",
  keep: "Keep the current timing",
  daily: "Daily time in UTC (optional)",
  first: "The first scan is due immediately. The collector picks up due scans at its next check-in.",
  unchanged: (when: string) => `The timing does not change: ${when.charAt(0).toLowerCase()}${when.slice(1)}.`,
};

export const tokenHint = "Letters, digits and _ . : - only, up to 96 characters.";
export const nameHint = "How it appears in QuantumRadar. Spaces are fine, such as Web server 1.";

export const fleetText = {
  about: "Every host and repository, how its last scan went and what was found on it.",
  caption: "Hosts and repositories",
  add: "Add a host",
  none: "No hosts are registered yet",
  noneHelp: "Add the first one to start the inventory.",
  kinds: { host: "Host", repository: "Repository" } as Record<string, string>,
  // The schema allows only these two; Coverage counts "expected" ones too.
  statuses: { expected: "Expected", retired: "Retired" } as Record<string, string>,
  columns: { name: "Name", kind: "Kind", status: "Status", lastScan: "Last scan", findings: "Findings by priority", details: "Host details" },
  notScanned: "Not scanned yet",
  notRecent: "Not among the latest scans",
  scanUnknown: "Could not be read just now",
  scansOf: (name: string) => `Scans of ${name}`,
  findingsOn: (name: string) => `Findings on ${name}`,
  setDetails: "Set details",
  setDetailsOf: (name: string) => `Set details of ${name}`,
  viewScans: "View its scans",
  viewFindings: "View its findings",
  openHost: "Open its settings",
  register: "Register a repository or another asset",
  registerButton: "Register",
  kind: "Kind",
  namespace: "Namespace",
  identifier: "Identifier",
  identifierHint: `Unique within the namespace, such as the repository's path. ${tokenHint}`,
  displayName: "Display name",
  badToken: "The namespace and identifier use letters, digits and _ . : - only, up to 96 characters.",
  badName: "The display name has a character it may not hold, or is too long.",
  hostID: "Inventory ID",
  collectorN: (n: number) => `Collector ${n}`,
  scopeOf: (folders: string) => `Scan scope ${folders}`,
  revision: (n: number) => `Revision ${n}`,
};

export const hostText = {
  title: "Host details",
  about: "Findings are ranked by what you say here. Findings that rest on a default are marked assumed.",
  now: "In use now",
  reach: "Reachable from",
  reachHint: "Can the internet reach this host? If not known, ranking assumes the internet can reach it.",
  criticality: "Criticality",
  criticalityHint:
    "How much would it matter if this host were compromised? If not known, nothing is assumed: internet-facing signatures stay Medium.",
  sensitivity: "Sensitivity",
  sensitivityHint: "Recorded for reference. Does not affect Policy v1.",
  years: "Years the data must stay secret",
  yearsHint: "A whole number from 0 to 200. 5 or more ranks its key exchange High. If empty, ranking assumes 2 years.",
  badYears: "The years must be a whole number from 0 to 200, or empty.",
  save: "Save details",
  check: "Check updated priorities for this host",
  notKnown: "Not known",
  conflict: "Someone else saved this host's details",
  refused: "Your save was refused because newer details are saved. Reload to see them.",
  changed: "They changed after you started. Your draft was not saved. Compare, reload, then make your change again.",
  field: "Field",
  saved: (revision: number) => `Saved (revision ${revision})`,
  draft: "Your draft",
  reload: "Reload the saved details",
};

export const scopeText = {
  scanned: "What is scanned",
  none: "Nothing yet. Choose what to scan below.",
  looksFor: "Looks for",
  folders: "Folders",
  when: "Scanned",
  // The server plans scans of hosts only; a repository's come as reports.
  uploaded: "When a scan report is uploaded for it",
  scanNow: "Scan now",
  queued: "Scan queued for the next collector check-in. The default check-in interval is 15 minutes.",
  title: "What to scan",
  scope: "Scope",
  newScope: "New scope",
  folderNames: "Folder names",
  folderHint: "Names from the host's policy.json, separated by commas, such as etc.",
  lookFor: "Look for",
  detectors: "Detectors",
  detectorsHint: "Separated by commas.",
  staleAfter: "Out of date after",
  hours: hoursText,
  changed: "The scope changed. Review the latest settings before editing again.",
  discard: "Discard draft and reload scope",
  save: "Save changes",
  add: "Add scope",
  needFolder: "Enter at least one folder name from the host's policy.json.",
  needDetector: "Choose at least one thing to look for.",
};

export const assignText = {
  title: "Collectors",
  none: "No collector is assigned.",
  end: "End assignment",
  endOf: (n: number) => `End assignment of collector ${n}`,
  endAsk: (host: string) => `Stop this collector from scanning ${host}? A scan it is sending now is refused.`,
  until: "until",
  version: (v: string) => `Version ${v || "not known"}`,
  heard: "last heard from",
  noOther: "No other active collector is enrolled. Issue an enrollment below and install the collector on the host.",
  form: "Assign a collector",
  collector: "Collector",
  choose: "Choose a collector",
  untilOptional: "Until (optional)",
  untilHint: "Leave empty for no end; otherwise a time in the future.",
  assign: "Assign",
  needCollector: "Choose a collector.",
  needFuture: "The end must be in the future.",
};

export const wizardText = {
  title: "Add a host",
  steps: ["Name the host", "What to look for", "Where to look", "Review", "Install the collector", "See its findings"],
  stepsLabel: "Steps",
  done: "Done",
  cancel: "Cancel",
  back: "Back",
  next: "Next",
  hostName: "Host name",
  hostNameHint: "The machine's own name, such as web-1.",
  displayName: "Display name (optional)",
  displayNameHint: "How it appears in QuantumRadar; spaces are fine, such as Web server 1. Left empty, the host name is used.",
  group: "Group",
  groupHint: "Hosts with the same name must be in different groups.",
  badHost: "Enter the host's name: letters, digits and _ . : - only.",
  badGroup: "The group uses letters, digits and _ . : - only.",
  sameName: "Give each folder its own name.",
  overlap: (a: string, b: string) => `${a} and ${b} overlap; files would be counted twice. Keep one.`,
  where: "Folders to read",
  places: {
    usual: "The usual places for crypto",
    etc: "Only /etc",
    own: "Folders I choose",
  },
  usualHint:
    "Settings, certificates, programs, libraries and the package database. Folders this host does not have are left out, and each scan says so.",
  etcHint: "Certificates, keys and settings in /etc, and nothing else.",
  ownHint: "The installer stops if this host does not have one of them.",
  usualFolders: (n: number) => `The usual places (${n} folders)`,
  policy: "The collector reads only the folders the host itself allows, in its policy.json. QuantumRadar sees each folder's name, never its path.",
  policyPath: "/etc/quantumradar/policy.json on the host",
  policyLabel: "policy.json",
  folders: "Folders",
  folderName: "Name",
  folderRoot: "Folder on the host",
  remove: "Remove",
  removeFolder: (name: string | number) => `Remove folder ${name}`,
  addFolder: "Add a folder",
  needs: (what: string, why: string, root: string) => `${what} needs ${why} in ${root}.`,
  addRoot: (root: string) => `Add ${root}`,
  host: "Host",
  inGroup: (group: string) => `in group ${group}`,
  namedInGroup: (name: string, group: string) => `(${name}, in group ${group})`,
  looksFor: "Looks for",
  scanned: "Scanned",
  details: "Host details",
  detailsHelp: "You can change this in Fleet.",
  create: "Add the host",
  added: (name: string) => `${name} is added. Install a collector on it to start scanning.`,
};

export const enrollText = {
  title: "Install and enroll",
  settings: "Install settings",
  server: "Server address",
  serverHint: "The host name or address the host uses to reach this server, without a port.",
  release: "Collector release",
  releaseHint: "The release to install, such as v1.2.3, or v1.2.3-rc.1 for a trial release.",
  run: "Run on the host",
  command: "Install command",
  copyCommand: "Copy command",
  fillIn: "Fill in the server address and the collector release to see the command.",
  withCA: (file: string) =>
    `The command saves the server's CA certificate as ${file}, downloads the installer, checks it against the release's checksums and runs it.`,
  withoutCA:
    "First copy the server's CA certificate to the host as ca.pem (public/ca.pem in a quickstart). The command downloads the installer, checks it against the release's checksums and runs it.",
  asks: "The installer asks for the authorization without showing it.",
  expired: "This enrollment expired before a collector used it. Issue a new one.",
  revoked: "The enrollment is revoked.",
  issue: "Issue an enrollment",
  issueNew: "Issue a new enrollment",
  region: "Enrollment",
  paste: "When the installer asks, paste this authorization. It works once, and leaves this page when you copy it or after 60 seconds.",
  copyAuthorization: "Copy authorization",
  copied: "The authorization is copied and cleared from this page. Paste it when the installer asks.",
  cleared: "The authorization was cleared from this page after 60 seconds. If you did not keep it, revoke this enrollment and issue a new one.",
  waiting: "Waiting for the collector to enroll…",
  expiresIn: (left: string) => (left ? `Expires in ${left}.` : "Expiring now."),
  checkFailed: "Could not check just now:",
  revoke: "Revoke it",
  revokeAsk: "Revoke this enrollment? The install command stops working, and you will need a new enrollment to add this host.",
  revokeAction: "Revoke enrollment",
  enrolled: "The collector is enrolled and assigned to this host. It scans when its timer next runs, within 15 minutes by default.",
  firstScan: "First scan",
  openScan: "Open the scan",
  allFindings: "See all of this host's findings",
};
