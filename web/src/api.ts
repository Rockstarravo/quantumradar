// The operator API as the console uses it. Every request goes to this
// origin with the session cookie; errors carry only the server's bounded
// code and request ID, never request content.

import type { InstallSettings } from "./install";

export type Role = "viewer" | "operator" | "administrator";

export const roleRank: Record<Role, number> = { viewer: 1, operator: 2, administrator: 3 };

export interface Session {
  subject: string;
  // The display name or email the sign-in gave, if any: shown, never trusted.
  name?: string;
  role: Role;
}

export interface Coverage {
  expected: number;
  registered: number;
  complete: number;
  partial: number;
  failed: number;
  stale: number;
  unknown: number;
  projectionFailed: number;
  asOf: string;
}

export interface Finding {
  assetId: string;
  scopeId: string;
  fingerprint: string;
  state: string;
  lastSeen: string;
  observationId: string | null;
  detector: string;
  evidenceType: string;
  artifactKind: string;
  identity: string | null;
  firstSeen: string;
  assetName: string;
  concerns: string[];
  evidence: FindingEvidence | null;
  // The latest ranking, or null before the first one.
  assessment: Assessment | null;
  // True while a newer ranking is on its way; assessment is the previous one.
  rankingPending: boolean;
  // The text of each quote the assessment names, by quote id; empty when
  // the ruleset it was ranked with is no longer loaded.
  quotes?: Record<string, QuoteText>;
}

// Authority is a publisher the rules quote, in tie-break order.
export type Authority = "NIST" | "IETF" | "BSI" | "NCSC";
export const authorities: Authority[] = ["NIST", "IETF", "BSI", "NCSC"];

// Rating is one authority's own rating of a finding; quotes are named by id.
export interface Rating {
  authority: Authority;
  classical: string;
  basis: string;
  support?: string[];
  until?: { date: string; quote: string };
  missingFacts?: string[];
  note?: string;
}

// QuoteText is a quote's words and the publication they come from.
export interface QuoteText {
  authority: Authority;
  authorityLabel: string;
  source: string;
  title: string;
  url: string;
  status: string;
  category: string;
  note?: string;
  section: string;
  quote: string;
}

export type Priority = "high" | "medium" | "low" | "unknown";

// Assessment is how urgently a finding should move to quantum-resistant
// cryptography, and what that rests on. Codes are shown in plain words
// (priority.ts); a code this console does not know is shown as it is.
export interface Assessment {
  priority: Priority;
  exposure: string;
  // The headline rating, the strictest of the authorities' ratings, and the
  // authority that set it ("" when none gives a known rating).
  classical: string;
  headlineAuthority: Authority | "";
  ratings: Rating[];
  exposureBasis: string;
  purposes: string[];
  assumed: boolean;
  assumedFacts: string[];
  reasonCodes: string[];
  missingFacts: string[];
  citations: string[];
  recommendations: Recommendation[];
  deadlines: Deadline[];
  // keyBits is the key size assessed; keyBitsFromName when the
  // algorithm's name stated it (aes128-ctr).
  keyBits?: number;
  keyBitsFromName: boolean;
  context: HostContext;
  ruleId: string;
  rulesetVersion: string;
  rulesetDigest: string;
  policyVersion: string;
  purposeTableVersion: string;
  contextRevision: number;
}

export interface Recommendation {
  code: string;
  purpose?: string;
  algorithms: string[];
  keyBits?: number;
}

export interface Deadline {
  code: string;
  purpose?: string;
  date: string;
}

// HostContext is what an operator has said about a host. Revision 0 means
// nothing yet: every value is unknown.
export interface HostContext {
  sensitivity: string;
  confidentialityYears: number | null;
  exposure: string;
  criticality: string;
  revision: number;
}

export interface SummaryCount {
  key: string;
  name?: string;
  count: number;
}

export interface FindingSummary {
  total: number;
  new: number;
  changed: number;
  stale: number;
  weakKeys: number;
  legacyAlgorithms: number;
  byAlgorithm: SummaryCount[];
  byAsset: SummaryCount[];
  // Always high, medium, low, unknown, pending, in that order.
  byPriority: SummaryCount[];
  // Always broken, disallowed, deprecated, acceptable, unknown, pending.
  byHeadline: SummaryCount[];
  // Hosts with a current finding a source deprecates, disallows or rates
  // broken, out of every host.
  hosts: { affected: number; total: number };
  // The release of the rules this server rates with.
  rulesVersion: string;
  asOf: string;
}

// FindingFilters narrow and order the findings list; empty values are left out.
export interface FindingFilters {
  sort: "" | "rating" | "priority" | "asset" | "recent" | "oldest";
  state: string;
  priority: string;
  // The headline rating.
  rating: string;
  assetId: string;
  algorithm: string;
  concern: string;
  q: string;
}

export interface FindingEvidence {
  detectorVersion: string;
  source: string;
  confidence: string;
  line: number | null;
  algorithm: string | null;
  purpose: string | null;
  keyBits: number | null;
  curve: string | null;
  library: string | null;
  libraryVersion: string | null;
  observedAt: string;
}

export interface CoverageUnit {
  detector: string;
  detectorVersion: string;
  eligible: number | null;
  visited: number;
  skipped: number;
  inaccessible: number;
  unsupported: number;
  budgetExceeded: number;
}

export type ScanState = "open" | "sealed" | "expired";

// NoteFolder is one selected folder, by its name, and how far a scan got.
export interface NoteFolder {
  name: string;
  state: string;
  sameAs: string | null;
}

// NoteDetector is a detector a scan ran, the file types and settings it
// reads, and how many such files the scan met.
export interface NoteDetector {
  detector: string;
  reads: string[];
  files: number;
}

export interface NoteSkip {
  reason: string;
  count: number;
}

// ScanNote is what a host scan covered and what it skipped.
export interface ScanNote {
  folders: NoteFolder[];
  detectors: NoteDetector[];
  notLookedFor: string[];
  skipped: NoteSkip[];
  passedOver: number;
}

export interface ScanStatus {
  id: string;
  assetId: string;
  assetName: string;
  collectorId: string;
  mode: "full" | "incremental";
  source: "host" | "git";
  startedAt: string;
  receivedAt: string;
  finishedAt: string | null;
  state: ScanState;
  outcome: "complete" | "partial" | "failed" | null;
  projectedAt: string | null;
  projection: "pending" | "projected" | "failed" | null;
  batches: number;
  observations: number;
  visited: number;
  eligible: number | null;
  coverage: CoverageUnit[];
  // The collector's reasons the scan missed part of its scope.
  omissions: string[];
  // Null for a scan that recorded none.
  note: ScanNote | null;
}

export interface ScanFilters {
  assetId: string;
  state: ScanState | "";
}

export interface Collector {
  id: string;
  status: string;
  heartbeat: string | null;
  version: string;
  capabilities: string[];
  lastScanId: string | null;
  assets: { assetId: string; name: string; expiresAt: string | null }[];
  assetsTruncated: boolean;
  // state is the server's one rule for the collector's condition; see
  // labels.ts for the words. A code this console does not know is shown
  // as it is.
  state: string;
  // What the last heartbeat said is stuck on the host; null when that
  // collector is too old to say.
  spoolBytes: number | null;
  scansWaiting: number | null;
  oldestWaitingAt: string | null;
  lastError: string | null;
  // Scans the host removed unsent in the last 7 days, by reason.
  scansDropped: { dropped: number; expired: number; damaged: number; refused: number };
}

export interface CollectorSummary {
  byState: Record<string, number>;
  attention: number;
  total: number;
}

export interface Asset {
  id: string;
  kind: "host" | "repository";
  namespace: string;
  externalIdentity: string;
  displayHandle: string;
  status: string;
  createdAt: string;
  retiredAt: string | null;
  scopes: AssetScope[];
  scopesTruncated: boolean;
  collectors: AssetAssignment[];
  collectorsTruncated: boolean;
  context: HostContext;
  // Its current findings: always high, medium, low, unknown, pending.
  findingsByPriority: SummaryCount[];
}

export interface AssetScope {
  scopeId: string;
  revision: number;
  selectorHandles: string[];
  detectors: string[];
  freshnessHours: number;
  scanHours?: number;
  dailyUTC?: string;
  origin: string;
}

export interface AssetAssignment {
  collectorId: string;
  expiresAt: string | null;
}

export interface AssetInput {
  kind: "host" | "repository";
  namespace: string;
  externalIdentity: string;
  displayHandle: string;
}

export interface ScopeInput {
  revision: number;
  selectorHandles: string[];
  detectors: string[];
  freshnessHours: number;
  scanHours?: number;
  dailyUTC?: string;
}

export type CollectorState = "active" | "suspended" | "revoked";

export interface Ack {
  resourceId: string;
  replayed: boolean;
}

export type EnrollmentState = "waiting" | "enrolled" | "expired" | "revoked";

export interface EnrollmentStatus {
  enrollmentId: string;
  state: EnrollmentState;
  expiresAt: string;
  collectorId: string | null;
}

export interface EnrollmentGrant {
  enrollmentId: string;
  authorization: string;
  expiresAt: string;
}

export type HealthStatus = "ok" | "warn" | "fail";

export interface SystemHealth {
  status: HealthStatus;
  // link, when set, is the console route that shows what a check is about.
  checks: { area: string; status: HealthStatus; message: string; link?: string }[];
  asOf: string;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;

  constructor(status: number, code: string, requestId: string) {
    super(code);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function isUUID(s: string): boolean {
  return uuidPattern.test(s);
}

async function errorFrom(resp: Response): Promise<ApiError> {
  let code = "unexpected_response";
  let requestId = "";
  try {
    const body: unknown = await resp.json();
    if (body && typeof body === "object") {
      const b = body as Record<string, unknown>;
      if (typeof b.code === "string") code = b.code;
      if (typeof b.requestId === "string") requestId = b.requestId;
    }
  } catch {
    // Not the JSON envelope: keep the generic code.
  }
  return new ApiError(resp.status, code, requestId);
}

// backgroundHeader marks a read the user did not ask for, such as a timed
// refresh. The server then does not count it as activity, so a page left
// open still signs out after the idle limit.
export const backgroundHeader = "QR-Background";

export interface ReadOptions {
  background?: boolean;
  // Aborted once nobody waits for the answer, such as when the page is
  // left: a refused read is then not tried again.
  signal?: AbortSignal;
}

// A read the server refuses because of too many requests is tried again by
// itself, after the wait the server asks for. Writes never are.
const readRetries = 2;
const maxRetryWaitMs = 5_000;

// retryWait reads a Retry-After in whole seconds, as the server sends it.
// Missing or in another form, it is a second.
function retryWait(header: string | null): number {
  return /^\d+$/.test(header ?? "") ? Math.min(Number(header) * 1000, maxRetryWaitMs) : 1000;
}

// waited reports whether the time passed before signal was aborted.
function waited(ms: number, signal: AbortSignal | undefined): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const stop = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", stop);
      resolve(true);
    }, ms);
    signal?.addEventListener("abort", stop, { once: true });
  });
}

async function read(url: string, init: RequestInit, signal: AbortSignal | undefined, retries: number): Promise<Response> {
  let resp: Response;
  try {
    resp = await fetch(url, init);
  } catch {
    throw new ApiError(0, "network_error", "");
  }
  if (resp.status !== 429 || retries === 0 || !(await waited(retryWait(resp.headers.get("Retry-After")), signal))) return resp;
  return read(url, init, signal, retries - 1);
}

export async function getJSON<T>(path: string, query?: Record<string, string | undefined>, opts: ReadOptions = {}): Promise<T> {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined) params.set(k, v);
  }
  const qs = params.toString();
  const init: RequestInit = {
    credentials: "same-origin",
    headers: opts.background ? { Accept: "application/json", [backgroundHeader]: "1" } : { Accept: "application/json" },
    cache: "no-store",
  };
  const resp = await read(qs ? `${path}?${qs}` : path, init, opts.signal, readRetries);
  if (!resp.ok) throw await errorFrom(resp);
  return (await resp.json()) as T;
}

// The server's token alphabet for names, handles, detectors and reasons.
const tokenPattern = /^[A-Za-z0-9_.:-]{1,96}$/;

export function isToken(s: string): boolean {
  return tokenPattern.test(s);
}

// The server's rule for display names: letters, marks, digits, punctuation
// and symbols, single spaces between words, at most 96 bytes. No control
// or formatting characters, so a name always reads as what it is.
const displayNamePattern = /^[\p{L}\p{M}\p{N}\p{P}\p{S}]+(?: [\p{L}\p{M}\p{N}\p{P}\p{S}]+)*$/u;

export function isDisplayName(s: string): boolean {
  return displayNamePattern.test(s) && new TextEncoder().encode(s).length <= 96;
}

// tidyName drops spaces at either end and runs of spaces, which a name
// may not hold, so what someone types is sent as they meant it.
export function tidyName(s: string): string {
  return s.trim().replace(/ {2,}/g, " ");
}

// send makes a write with the session's CSRF token. The browser adds the
// Origin header the server also checks. A body, when there is one, is JSON.
export async function send<T>(method: "PUT" | "POST" | "DELETE", path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json", "X-CSRF-Token": csrfToken() };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let resp: Response;
  try {
    resp = await fetch(path, {
      method,
      credentials: "same-origin",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network_error", "");
  }
  if (!resp.ok) throw await errorFrom(resp);
  return (await resp.json()) as T;
}

const seg = encodeURIComponent;

// csrfToken reads the script-readable CSRF cookie the server set at login.
export function csrfToken(cookies: string = document.cookie): string {
  for (const part of cookies.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === "__Host-qr_csrf") return rest.join("=");
  }
  return "";
}

export async function logout(): Promise<void> {
  const resp = await fetch("/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-CSRF-Token": csrfToken() },
  });
  if (!resp.ok && resp.status !== 401) throw await errorFrom(resp);
}

export const api = {
  session: (o?: ReadOptions) => getJSON<Session>("/auth/session", undefined, o),
  coverage: (o?: ReadOptions) => getJSON<Coverage>("/v1/coverage", undefined, o),
  findings: (filters: Partial<FindingFilters> = {}, cursor?: string, limit = 50, o?: ReadOptions) => {
    const query: Record<string, string | undefined> = { cursor, limit: String(limit) };
    for (const [k, v] of Object.entries(filters)) if (v) query[k] = v;
    return getJSON<Page<Finding>>("/v1/findings", query, o);
  },
  findingSummary: (o?: ReadOptions) => getJSON<FindingSummary>("/v1/findings/summary", undefined, o),
  // Scans and collectors refresh on a timer; those reads are background.
  scan: (id: string, o?: ReadOptions) => getJSON<ScanStatus>(`/v1/scans/${seg(id)}`, undefined, o),
  scans: (filters: Partial<ScanFilters> = {}, cursor?: string, o?: ReadOptions, limit = 25) =>
    getJSON<Page<ScanStatus>>(
      "/v1/scans",
      { cursor, limit: String(limit), assetId: filters.assetId || undefined, state: filters.state || undefined },
      o,
    ),
  // state filters by a comma list of states, or "attention".
  collectors: (cursor?: string, o?: ReadOptions, state?: string) =>
    getJSON<Page<Collector>>("/v1/collectors", { cursor, limit: "50", state: state || undefined }, o),
  collectorSummary: (o?: ReadOptions) => getJSON<CollectorSummary>("/v1/collectors/summary", undefined, o),
  assets: (cursor?: string, o?: ReadOptions) => getJSON<Page<Asset>>("/v1/assets", { cursor, limit: "25" }, o),
  registerAsset: (id: string, a: AssetInput) => send<Ack>("PUT", `/v1/assets/${seg(id)}`, a),
  requestScan: (assetId: string, scopeId: string) => send<Ack>("POST", `/v1/assets/${seg(assetId)}/scopes/${seg(scopeId)}/scan`),
  reviseScope: (assetId: string, scopeId: string, sc: ScopeInput) => send<Ack>("PUT", `/v1/assets/${seg(assetId)}/scopes/${seg(scopeId)}`, sc),
  describeHost: (assetId: string, c: HostContext) => send<Ack>("PUT", `/v1/assets/${seg(assetId)}/context`, c),
  issueEnrollment: (assetId: string) => send<EnrollmentGrant>("POST", `/v1/assets/${seg(assetId)}/enrollments`),
  // Polled while the console waits for a collector: a background read.
  enrollment: (assetId: string, enrollmentId: string, signal?: AbortSignal) =>
    getJSON<EnrollmentStatus>(`/v1/assets/${seg(assetId)}/enrollments/${seg(enrollmentId)}`, undefined, { background: true, signal }),
  installSettings: (o?: ReadOptions) => getJSON<InstallSettings>("/v1/install", undefined, o),
  health: (o?: ReadOptions) => getJSON<SystemHealth>("/v1/system/health", undefined, o),
  revokeEnrollment: (assetId: string, enrollmentId: string) => send<Ack>("DELETE", `/v1/assets/${seg(assetId)}/enrollments/${seg(enrollmentId)}`),
  assign: (collectorId: string, assetId: string, expiresAt: string | null) =>
    send<Ack>("PUT", `/v1/collectors/${seg(collectorId)}/assignments/${seg(assetId)}`, { expiresAt }),
  unassign: (collectorId: string, assetId: string) => send<Ack>("DELETE", `/v1/collectors/${seg(collectorId)}/assignments/${seg(assetId)}`),
  retryProjection: (scanId: string) => send<Ack>("POST", `/v1/scans/${seg(scanId)}/projection/retry`),
  setCollectorStatus: (collectorId: string, status: CollectorState, reasonCode: string) =>
    send<Ack>("PUT", `/v1/collectors/${seg(collectorId)}/status`, { status, reasonCode }),
};

// sentences say in plain words what each refusal an operator can meet
// means and what to do. Codes a newer server adds fall back to a general
// sentence; the code itself is always kept for an administrator.
export const sentences: Record<string, string> = {
  invalid_request: "Some of what was sent is not in a form the server accepts. Check the fields and try again.",
  invalid_query: "The page asked for something the server does not understand. Reload the page.",
  invalid_limit: "The page asked for too many or too few items. Reload the page.",
  invalid_cursor: "That page of results is out of date. Go back to the first page.",
  invalid_filter: "A filter has a value the server does not know. Clear the filters and try again.",
  invalid_sort: "That sort order is not known. Choose another.",
  not_found: "That could not be found. It may have been removed.",
  asset_not_found: "That host or repository is not registered.",
  asset_retired: "That host or repository is retired, so it cannot be changed.",
  asset_identity_conflict: "Another asset already has this namespace and identifier, or this one was registered with other details.",
  scope_not_found: "That scope does not exist.",
  scope_revision_conflict: "Someone else saved this scope at the same time. Reload, check it, and save again.",
  scope_revision_stale: "This scope has changed since the page loaded. Reload and save again.",
  scope_revision_inactive: "That revision of the scope is no longer in force.",
  context_revision_stale: "This host's details have changed since the page loaded. Reload, check it, and save again.",
  context_revision_conflict: "Someone else saved this host's details at the same time. Reload, check it, and save again.",
  scan_not_found: "That scan does not exist.",
  projection_not_failed: "This scan is not waiting for a retry. Someone may have retried it already; the page shows its latest state.",
  enrollment_not_found: "That enrollment does not exist.",
  enrollment_consumed: "A collector already used this enrollment, so it cannot be revoked. Change the collector's status instead.",
  collector_not_found: "That collector does not exist.",
  collector_inactive: "That collector is suspended or revoked.",
  collector_revoked: "That collector is revoked for good and cannot be changed.",
  assignment_target_not_found: "The collector or the host does not exist.",
  assignment_not_found: "That collector is not assigned to this host.",
  assignment_expiry_past: "The end of an assignment must be in the future.",
  operation_identity_reused: "This request's ID was already used for something else. Reload the page and try again.",
  payload_too_large: "What was sent is too large.",
};

// describe turns an error into a sentence for the page. The server's code
// and request ID follow in brackets, for an administrator to look up.
export function describe(err: unknown): string {
  if (!(err instanceof ApiError)) return "Something went wrong.";
  const ref = (code: boolean) => {
    const parts = [code ? err.code : "", err.requestId ? `request ${err.requestId}` : ""].filter(Boolean);
    return parts.length ? ` (${parts.join(", ")})` : "";
  };
  switch (err.status) {
    case 0:
      return "The server could not be reached. Check the connection and try again.";
    case 401:
      return "Your session has ended.";
    case 403:
      if (err.code === "csrf_failed") return `The page's security check failed. Reload the page, or sign in again${ref(false)}.`;
      return `Your role does not allow this. Ask an administrator if you need it${ref(false)}.`;
    case 429:
      return `Too many requests at once. Wait a moment and try again${ref(false)}.`;
  }
  if (err.status >= 500) return `The server is unavailable. Try again shortly${ref(false)}.`;
  const sentence =
    sentences[err.code] ?? (err.status === 404 ? "That could not be found. It may have been removed." : "The server refused this request.");
  return `${sentence.replace(/\.$/, "")}${ref(true)}.`;
}
