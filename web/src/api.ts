// The operator API as the console uses it. Every request goes to this
// origin with the session cookie; errors carry only the server's bounded
// code and request ID, never request content.

import type { InstallSettings } from "./install";

export type Role = "viewer" | "analyst" | "operator" | "administrator";

export const roleRank: Record<Role, number> = { viewer: 1, analyst: 2, operator: 3, administrator: 4 };

export interface Session {
  subject: string;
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
  asOf: string;
}

// FindingFilters narrow and order the findings list; empty values are left out.
export interface FindingFilters {
  sort: "" | "asset" | "recent" | "oldest";
  state: string;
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
}

export interface AssetScope {
  scopeId: string;
  revision: number;
  selectorHandles: string[];
  detectors: string[];
  freshnessHours: number;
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

export async function getJSON<T>(path: string, query?: Record<string, string | undefined>, opts: { background?: boolean } = {}): Promise<T> {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined) params.set(k, v);
  }
  const qs = params.toString();
  let resp: Response;
  try {
    resp = await fetch(qs ? `${path}?${qs}` : path, {
      credentials: "same-origin",
      headers: opts.background ? { Accept: "application/json", [backgroundHeader]: "1" } : { Accept: "application/json" },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network_error", "");
  }
  if (!resp.ok) throw await errorFrom(resp);
  return (await resp.json()) as T;
}

// The server's token alphabet for names, handles, detectors and reasons.
const tokenPattern = /^[A-Za-z0-9_.:-]{1,96}$/;

export function isToken(s: string): boolean {
  return tokenPattern.test(s);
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
  session: () => getJSON<Session>("/auth/session"),
  coverage: () => getJSON<Coverage>("/v1/coverage"),
  findings: (filters: Partial<FindingFilters> = {}, cursor?: string) => {
    const query: Record<string, string | undefined> = { cursor, limit: "50" };
    for (const [k, v] of Object.entries(filters)) if (v) query[k] = v;
    return getJSON<Page<Finding>>("/v1/findings", query);
  },
  findingSummary: () => getJSON<FindingSummary>("/v1/findings/summary"),
  // Scans and collectors refresh on a timer; those reads are background.
  scan: (id: string, background = false) => getJSON<ScanStatus>(`/v1/scans/${seg(id)}`, undefined, { background }),
  scans: (filters: Partial<ScanFilters> = {}, cursor?: string, background = false) =>
    getJSON<Page<ScanStatus>>(
      "/v1/scans",
      { cursor, limit: "25", assetId: filters.assetId || undefined, state: filters.state || undefined },
      { background },
    ),
  collectors: (cursor?: string, background = false) => getJSON<Page<Collector>>("/v1/collectors", { cursor, limit: "50" }, { background }),
  assets: (cursor?: string) => getJSON<Page<Asset>>("/v1/assets", { cursor, limit: "25" }),
  registerAsset: (id: string, a: AssetInput) => send<Ack>("PUT", `/v1/assets/${seg(id)}`, a),
  reviseScope: (assetId: string, scopeId: string, sc: ScopeInput) => send<Ack>("PUT", `/v1/assets/${seg(assetId)}/scopes/${seg(scopeId)}`, sc),
  issueEnrollment: (assetId: string) => send<EnrollmentGrant>("POST", `/v1/assets/${seg(assetId)}/enrollments`),
  // Polled while the console waits for a collector: a background read.
  enrollment: (assetId: string, enrollmentId: string) =>
    getJSON<EnrollmentStatus>(`/v1/assets/${seg(assetId)}/enrollments/${seg(enrollmentId)}`, undefined, { background: true }),
  installSettings: () => getJSON<InstallSettings>("/v1/install"),
  revokeEnrollment: (assetId: string, enrollmentId: string) => send<Ack>("DELETE", `/v1/assets/${seg(assetId)}/enrollments/${seg(enrollmentId)}`),
  assign: (collectorId: string, assetId: string, expiresAt: string | null) =>
    send<Ack>("PUT", `/v1/collectors/${seg(collectorId)}/assignments/${seg(assetId)}`, { expiresAt }),
  unassign: (collectorId: string, assetId: string) => send<Ack>("DELETE", `/v1/collectors/${seg(collectorId)}/assignments/${seg(assetId)}`),
  setCollectorStatus: (collectorId: string, status: CollectorState, reasonCode: string) =>
    send<Ack>("PUT", `/v1/collectors/${seg(collectorId)}/status`, { status, reasonCode }),
};

// describe turns an error into a sentence for the page. Server codes are
// shown as they are, with the request ID an administrator can look up.
export function describe(err: unknown): string {
  if (!(err instanceof ApiError)) return "Something went wrong.";
  const ref = err.requestId ? ` (request ${err.requestId})` : "";
  switch (err.status) {
    case 0:
      return "The server could not be reached.";
    case 401:
      return "Your session has ended. Sign in again.";
    case 403:
      if (err.code === "csrf_failed") return `The session's write check failed; reload the page or sign in again${ref}.`;
      return `Your role does not allow this${ref}.`;
    case 404:
      return `Not found${ref}.`;
    case 429:
      return `Too many requests; wait a moment and try again${ref}.`;
    default:
      return err.status >= 500 ? `The server is unavailable; try again shortly${ref}.` : `The request was refused: ${err.code}${ref}.`;
  }
}
