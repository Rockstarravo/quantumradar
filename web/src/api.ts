// The operator API as the console uses it. Every request goes to this
// origin with the session cookie; errors carry only the server's bounded
// code and request ID, never request content.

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
  evidence: FindingEvidence | null;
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

export interface ScanStatus {
  id: string;
  assetId: string;
  state: string;
  outcome: string | null;
  projectedAt: string | null;
  projection: string | null;
  coverage: CoverageUnit[] | null;
}

export interface Collector {
  id: string;
  status: string;
  heartbeat: string | null;
  version: string;
  capabilities: string[];
  lastScanId: string | null;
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

export async function getJSON<T>(path: string, query?: Record<string, string | undefined>): Promise<T> {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined) params.set(k, v);
  }
  const qs = params.toString();
  let resp: Response;
  try {
    resp = await fetch(qs ? `${path}?${qs}` : path, {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network_error", "");
  }
  if (!resp.ok) throw await errorFrom(resp);
  return (await resp.json()) as T;
}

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
  findings: (cursor?: string) => getJSON<Page<Finding>>("/v1/findings", { cursor, limit: "50" }),
  scan: (id: string) => getJSON<ScanStatus>(`/v1/scans/${encodeURIComponent(id)}`),
  collectors: (cursor?: string) => getJSON<Page<Collector>>("/v1/collectors", { cursor, limit: "50" }),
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
      return `Your role cannot see this${ref}.`;
    case 404:
      return `Not found${ref}.`;
    case 429:
      return `Too many requests; wait a moment and try again${ref}.`;
    default:
      return err.status >= 500 ? `The server is unavailable; try again shortly${ref}.` : `The request was refused: ${err.code}${ref}.`;
  }
}
