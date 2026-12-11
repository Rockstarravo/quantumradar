import { afterEach, beforeEach, describe as group, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { App } from "./App";
import { summarize } from "./views/FindingsView";
import { steps, type Progress } from "./views/HomeView";
import { ApiError, csrfToken, describe, getJSON, isToken } from "./api";
import { usePoll } from "./usePoll";
import { words } from "./useAction";

type Reply = { status: number; body: unknown };

let replies: Record<string, Reply | ((url: string, init?: RequestInit) => Reply)>;
let requests: { url: string; init: RequestInit | undefined }[];

function json(status: number, body: unknown): Reply {
  return { status, body };
}

beforeEach(() => {
  replies = {};
  requests = [];
  window.location.hash = "";
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      requests.push({ url, init });
      const path = url.split("?")[0] ?? url;
      const r = replies[path];
      if (!r) return new Response(JSON.stringify({ code: "not_found", requestId: "req-1" }), { status: 404 });
      const reply = typeof r === "function" ? r(url, init) : r;
      return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "Content-Type": "application/json" } });
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const coverage = { expected: 8, registered: 7, complete: 4, partial: 1, failed: 1, stale: 1, unknown: 1, projectionFailed: 0, asOf: "2026-12-09T12:00:00Z" };

group("api", () => {
  it("reads the CSRF cookie among others", () => {
    expect(csrfToken("a=1; __Host-qr_csrf=tok=en; b=2")).toBe("tok=en");
    expect(csrfToken("a=1")).toBe("");
  });

  it("keeps only the server's code and request ID", async () => {
    replies["/v1/x"] = json(403, { code: "forbidden", requestId: "req-9", extra: "ignored" });
    const err = await getJSON("/v1/x").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(describe(err)).toBe("Your role does not allow this (request req-9).");
  });

  it("describes each kind of failure", () => {
    expect(describe(new ApiError(0, "network_error", ""))).toMatch(/could not be reached/);
    expect(describe(new ApiError(429, "rate_limited", "r"))).toMatch(/Too many requests/);
    expect(describe(new ApiError(503, "unavailable", "r"))).toMatch(/unavailable/);
    expect(describe(new ApiError(400, "invalid_cursor", "r"))).toBe("The request was refused: invalid_cursor (request r).");
    expect(describe(new Error("x"))).toBe("Something went wrong.");
    expect(describe(new ApiError(403, "csrf_failed", "r"))).toMatch(/write check failed.*request r/);
    expect(describe(new ApiError(409, "scope_revision_stale", "r"))).toBe("The request was refused: scope_revision_stale (request r).");
  });

  it("marks background reads so they do not count as activity", async () => {
    replies["/v1/collectors"] = json(200, { items: [] });
    await getJSON("/v1/collectors");
    await getJSON("/v1/collectors", undefined, { background: true });
    const sent = requests.map((r) => new Headers(r.init?.headers).get("QR-Background"));
    expect(sent).toEqual([null, "1"]);
  });

  it("reports an unreachable server", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("offline"))));
    const err = await getJSON("/v1/coverage").catch((e: unknown) => e);
    expect((err as ApiError).status).toBe(0);
  });
});

group("polling", () => {
  let visibility: DocumentVisibilityState;
  beforeEach(() => {
    vi.useFakeTimers();
    visibility = "visible";
    vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visibility);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });
  const show = (v: DocumentVisibilityState) => {
    visibility = v;
    document.dispatchEvent(new Event("visibilitychange"));
  };

  it("refreshes on an interval only while the tab is visible", () => {
    const refresh = vi.fn();
    const { unmount } = renderHook(() => usePoll(refresh, 10_000));
    vi.advanceTimersByTime(25_000);
    expect(refresh).toHaveBeenCalledTimes(2);
    show("hidden");
    vi.advanceTimersByTime(60_000);
    expect(refresh).toHaveBeenCalledTimes(2);
    // Shown again: one refresh at once, then the interval resumes.
    show("visible");
    expect(refresh).toHaveBeenCalledTimes(3);
    vi.advanceTimersByTime(10_000);
    expect(refresh).toHaveBeenCalledTimes(4);
    // A repeated "visible" event must not start a second timer.
    show("visible");
    vi.advanceTimersByTime(10_000);
    expect(refresh).toHaveBeenCalledTimes(6);
    unmount();
    vi.advanceTimersByTime(60_000);
    show("visible");
    expect(refresh).toHaveBeenCalledTimes(6);
  });

  it("does not start in a hidden tab or when disabled", () => {
    const refresh = vi.fn();
    visibility = "hidden";
    renderHook(() => usePoll(refresh, 10_000));
    vi.advanceTimersByTime(30_000);
    expect(refresh).not.toHaveBeenCalled();
    visibility = "visible";
    const off = vi.fn();
    renderHook(() => usePoll(off, 10_000, false));
    vi.advanceTimersByTime(30_000);
    expect(off).not.toHaveBeenCalled();
  });
});

group("console", () => {
  it("offers sign-in when there is no session", async () => {
    replies["/auth/session"] = json(401, { code: "unauthenticated", requestId: "r" });
    render(<App />);
    const link = await screen.findByRole("link", { name: "Sign in" });
    expect(link.getAttribute("href")).toBe("/auth/login");
  });

  it("shows coverage against the expected scopes, and only the sections a viewer may see", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, { ...coverage, projectionFailed: 2 });
    window.location.hash = "#/coverage";
    render(<App />);
    await screen.findByText("Complete");
    expect(screen.queryByRole("link", { name: "Collectors" })).toBeNull();
    expect(screen.getByRole("link", { name: "Coverage" }).getAttribute("aria-current")).toBe("page");
    const complete = screen.getByText("Complete").closest("tr");
    expect(complete?.textContent).toContain("4");
    expect(complete?.textContent).toContain("50%");
    expect(screen.getByRole("alert").textContent).toMatch(/2 sealed scans could not be projected/);
  });

  it("shows collectors to operators", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/collectors"] = json(200, {
      items: [{ id: "11111111-1111-4111-8111-111111111111", status: "active", heartbeat: null, version: "0.3.0", capabilities: ["x509-certificate:1"], lastScanId: null }],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    expect(await screen.findByText("x509-certificate:1")).toBeTruthy();
    expect(screen.getByText("never")).toBeTruthy();
  });

  it("pages through findings with the server's cursors", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    const finding = (n: number) => ({
      assetId: "11111111-1111-4111-8111-111111111111",
      scopeId: "22222222-2222-4222-8222-222222222222",
      fingerprint: `${n}`.repeat(64),
      state: "confirmed_removed",
      lastSeen: "2026-12-09T12:00:00Z",
      observationId: null,
      detector: "go-stdlib",
      evidenceType: "static_call",
      artifactKind: "source_file",
      identity: "RSA",
      firstSeen: "2026-12-01T12:00:00Z",
      evidence:
        n === 1
          ? {
              detectorVersion: "1",
              source: "git",
              confidence: "high",
              line: 42,
              algorithm: "RSA",
              purpose: null,
              keyBits: 2048,
              curve: null,
              library: "crypto/rsa",
              libraryVersion: null,
              observedAt: "2026-12-09T12:00:00Z",
            }
          : null,
    });
    replies["/v1/findings"] = (url: string) =>
      url.includes("cursor=c2") ? json(200, { items: [finding(2)], nextCursor: null }) : json(200, { items: [finding(1)], nextCursor: "c2" });
    window.location.hash = "#/findings";
    render(<App />);
    await screen.findByText("Page 1");
    expect(screen.getByText("confirmed removed")).toBeTruthy();
    expect(screen.getByText("RSA · 2048-bit · crypto/rsa · high confidence · line 42")).toBeTruthy();
    expect(screen.getByText(/source_file · go-stdlib · RSA/)).toBeTruthy();
    expect(document.querySelector('time[datetime="2026-12-01T12:00:00Z"]')).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText("Page 2");
    expect(screen.getByText("no longer kept")).toBeTruthy();
    await waitFor(() => expect(screen.getByRole("button", { name: "Next" }).hasAttribute("disabled")).toBe(true));
    expect(requests.some((r) => r.url === "/v1/findings?cursor=c2&limit=50")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Previous" }));
    await screen.findByText("Page 1");
  });

  it("checks a scan ID before asking the server, and shows unknown counts as unknown", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    const id = "33333333-3333-4333-8333-333333333333";
    replies[`/v1/scans/${id}`] = json(200, {
      id,
      assetId: "11111111-1111-4111-8111-111111111111",
      state: "sealed",
      outcome: "partial",
      projectedAt: null,
      projection: "pending",
      coverage: [{ detector: "go-stdlib", detectorVersion: "1", eligible: null, visited: 3, skipped: 0, inaccessible: 0, unsupported: 1, budgetExceeded: 0 }],
    });
    window.location.hash = "#/scan";
    render(<App />);
    const input = await screen.findByLabelText("Scan ID");
    fireEvent.change(input, { target: { value: "../v1/audit" } });
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
    expect(await screen.findByText(/A scan ID is a UUID/)).toBeTruthy();
    expect(requests.some((r) => r.url.startsWith("/v1/scans") || r.url.startsWith("/v1/audit"))).toBe(false);

    fireEvent.change(input, { target: { value: id.toUpperCase() } });
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
    expect(await screen.findByText("go-stdlib@1")).toBeTruthy();
    expect(screen.getByText("unknown")).toBeTruthy();
    expect(screen.getByText("partial")).toBeTruthy();
  });

  it("signs out with the CSRF token", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/auth/logout"] = json(200, {});
    vi.spyOn(document, "cookie", "get").mockReturnValue("__Host-qr_csrf=csrf-value");
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, hash: "", assign });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/"));
    const logout = requests.find((r) => r.url === "/auth/logout");
    expect(logout?.init?.method).toBe("POST");
    expect((logout?.init?.headers as Record<string, string>)["X-CSRF-Token"]).toBe("csrf-value");
  });

  it("explains server errors with the request ID", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(503, { code: "unavailable", requestId: "req-42" });
    window.location.hash = "#/coverage";
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toMatch(/unavailable.*req-42/);
    replies["/v1/coverage"] = json(200, coverage);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Complete")).toBeTruthy();
  });

  it("sums up only the evidence a detector reported", () => {
    const base = {
      detectorVersion: "1",
      source: "host",
      confidence: "medium",
      line: null,
      algorithm: null,
      purpose: null,
      keyBits: null,
      curve: null,
      library: null,
      libraryVersion: null,
      observedAt: "2026-12-09T12:00:00Z",
    };
    expect(summarize(base)).toBe("medium confidence");
    expect(summarize({ ...base, algorithm: "ECDSA", curve: "P-256", purpose: "signing" })).toBe("ECDSA · P-256 · signing · medium confidence");
    expect(summarize({ ...base, library: "openssl", libraryVersion: "3.0.13", line: 0 })).toBe("openssl 3.0.13 · medium confidence · line 0");
    expect(summarize({ ...base, keyBits: 0 })).toBe("0-bit · medium confidence");
  });

  it("checks tokens and splits lists as the server reads them", () => {
    expect(isToken("site:a-1_b.c")).toBe(true);
    expect(isToken("")).toBe(false);
    expect(isToken("a b")).toBe(false);
    expect(isToken("x".repeat(96))).toBe(true);
    expect(isToken("x".repeat(97))).toBe(false);
    expect(words(" etc, opt  var,,")).toEqual(["etc", "opt", "var"]);
  });
});

const assetA = "aaaaaaaa-0000-4000-8000-000000000001";
const scopeS = "bbbbbbbb-0000-4000-8000-000000000001";
const collectorC = "cccccccc-0000-4000-8000-000000000001";
const csrf = "csrf-value";

function writes() {
  return requests
    .filter((r) => r.init?.method && r.init.method !== "GET")
    .map((r) => ({
      method: r.init?.method,
      url: r.url,
      body: r.init?.body === undefined ? undefined : JSON.parse(r.init.body as string),
      headers: r.init?.headers as Record<string, string>,
    }));
}

group("fleet", () => {
  beforeEach(() => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(`__Host-qr_csrf=${csrf}`);
    let n = 0;
    vi.spyOn(crypto, "randomUUID").mockImplementation(() => `dddddddd-0000-4000-8000-00000000000${++n}` as `${string}-${string}-${string}-${string}-${string}`);
  });
  afterEach(() => vi.restoreAllMocks());

  const asset = {
    id: assetA,
    kind: "host",
    namespace: "site",
    externalIdentity: "host-1",
    displayHandle: "web-1",
    status: "expected",
    createdAt: "2026-12-01T00:00:00Z",
    retiredAt: null,
    scopes: [{ scopeId: scopeS, revision: 3, selectorHandles: ["etc"], detectors: ["x509"], freshnessHours: 24, origin: "api" }],
    scopesTruncated: false,
    collectors: [{ collectorId: collectorC, expiresAt: null }],
    collectorsTruncated: true,
  };
  const ack = (id: string, replayed = false) => json(200, { resourceId: id, replayed });

  it("is offered to operators only", async () => {
    replies["/auth/session"] = json(200, { subject: "an-1", role: "analyst" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    // An unknown or forbidden route falls back to Home.
    await screen.findByRole("heading", { name: "Get started" });
    expect(screen.queryByRole("link", { name: "Fleet" })).toBeNull();
    expect(requests.some((r) => r.url.startsWith("/v1/assets") || r.url.startsWith("/v1/collectors"))).toBe(false);
  });

  it("registers an asset once, with the same ID when sent again", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    expect(await screen.findByText(/etc → x509 · revision 3 · every 24 h/)).toBeTruthy();
    expect(screen.getByText("and more not shown")).toBeTruthy();
    fireEvent.click(screen.getByText("Register an asset"));
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(screen.getByRole("alert").textContent).toMatch(/Fix the marked fields/);
    expect(writes()).toEqual([]);

    fireEvent.change(screen.getByLabelText("Namespace"), { target: { value: "site" } });
    fireEvent.change(screen.getByLabelText("External identity"), { target: { value: "host-2" } });
    fireEvent.change(screen.getByLabelText("Display handle"), { target: { value: "web 2" } });
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(writes()).toEqual([]);
    fireEvent.change(screen.getByLabelText("Display handle"), { target: { value: "web-2" } });

    const path = "/v1/assets/dddddddd-0000-4000-8000-000000000001";
    replies[path] = json(503, { code: "unavailable", requestId: "req-7" });
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/unavailable.*req-7/);
    replies[path] = ack("dddddddd-0000-4000-8000-000000000001");
    const listed = requests.filter((r) => r.url.startsWith("/v1/assets?")).length;
    // Submitting twice (a double click, or Enter pressed twice) sends one request.
    const form = screen.getByRole("button", { name: "Register" }).closest("form") as HTMLFormElement;
    fireEvent.submit(form);
    fireEvent.submit(form);
    expect(await screen.findByText("Saved.")).toBeTruthy();
    const sent = writes();
    expect(sent.length).toBe(2);
    for (const w of sent) {
      expect(w).toMatchObject({ method: "PUT", url: path, body: { kind: "host", namespace: "site", externalIdentity: "host-2", displayHandle: "web-2" } });
      expect(w.headers["X-CSRF-Token"]).toBe(csrf);
      expect(w.headers["Content-Type"]).toBe("application/json");
    }
    await waitFor(() => expect(requests.filter((r) => r.url.startsWith("/v1/assets?")).length).toBe(listed + 1));
    // The next asset gets a new ID.
    expect((screen.getByLabelText("External identity") as HTMLInputElement).value).toBe("");
    fireEvent.change(screen.getByLabelText("External identity"), { target: { value: "host-3" } });
    fireEvent.change(screen.getByLabelText("Display handle"), { target: { value: "web-3" } });
    for (let i = 2; i <= 9; i++) replies[`/v1/assets/dddddddd-0000-4000-8000-00000000000${i}`] = ack("x");
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    await waitFor(() => expect(writes().length).toBe(3));
    expect(writes()[2]?.url).not.toBe(path);
    expect(writes()[2]?.body).toMatchObject({ externalIdentity: "host-3" });
  });

  it("revises a scope, assigns collectors and issues enrollments for one asset", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage web-1" }));

    // An existing scope is prefilled with the next revision.
    fireEvent.change(screen.getByLabelText("Scope to change"), { target: { value: scopeS } });
    expect((screen.getByLabelText("Revision") as HTMLInputElement).value).toBe("4");
    fireEvent.change(screen.getByLabelText("Detectors"), { target: { value: "x509, dpkg" } });
    replies[`/v1/assets/${assetA}/scopes/${scopeS}`] = ack(scopeS);
    fireEvent.click(screen.getByRole("button", { name: "Save revision" }));
    expect(await screen.findByText("Saved.")).toBeTruthy();
    expect(writes().at(-1)).toMatchObject({
      method: "PUT",
      url: `/v1/assets/${assetA}/scopes/${scopeS}`,
      body: { revision: 4, selectorHandles: ["etc"], detectors: ["x509", "dpkg"], freshnessHours: 24 },
    });

    // The open panel shows the reloaded asset.
    replies["/v1/assets"] = json(200, { items: [{ ...asset, scopes: [{ ...asset.scopes[0], revision: 4 }] }], nextCursor: null });
    fireEvent.click(screen.getByRole("button", { name: "Save revision" }));
    expect(await screen.findByRole("option", { name: "etc (revision 4)" })).toBeTruthy();

    // A new scope gets its own ID; a bad field sends nothing.
    fireEvent.change(screen.getByLabelText("Scope to change"), { target: { value: "new" } });
    fireEvent.change(screen.getByLabelText("Detectors"), { target: { value: "elf-needed" } });
    const none = writes().length;
    fireEvent.click(screen.getByRole("button", { name: "Add scope" }));
    expect(writes().length).toBe(none);
    fireEvent.change(screen.getByLabelText("Selector handles"), { target: { value: "opt" } });
    fireEvent.change(screen.getByLabelText("Detectors"), { target: { value: "elf-needed" } });
    fireEvent.change(screen.getByLabelText("Freshness (hours)"), { target: { value: "9000" } });
    const before = writes().length;
    fireEvent.click(screen.getByRole("button", { name: "Add scope" }));
    expect(writes().length).toBe(before);
    fireEvent.change(screen.getByLabelText("Freshness (hours)"), { target: { value: "48" } });
    // Every mocked ID answers, so the test learns which one the form chose.
    for (let i = 1; i <= 9; i++) replies[`/v1/assets/${assetA}/scopes/dddddddd-0000-4000-8000-00000000000${i}`] = ack(scopeS);
    fireEvent.click(screen.getByRole("button", { name: "Add scope" }));
    await waitFor(() => expect(writes().length).toBe(before + 1));
    expect(writes().at(-1)?.url).toMatch(new RegExp(`^/v1/assets/${assetA}/scopes/dddddddd-0000-4000-8000-00000000000\\d$`));
    expect(writes().at(-1)?.body).toEqual({ revision: 1, selectorHandles: ["opt"], detectors: ["elf-needed"], freshnessHours: 48 });

    // Assignments: the ID is checked first, then sent in canonical form.
    fireEvent.change(screen.getByLabelText("Collector ID"), { target: { value: "cccc" } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    expect(screen.getByText("Enter the collector's full ID.")).toBeTruthy();
    const other = "eeeeeeee-0000-4000-8000-000000000001";
    replies[`/v1/collectors/${other}/assignments/${assetA}`] = ack(assetA);
    fireEvent.change(screen.getByLabelText("Collector ID"), { target: { value: ` ${other.toUpperCase()} ` } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(writes().at(-1)?.url).toBe(`/v1/collectors/${other}/assignments/${assetA}`));
    expect(writes().at(-1)?.body).toEqual({ expiresAt: null });
    fireEvent.change(screen.getByLabelText("Until (optional)"), { target: { value: "2020-01-01T00:00" } });
    fireEvent.change(screen.getByLabelText("Collector ID"), { target: { value: other } });
    const n = writes().length;
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    expect(screen.getByText("The end must be in the future.")).toBeTruthy();
    expect(writes().length).toBe(n);
    const until = new Date(Date.now() + 86400000);
    const local = new Date(until.getTime() - until.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    fireEvent.change(screen.getByLabelText("Until (optional)"), { target: { value: local } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(writes().length).toBe(n + 1));
    expect(writes().at(-1)?.body).toEqual({ expiresAt: new Date(local).toISOString() });

    replies[`/v1/collectors/${collectorC}/assignments/${assetA}`] = ack(assetA, true);
    fireEvent.click(screen.getByRole("button", { name: `End assignment of ${collectorC}` }));
    expect(await screen.findByText("No change: it was already so.")).toBeTruthy();
    expect(writes().at(-1)).toMatchObject({ method: "DELETE", url: `/v1/collectors/${collectorC}/assignments/${assetA}`, body: undefined });

    // An enrollment's authorization is shown once and can be hidden or revoked.
    const enrollment = "ffffffff-0000-4000-8000-000000000001";
    replies[`/v1/assets/${assetA}/enrollments`] = json(201, { enrollmentId: enrollment, authorization: "secret-auth-1", expiresAt: "2026-12-12T00:00:00Z" });
    fireEvent.click(screen.getByRole("button", { name: "Issue an enrollment" }));
    expect(await screen.findByText("secret-auth-1")).toBeTruthy();
    const post = writes().at(-1);
    expect(post).toMatchObject({ method: "POST", url: `/v1/assets/${assetA}/enrollments`, body: undefined });
    expect(post?.headers["Content-Type"]).toBeUndefined();
    expect(post?.headers["X-CSRF-Token"]).toBe(csrf);
    fireEvent.click(screen.getByRole("button", { name: "Hide it" }));
    expect(screen.queryByText("secret-auth-1")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Issue an enrollment" }));
    await screen.findByText("secret-auth-1");
    replies[`/v1/assets/${assetA}/enrollments/${enrollment}`] = ack(enrollment);
    fireEvent.click(screen.getByRole("button", { name: "Revoke it" }));
    expect(await screen.findByText("The enrollment is revoked.")).toBeTruthy();
    expect(screen.queryByText("secret-auth-1")).toBeNull();
    expect(writes().at(-1)).toMatchObject({ method: "DELETE", url: `/v1/assets/${assetA}/enrollments/${enrollment}` });

    // The panel stays open while the list reloads, and closes on request.
    expect(screen.getByRole("heading", { name: /Manage web-1/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("heading", { name: /Manage web-1/ })).toBeNull();
  });

  it("changes a collector's status, and asks before revoking", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    const revoked = "cccccccc-0000-4000-8000-000000000002";
    replies["/v1/collectors"] = json(200, {
      items: [
        { id: collectorC, status: "active", heartbeat: null, version: "0.3.0", capabilities: [], lastScanId: null },
        { id: revoked, status: "revoked", heartbeat: null, version: "0.3.0", capabilities: [], lastScanId: null },
      ],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: `Change status of ${collectorC}` }));
    // A revoked collector cannot change again.
    expect(screen.queryByRole("button", { name: `Change status of ${revoked}` })).toBeNull();
    const select = screen.getByLabelText("New status") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["suspended", "revoked"]);

    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    expect(screen.getByText("Enter a reason code.")).toBeTruthy();
    expect(writes()).toEqual([]);
    const path = `/v1/collectors/${collectorC}/status`;
    replies[path] = ack(collectorC);
    fireEvent.change(screen.getByLabelText("Reason code"), { target: { value: "maintenance" } });
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    expect(await screen.findByText("Saved.")).toBeTruthy();
    expect(writes()).toMatchObject([{ method: "PUT", url: path, body: { status: "suspended", reasonCode: "maintenance" } }]);

    fireEvent.change(select, { target: { value: "revoked" } });
    fireEvent.click(screen.getByRole("button", { name: "Revoke for good" }));
    expect(screen.getByText("Confirm the revocation first.")).toBeTruthy();
    expect(writes().length).toBe(1);
    fireEvent.click(screen.getByLabelText(/can never upload again/));
    fireEvent.click(screen.getByRole("button", { name: "Revoke for good" }));
    await waitFor(() => expect(writes().length).toBe(2));
    expect(writes()[1]).toMatchObject({ method: "PUT", url: path, body: { status: "revoked", reasonCode: "maintenance" } });
    // Choosing another status again needs a fresh confirmation.
    fireEvent.change(select, { target: { value: "suspended" } });
    fireEvent.change(select, { target: { value: "revoked" } });
    expect((screen.getByLabelText(/can never upload again/) as HTMLInputElement).checked).toBe(false);
  });

  it("explains a refused write", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    replies[`/v1/collectors/${collectorC}/assignments/${assetA}`] = json(403, { code: "csrf_failed", requestId: "req-3" });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage web-1" }));
    fireEvent.click(screen.getByRole("button", { name: `End assignment of ${collectorC}` }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/write check failed.*req-3/);
  });
});

group("home", () => {
  const zero = { ...coverage, expected: 0, registered: 0, complete: 0, partial: 0, failed: 0, stale: 0, unknown: 0 };
  const none = { items: [], nextCursor: null };
  const hostA = {
    id: "aaaaaaaa-0000-4000-8000-000000000001",
    kind: "host" as const,
    namespace: "lab",
    externalIdentity: "web-1",
    displayHandle: "web-1",
    status: "active",
    createdAt: "2026-12-09T12:00:00Z",
    retiredAt: null,
    scopes: [],
    scopesTruncated: false,
    collectors: [],
    collectorsTruncated: false,
  };
  const collector = { id: "cccccccc-0000-4000-8000-000000000001", status: "active", heartbeat: null, version: "1", capabilities: [], lastScanId: null };
  const progress = (p: Partial<Progress>): Progress => ({ coverage: zero, findings: none, assets: none, collectors: none, ...p });
  const doneKeys = (p: Progress) => steps(p).filter((s) => s.done).map((s) => s.key);

  it("checks each step off from its own evidence", () => {
    expect(doneKeys(progress({}))).toEqual([]);
    expect(doneKeys(progress({ assets: { items: [hostA], nextCursor: null } }))).toEqual(["asset"]);
    const scoped = { ...hostA, scopes: [{ scopeId: "s", revision: 1, selectorHandles: ["etc"], detectors: ["x509"], freshnessHours: 24, origin: "operator" }] };
    expect(doneKeys(progress({ assets: { items: [scoped], nextCursor: null } }))).toEqual(["asset", "scope"]);
    // A collector without a scope leaves the scope step open.
    expect(doneKeys(progress({ assets: { items: [hostA], nextCursor: null }, collectors: { items: [collector], nextCursor: null } }))).toEqual([
      "asset",
      "collector",
    ]);
    expect(doneKeys(progress({ collectors: { items: [collector], nextCursor: null } }))).toEqual(["asset", "collector"]);
    expect(doneKeys(progress({ collectors: { items: [{ ...collector, lastScanId: "x" }], nextCursor: null } }))).toEqual(["asset", "scope", "collector", "scan"]);
  });

  it("lets later evidence prove earlier steps, so viewers get a true list", () => {
    // Viewers cannot list assets or collectors.
    const viewer = { assets: null, collectors: null };
    expect(doneKeys(progress({ ...viewer, coverage: { ...zero, expected: 1, registered: 1, unknown: 1 } }))).toEqual(["asset", "scope"]);
    for (const outcome of ["complete", "partial", "failed", "stale"] as const) {
      expect(doneKeys(progress({ ...viewer, coverage: { ...zero, expected: 1, registered: 1, [outcome]: 1 } }))).toEqual(["asset", "scope", "collector", "scan"]);
    }
    expect(doneKeys(progress({ ...viewer, findings: { items: [{} as never], nextCursor: null } }))).toHaveLength(5);
  });

  it("is the landing page and points an operator at the next step", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, zero);
    replies["/v1/findings"] = json(200, none);
    replies["/v1/assets"] = json(200, { items: [hostA], nextCursor: null });
    replies["/v1/collectors"] = json(200, none);
    render(<App />);
    expect((await screen.findByText(/steps done/)).textContent).toBe("1 of 5 steps done");
    expect(screen.getByRole("link", { name: "Home" }).getAttribute("aria-current")).toBe("page");
    const bar = screen.getByRole("progressbar");
    expect([bar.getAttribute("value"), bar.getAttribute("max")]).toEqual(["1", "5"]);
    const next = screen.getByRole("listitem", { current: "step" });
    expect(next.textContent).toMatch(/Choose what to scan.*next step/);
    expect(screen.getByRole("link", { name: "Add a scope" }).getAttribute("href")).toBe("#/fleet");
    // Only the next step has a button.
    expect(screen.queryByRole("link", { name: "Register a host" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Open findings" })).toBeNull();
  });

  it("tells a viewer who does the steps they cannot", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, zero);
    replies["/v1/findings"] = json(200, none);
    render(<App />);
    expect(await screen.findByText("An operator or administrator does this step.")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Register a host" })).toBeNull();
    expect(requests.some((r) => r.url.startsWith("/v1/assets") || r.url.startsWith("/v1/collectors"))).toBe(false);
  });

  it("lets a viewer open findings once a scan has run", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, { ...zero, expected: 1, registered: 1, complete: 1 });
    replies["/v1/findings"] = json(200, none);
    render(<App />);
    expect((await screen.findByRole("link", { name: "Open findings" })).getAttribute("href")).toBe("#/findings");
    expect(screen.queryByText("An operator or administrator does this step.")).toBeNull();
  });

  it("says so once everything is done", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [{}], nextCursor: null });
    render(<App />);
    expect(await screen.findByRole("heading", { name: "You are set up" })).toBeTruthy();
    expect(screen.queryByRole("progressbar")).toBeNull();
  });

  it("opens the registration form from its link", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, none);
    window.location.hash = "#/fleet/register";
    render(<App />);
    await screen.findByRole("button", { name: "Register a host" });
    const form = screen.getByText("Register an asset").closest("details");
    expect(form?.open).toBe(true);
    await waitFor(() => expect(document.activeElement?.tagName).toBe("SELECT"));
  });

  it("gives every empty page a next step", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, zero);
    replies["/v1/findings"] = json(200, none);
    replies["/v1/assets"] = json(200, none);
    replies["/v1/collectors"] = json(200, none);
    for (const [hash, name, href] of [
      ["#/coverage", "Get started", "#/home"],
      ["#/findings", "See what is left to set up", "#/home"],
      ["#/collectors", "Go to Fleet", "#/fleet"],
    ] as const) {
      window.location.hash = hash;
      render(<App />);
      expect((await screen.findByRole("link", { name })).getAttribute("href")).toBe(href);
      cleanup();
    }
    // On Fleet the button opens the form in place, every time it is used.
    window.location.hash = "#/fleet";
    render(<App />);
    const open = await screen.findByRole("button", { name: "Register a host" });
    const form = screen.getByText("Register an asset").closest("details")!;
    expect(form.open).toBe(false);
    fireEvent.click(open);
    expect(form.open).toBe(true);
    await waitFor(() => expect(document.activeElement?.tagName).toBe("SELECT"));
    form.open = false;
    fireEvent.click(open);
    expect(form.open).toBe(true);
  });
});
