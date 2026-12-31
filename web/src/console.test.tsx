import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe as group, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { filtersFrom, queryOf } from "./views/findingFilters";
import { searchDelayMs, summarize } from "./views/FindingsView";
import { steps, type Progress } from "./views/HomeView";
import { folderProblem, overlapping, policyJSON, selectorFlags, usualFolders } from "./hostScope";
import { ApiError, api, csrfToken, describe, getJSON, isDisplayName, isToken, logout as signOut, sentences, tidyName } from "./api";
import { usePoll } from "./usePoll";
import { useLoad } from "./useLoad";
import { installCommand, releasePattern, remaining, usableCA } from "./install";
import { FirstScan } from "./views/FirstScan";
import { Enrollment, pollMs, secretMs } from "./views/Enrollment";
import { OutcomeLine, useAction, words } from "./useAction";
import { listHash, partialReason, progressText, refreshMs, scanChips, scanFiltersFrom, scanGuidance } from "./views/ScanView";
import { capabilityLabel, filterLabel, stateFilter } from "./views/CollectorsView";
import { checkLink } from "./views/HealthView";
import { collectorAdvice, collectorStateLabel, collectorStateTone, droppedReasons, freshnessText, scheduleText, type CollectorFacts } from "./labels";
import { Status, relativeTime } from "./Status";
import { Drawer, ToastProvider, toastMs, useToast } from "./ui";
import { rememberPlace, safePlace, takePlace } from "./signin";
import { noteReason } from "./views/ScanNote";
import type { ScanNote, ScanStatus } from "./api";

type Reply = { status: number; body: unknown };

let replies: Record<string, Reply | ((url: string, init?: RequestInit) => Reply)>;
let requests: { url: string; init: RequestInit | undefined }[];

function json(status: number, body: unknown): Reply {
  return { status, body };
}

// healthy is what a collector with nothing stuck reports.
const healthy = {
  state: "healthy",
  spoolBytes: 0,
  scansWaiting: 0,
  oldestWaitingAt: null,
  lastError: null,
  scansDropped: { dropped: 0, expired: 0, damaged: 0, refused: 0 },
};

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

// expectLabelledByColumn checks a table: every cell carries its own column's
// heading, a row is named by its heading cell, and only a row's actions may
// go unlabelled.
// loadedTable waits for the rows: the table shows placeholders until then.
const loadedTable = async () => {
  await screen.findAllByRole("rowheader");
  return screen.getByRole("table");
};

function expectLabelledByColumn(table: HTMLElement) {
  const headings = [...table.querySelectorAll("thead th")].map((th) => th.textContent ?? "");
  const problems: string[] = [];
  for (const row of table.querySelectorAll("tbody tr")) {
    [...row.children].forEach((cell, i) => {
      const label = cell.getAttribute("data-label");
      const ok = cell.tagName === "TH" ? label === null : label === null ? cell.querySelector("button, a") !== null : label === headings[i];
      if (!ok) problems.push(`column ${i} ("${headings[i]}") labelled ${JSON.stringify(label)}`);
    });
  }
  expect(problems).toEqual([]);
}

const finding = (n: number, over: Record<string, unknown> = {}) => ({
  assetId: "11111111-1111-4111-8111-111111111111",
  scopeId: "22222222-2222-4222-8222-222222222222",
  fingerprint: `${n}`.repeat(64),
  state: "confirmed_removed",
  lastSeen: "2026-12-09T12:00:00Z",
  observationId: null,
  detector: "go-stdlib",
  evidenceType: "static_call",
  artifactKind: "source",
  identity: "RSA",
  firstSeen: "2026-12-01T12:00:00Z",
  assetName: "web-01",
  concerns: n === 1 ? ["weak_key"] : [],
  evidence:
    n === 1
      ? {
          detectorVersion: "1",
          source: "git",
          confidence: "high",
          line: 42,
          algorithm: "RSA",
          purpose: null,
          keyBits: 1024,
          curve: null,
          library: "crypto/rsa",
          libraryVersion: null,
          observedAt: "2026-12-09T12:00:00Z",
        }
      : null,
  assessment: null,
  rankingPending: true,
  ...over,
});

const coverage = {
  expected: 8,
  registered: 7,
  complete: 4,
  partial: 1,
  failed: 1,
  stale: 1,
  unknown: 1,
  projectionFailed: 0,
  asOf: "2026-12-09T12:00:00Z",
};

group("api", () => {
  it("reads the CSRF cookie among others", () => {
    expect(csrfToken("a=1; __Host-qr_csrf=tok=en; b=2")).toBe("tok=en");
    expect(csrfToken("a=1")).toBe("");
  });

  it("keeps only the server's code and request ID", async () => {
    replies["/v1/x"] = json(403, { code: "forbidden", requestId: "req-9", extra: "ignored" });
    const err = await getJSON("/v1/x").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(describe(err)).toBe("Your role does not allow this. Ask an administrator if you need it (request req-9).");
  });

  it("describes each kind of failure", () => {
    expect(describe(new ApiError(0, "network_error", ""))).toMatch(/could not be reached/);
    expect(describe(new ApiError(429, "rate_limited", "r"))).toMatch(/Too many requests/);
    expect(describe(new ApiError(503, "unavailable", "r"))).toMatch(/unavailable/);
    // Known refusals read as sentences, with the code kept for an administrator.
    expect(describe(new ApiError(400, "invalid_cursor", "r"))).toBe(
      "That page of results is out of date. Go back to the first page (invalid_cursor, request r).",
    );
    expect(describe(new ApiError(409, "scope_revision_stale", ""))).toBe(
      "This scope has changed since the page loaded. Reload and save again (scope_revision_stale).",
    );
    // A code a newer server adds still gets a sentence, and keeps its code.
    expect(describe(new ApiError(409, "brand_new_code", "r"))).toBe("The server refused this request (brand_new_code, request r).");
    expect(describe(new ApiError(404, "thing_gone", "r"))).toBe("That could not be found. It may have been removed (thing_gone, request r).");
    // Every sentence is a full sentence: a capital first and a full stop last.
    for (const s of Object.values(sentences)) expect(s).toMatch(/^[A-Z].*\.$/);
    expect(describe(new Error("x"))).toBe("Something went wrong.");
    expect(describe(new ApiError(403, "csrf_failed", "r"))).toMatch(/security check failed.*request r/);
  });

  it("marks background reads so they do not count as activity", async () => {
    replies["/v1/collectors"] = json(200, { items: [] });
    await getJSON("/v1/collectors");
    await getJSON("/v1/collectors", undefined, { background: true });
    const sent = requests.map((r) => new Headers(r.init?.headers).get("QR-Background"));
    expect(sent).toEqual([null, "1"]);
  });

  it("reports an unreachable server", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Promise.reject(new TypeError("offline"))),
    );
    const err = await getJSON("/v1/coverage").catch((e: unknown) => e);
    expect((err as ApiError).status).toBe(0);
  });
});

group("a read the server refuses for now", () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  // answer replies with each of these in turn, then with the last for good.
  const answer = (...turns: { status: number; after?: string }[]) => {
    const fetched = vi.fn(async (_url: string, _init?: RequestInit) => {
      const { status, after } = turns[Math.min(fetched.mock.calls.length, turns.length) - 1]!;
      const headers: Record<string, string> = after === undefined ? {} : { "Retry-After": after };
      return new Response(JSON.stringify(status === 200 ? { ok: true } : { code: "rate_limited", requestId: "r" }), { status, headers });
    });
    vi.stubGlobal("fetch", fetched);
    return fetched;
  };
  const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
  const refused = { status: 429, after: "1" };

  it("is read again by itself after the wait the server asks for", async () => {
    const fetched = answer({ status: 429, after: "3" }, { status: 200 });
    const got = getJSON("/v1/coverage", { a: "b" }, { background: true });
    await wait(2_999);
    expect(fetched).toHaveBeenCalledTimes(1);
    await wait(1);
    expect(await got).toEqual({ ok: true });
    expect(fetched).toHaveBeenCalledTimes(2);
    // The second read is the same as the first.
    expect(fetched.mock.calls[1]).toEqual(fetched.mock.calls[0]);
  });

  it("is given up after the second try", async () => {
    const fetched = answer(refused);
    const got = getJSON("/v1/coverage").catch((e: unknown) => e);
    await wait(60_000);
    const err = (await got) as ApiError;
    expect([err.status, err.code, err.requestId]).toEqual([429, "rate_limited", "r"]);
    expect(fetched).toHaveBeenCalledTimes(3);
  });

  it("never waits more than 5 seconds", async () => {
    const fetched = answer({ status: 429, after: "3600" }, { status: 200 });
    const got = getJSON("/v1/coverage");
    await wait(4_999);
    expect(fetched).toHaveBeenCalledTimes(1);
    await wait(1);
    expect(await got).toEqual({ ok: true });
  });

  it("waits a second when the server does not say how long, or not in seconds", async () => {
    for (const after of [undefined, "", "soon", "-4", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT"]) {
      const fetched = answer({ status: 429, ...(after === undefined ? {} : { after }) }, { status: 200 });
      const got = getJSON("/v1/coverage");
      await wait(999);
      expect([after, fetched.mock.calls.length]).toEqual([after, 1]);
      await wait(1);
      expect(await got).toEqual({ ok: true });
    }
  });

  it("is not read again for any other refusal, and a write never is", async () => {
    for (const status of [400, 401, 403, 404, 409, 500, 503]) {
      const fetched = answer({ status, after: "1" });
      const got = getJSON("/v1/coverage").catch((e: unknown) => e);
      await wait(60_000);
      expect(((await got) as ApiError).status).toBe(status);
      expect(fetched).toHaveBeenCalledTimes(1);
    }
    for (const write of [() => api.requestScan("a", "s"), () => api.revokeEnrollment("a", "e"), () => signOut()]) {
      const fetched = answer(refused);
      const got = write().catch((e: unknown) => e);
      await wait(60_000);
      expect(((await got) as ApiError).status).toBe(429);
      expect(fetched).toHaveBeenCalledTimes(1);
    }
  });

  it("shows the page as loading while it waits, then the page", async () => {
    answer(refused, { status: 200 });
    const { result } = renderHook(() => useLoad(api.coverage, "k"));
    await wait(999);
    expect(result.current[0]).toEqual({ state: "loading" });
    await wait(1);
    expect(result.current[0]).toEqual({ state: "ok", value: { ok: true } });
  });

  it("shows the error and Try again once it has given up", async () => {
    answer(refused);
    render(<App />);
    await wait(1_999);
    expect(screen.queryByRole("alert")).toBeNull();
    await wait(1);
    expect(screen.getByRole("alert").textContent).toMatch(/Too many requests at once/);
    expect(screen.getByRole("button", { name: "Try again" })).toBeTruthy();
  });

  it("does nothing more once the page is left, or reads something else", async () => {
    let fetched = answer(refused);
    const left = renderHook(() => useLoad(api.coverage, "k"));
    await wait(500);
    left.unmount();
    expect(vi.getTimerCount()).toBe(0);
    await wait(60_000);
    expect(fetched).toHaveBeenCalledTimes(1);
    // Left before the refusal arrives: it does not start to wait.
    const early = renderHook(() => useLoad(api.coverage, "k"));
    early.unmount();
    await wait(60_000);
    expect(fetched).toHaveBeenCalledTimes(2);

    fetched = answer(refused, { status: 200 });
    const moved = renderHook(({ id }) => useLoad((o) => api.scan(id, o), id), { initialProps: { id: "one" } });
    await wait(500);
    moved.rerender({ id: "two" });
    await wait(60_000);
    expect(fetched.mock.calls.map(([url]) => url)).toEqual(["/v1/scans/one", "/v1/scans/two"]);
  });

  it("stops asking after an enrollment once its page is left", async () => {
    const fetched = answer(refused);
    const page = render(<Enrollment assetId="a" />);
    await wait(500);
    page.unmount();
    await wait(60_000);
    expect(fetched.mock.calls.map(([url]) => url)).toEqual(["/v1/install"]);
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

  it("remembers only plain console places for after sign-in", () => {
    for (const ok of [
      "#/home",
      "#/scan/33333333-3333-4333-8333-333333333333",
      "#/fleet/add",
      "#/findings?q=web+1&severity=high&sort=-lastSeen",
      "#/scan?assetId=11111111-1111-4111-8111-111111111111&state=expired",
      "#/findings?q=%E2%9C%93*",
    ])
      expect({ place: ok, safe: safePlace(ok) }).toEqual({ place: ok, safe: true });
    for (const bad of [
      "",
      "#",
      "#/",
      "javascript:alert(1)",
      "https://evil.example/#/home",
      "#//evil.example",
      "#/scan/../../auth/logout",
      "#/Scan",
      "#/findings?q=<script>",
      "#/findings?q=a b",
      "#/scan/a/b",
      `#/findings?q=${"a".repeat(512)}`,
    ])
      expect({ place: bad, safe: safePlace(bad) }).toEqual({ place: bad, safe: false });

    // At most 512 characters.
    const longest = `#/findings?q=${"a".repeat(512 - "#/findings?q=".length)}`;
    expect([safePlace(longest), safePlace(`${longest}a`)]).toEqual([true, false]);

    window.location.hash = "#/fleet/add";
    rememberPlace();
    expect(takePlace()).toBe("#/fleet/add");
    expect(takePlace()).toBe("");
    // A tampered store is never followed, and an unsafe place is not kept.
    sessionStorage.setItem("qr-return", "javascript:alert(1)");
    expect(takePlace()).toBe("");
    sessionStorage.setItem("qr-return", "#/home");
    window.location.hash = "";
    rememberPlace();
    expect(takePlace()).toBe("");
    // Without storage, sign-in still works: it just lands on Home.
    const denied = () => {
      throw new Error("denied");
    };
    vi.stubGlobal("sessionStorage", { getItem: denied, setItem: denied, removeItem: denied });
    window.location.hash = "#/home";
    expect(() => rememberPlace()).not.toThrow();
    expect(takePlace()).toBe("");
  });

  it("comes back to the same page after signing in again", async () => {
    const noNavigation = (e: Event) => e.preventDefault();
    document.addEventListener("click", noNavigation, { capture: true });
    try {
      const scan = "#/scan/33333333-3333-4333-8333-333333333333";
      window.location.hash = scan;
      replies["/auth/session"] = json(401, { code: "unauthenticated", requestId: "r" });
      const before = render(<App />);
      fireEvent.click(await screen.findByRole("link", { name: "Sign in" }));
      before.unmount();

      // The provider sends the browser back to "/", with no fragment.
      window.location.hash = "";
      await vi.waitFor(() => expect(window.location.hash).toBe(""));
      replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
      replies["/v1/scans/33333333-3333-4333-8333-333333333333"] = json(404, { code: "scan_not_found", requestId: "r" });
      render(<App />);
      await vi.waitFor(() => expect(window.location.hash).toBe(scan));
      expect(await screen.findByRole("heading", { name: "Scan" })).toBeTruthy();
      expect(sessionStorage.getItem("qr-return")).toBeNull();
      // It starts on the scan: Home never rendered, so its data was never asked for.
      expect(requests.filter((r) => r.url.startsWith("/v1/")).map((r) => r.url)).toEqual(["/v1/scans/33333333-3333-4333-8333-333333333333"]);
      cleanup();

      // A link opened to a particular page wins over the remembered place.
      sessionStorage.setItem("qr-return", scan);
      window.location.hash = "#/coverage";
      replies["/v1/coverage"] = json(200, coverage);
      render(<App />);
      await screen.findByText("Complete");
      expect(window.location.hash).toBe("#/coverage");
      expect(sessionStorage.getItem("qr-return")).toBeNull();
    } finally {
      document.removeEventListener("click", noNavigation, { capture: true });
    }
  });

  it("offers a way back in, keeping the place, when the session ends on a page or during a save", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = json(401, { code: "unauthenticated", requestId: "r" });
    window.location.hash = "#/collectors";
    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/Your session has ended/);
    expect(within(alert).getByRole("link", { name: "Sign in again" }).getAttribute("href")).toBe("/auth/login");
    expect(within(alert).queryByRole("button", { name: "Try again" })).toBeNull();
    fireEvent.click(within(alert).getByRole("link", { name: "Sign in again" }), { cancelable: true });
    expect(sessionStorage.getItem("qr-return")).toBe("#/collectors");
    sessionStorage.clear();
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
    expectLabelledByColumn(screen.getByRole("table"));
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toMatch(/^The findings could not be updated from 2 finished scans\. They are marked “Findings not updated” in Scans/);
    expect(within(alert).getByRole("link", { name: "Open Scans" }).getAttribute("href")).toBe("#/scan");
  });

  it("shows collectors to operators", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/collectors"] = json(200, {
      items: [
        {
          id: "11111111-1111-4111-8111-111111111111",
          status: "active",
          heartbeat: null,
          version: "0.3.0",
          capabilities: ["x509-certificate:1"],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
      ],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    // Detectors and statuses in words; the exact report stays on hover.
    expect((await screen.findByText("Certificates")).getAttribute("title")).toBe("x509-certificate:1");
    expect(screen.getByText("Active")).toBeTruthy();
    expect(screen.getByText("never")).toBeTruthy();
  });

  const summary = {
    total: 12,
    new: 3,
    changed: 1,
    stale: 2,
    weakKeys: 4,
    legacyAlgorithms: 1,
    byAlgorithm: [
      { key: "RSA", count: 7 },
      { key: "EC", count: 5 },
    ],
    byAsset: [{ key: "11111111-1111-4111-8111-111111111111", name: "web-01", count: 12 }],
    byPriority: [
      { key: "high", count: 5 },
      { key: "medium", count: 6 },
      { key: "low", count: 1 },
      { key: "unknown", count: 0 },
      { key: "pending", count: 0 },
    ],
    byHeadline: [
      { key: "broken", count: 1 },
      { key: "disallowed", count: 4 },
      { key: "deprecated", count: 2 },
      { key: "acceptable", count: 5 },
      { key: "unknown", count: 0 },
      { key: "pending", count: 0 },
    ],
    hosts: { affected: 21, total: 34 },
    rulesVersion: "2026.12.1",
    asOf: "2026-12-09T12:00:00Z",
  };
  // openRow opens a finding from the button that names its row.
  const openRow = (row: HTMLElement) => fireEvent.click(within(within(row).getByRole("rowheader")).getByRole("button"));
  const findingsQuery = () =>
    requests
      .filter((r) => r.url.startsWith("/v1/findings?"))
      .map((r) => new URLSearchParams(r.url.split("?")[1]))
      .at(-1);

  it("pages through findings with the server's cursors, in plain words", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = (url: string) =>
      url.includes("cursor=c2") ? json(200, { items: [finding(2)], nextCursor: null }) : json(200, { items: [finding(1)], nextCursor: "c2" });
    window.location.hash = "#/findings";
    render(<App />);
    await screen.findByText("Page 1");
    expect(screen.getByText("21 of 34 hosts have a current finding that a source rates broken, disallowed or deprecated.")).toBeTruthy();
    expect(screen.getByText("Priority is what to fix first. Rating is what a standards body says about the algorithm today.")).toBeTruthy();
    const headings = within(screen.getByRole("table")).getAllByRole("columnheader");
    expect(headings.map((h) => h.textContent)).toEqual(["Priority", "Rating", "Finding", "Host", "State", "Last seen"]);
    expect(within(screen.getByRole("table")).getByText("Removed")).toBeTruthy();
    // The finding says what it is; everything the evidence says is on hover.
    expect(screen.getByRole("rowheader").textContent).toBe("RSA 1024-bit Source code, line 42");
    expect(screen.getByTitle("RSA · 1024-bit · crypto/rsa · high confidence · line 42")).toBeTruthy();
    expect(screen.getAllByText("web-01").length).toBeGreaterThan(0);
    expectLabelledByColumn(screen.getByRole("table"));
    // Current findings, most severe rating first, are the default.
    expect(findingsQuery()?.toString()).toBe("limit=50&sort=rating&state=current");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText("Page 2");
    expect(screen.getByTitle("The evidence is no longer kept.").textContent).toBe("Source code");
    expect(within(screen.getByRole("table")).getByText("Not rated yet")).toBeTruthy();
    await waitFor(() => expect(screen.getByRole("button", { name: "Next" }).hasAttribute("disabled")).toBe(true));
    expect(findingsQuery()?.get("cursor")).toBe("c2");
    fireEvent.click(screen.getByRole("button", { name: "Previous" }));
    await screen.findByText("Page 1");
  });

  it("narrows findings from the summary cards, the filters and the address", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(1)], nextCursor: "c2" });
    window.location.hash = "#/findings";
    render(<App />);
    const high = await screen.findByRole("button", { name: /5\s*High/ });
    expect(high.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(high);
    await waitFor(() => expect(findingsQuery()?.get("priority")).toBe("high"));
    expect(high.getAttribute("aria-pressed")).toBe("true");
    // Pressing it again takes the filter off.
    fireEvent.click(high);
    await waitFor(() => expect(findingsQuery()?.has("priority")).toBe(false));
    // The choices say how many current findings each has.
    expect(within(screen.getByLabelText("Concern")).getByRole("option", { name: "Weak key (4)" })).toBeTruthy();
    expect(within(screen.getByLabelText("Show")).getByRole("option", { name: "Current (12)" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Concern"), { target: { value: "weak_key" } });
    await waitFor(() => expect(findingsQuery()?.get("concern")).toBe("weak_key"));
    expect(window.location.hash).toBe("#/findings?concern=weak_key");

    // Moving to the next page, then changing a filter, starts again at page 1.
    fireEvent.click(await screen.findByRole("button", { name: "Next" }));
    await screen.findByText("Page 2");
    expect(within(screen.getByLabelText("Algorithm")).getByRole("option", { name: "EC (5)" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Algorithm"), { target: { value: "EC" } });
    await screen.findByText("Page 1");
    await waitFor(() => expect(findingsQuery()?.get("algorithm")).toBe("EC"));
    expect(findingsQuery()?.has("cursor")).toBe(false);

    fireEvent.change(screen.getByLabelText("Host"), { target: { value: summary.byAsset[0]!.key } });
    fireEvent.change(screen.getByLabelText("Sort by"), { target: { value: "recent" } });
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "" } });
    await waitFor(() => expect(findingsQuery()?.get("sort")).toBe("recent"));
    const q = findingsQuery()!;
    expect(q.get("assetId")).toBe(summary.byAsset[0]!.key);
    expect(q.has("state")).toBe(false);
    expect(window.location.hash).toBe(`#/findings?sort=recent&state=&assetId=${summary.byAsset[0]!.key}&algorithm=EC&concern=weak_key`);

    fireEvent.click(screen.getByRole("button", { name: "Remove filter Algorithm: EC" }));
    await waitFor(() => expect(findingsQuery()?.has("algorithm")).toBe(false));
    expect(findingsQuery()?.get("concern")).toBe("weak_key");
    expect(findingsQuery()?.get("sort")).toBe("recent");
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(window.location.hash).toBe("#/findings?sort=recent"));
    expect(screen.queryByRole("button", { name: "Clear filters" })).toBeNull();

    // A link from elsewhere replaces the filters.
    act(() => {
      window.location.hash = "#/findings?concern=legacy_algorithm";
    });
    await waitFor(() => expect(findingsQuery()?.get("concern")).toBe("legacy_algorithm"));
    expect(findingsQuery()?.get("sort")).toBe("rating");
    expect((screen.getByLabelText("Concern") as HTMLSelectElement).value).toBe("legacy_algorithm");
  });

  it("filters by rating and priority together, clears them one by one, and keeps them through a reload", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(1)], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    const rating = await screen.findByLabelText<HTMLSelectElement>("Rating");
    await within(rating).findByRole("option", { name: "Disallowed (4)" });
    expect([...rating.options].map((o) => o.textContent)).toEqual([
      "Any",
      "Broken (1)",
      "Disallowed (4)",
      "Deprecated (2)",
      "Acceptable (5)",
      "Can't tell (0)",
      "Not rated yet (0)",
    ]);
    fireEvent.change(rating, { target: { value: "disallowed" } });
    fireEvent.change(screen.getByLabelText("Priority"), { target: { value: "high" } });
    await waitFor(() => expect(findingsQuery()?.toString()).toBe("limit=50&sort=rating&state=current&priority=high&rating=disallowed"));
    expect(window.location.hash).toBe("#/findings?priority=high&rating=disallowed");

    // A reload reads both back from the address.
    cleanup();
    requests = [];
    render(<App />);
    await loadedTable();
    await waitFor(() => expect([findingsQuery()?.get("priority"), findingsQuery()?.get("rating")]).toEqual(["high", "disallowed"]));
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Rating: Disallowed" }));
    await waitFor(() => expect(findingsQuery()?.has("rating")).toBe(false));
    expect(findingsQuery()?.get("priority")).toBe("high");
    expect(screen.queryByRole("button", { name: "Remove filter Rating: Disallowed" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Priority: High" }));
    await waitFor(() => expect(window.location.hash).toBe("#/findings"));
  });

  it("searches once typing pauses", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
      replies["/v1/findings/summary"] = json(200, summary);
      replies["/v1/findings"] = (url: string) =>
        url.includes("q=") ? json(200, { items: [finding(1)], nextCursor: "c2" }) : json(200, { items: [], nextCursor: null });
      window.location.hash = "#/findings";
      render(<App />);
      const box = await screen.findByLabelText("Search");
      await screen.findByText(/No findings yet/);
      const before = requests.length;
      fireEvent.change(box, { target: { value: "op" } });
      fireEvent.change(box, { target: { value: "openssl " } });
      act(() => vi.advanceTimersByTime(searchDelayMs - 1));
      expect(requests.length).toBe(before);
      act(() => vi.advanceTimersByTime(1));
      await waitFor(() => expect(findingsQuery()?.get("q")).toBe("openssl"));
      expect(requests.filter((r) => r.url.startsWith("/v1/findings?")).length).toBe(2);
      // What was typed stays as typed, trailing space and all.
      expect((box as HTMLInputElement).value).toBe("openssl ");
      // Paging a search is not undone by the search box.
      fireEvent.click(await screen.findByRole("button", { name: "Next" }));
      await screen.findByText("Page 2");
      act(() => vi.advanceTimersByTime(searchDelayMs * 3));
      expect(screen.getByText("Page 2")).toBeTruthy();
      // A search that finds nothing says so, rather than pointing to setup.
      fireEvent.change(box, { target: { value: "nothing-here" } });
      replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
      act(() => vi.advanceTimersByTime(searchDelayMs));
      expect(await screen.findByText("No findings match these filters.")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("opens a link's filters, and ignores what it does not know", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(500, { code: "unavailable", requestId: "r1" });
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    window.location.hash = "#/findings?concern=legacy_algorithm&sort=bogus&x=1&q=" + "a".repeat(150);
    render(<App />);
    await screen.findByText("No findings match these filters.");
    const q = findingsQuery()!;
    expect(q.get("concern")).toBe("legacy_algorithm");
    expect(q.get("sort")).toBe("rating");
    expect(q.has("x")).toBe(false);
    expect(q.get("q")).toHaveLength(100);
    // The summary failing leaves the list usable, with a retry.
    expect(screen.getByRole("alert").textContent).toMatch(/unavailable/);
    expect(filtersFrom("state=").state).toBe("");
    expect(queryOf(filtersFrom(""))).toBe("");
  });

  it("shows a finding's details in a drawer that keeps and returns focus", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(1, { observationId: "33333333-3333-4333-8333-333333333333" })], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    const opener = await screen.findByRole("button", { name: "RSA 1024-bit Source code, line 42" });
    opener.focus();
    fireEvent.click(opener);
    const dialog = screen.getByRole("dialog", { name: "RSA 1024-bit on web-01" });
    expect(document.activeElement?.textContent).toBe("RSA 1024-bit on web-01");
    const d = within(dialog);
    expect(d.getByText("1024 bits")).toBeTruthy();
    expect(d.getByText("a Git repository")).toBeTruthy();
    expect(d.getByText("Go crypto calls")).toBeTruthy();
    // IDs and versions wait in the technical details, closed at first.
    const technical = d.getByText("Technical details").closest("details")!;
    expect(technical.open).toBe(false);
    expect(within(technical).getByText("go-stdlib, version 1")).toBeTruthy();
    expect(within(technical).getByTitle("1".repeat(64))).toBeTruthy();
    expect(within(technical).getByTitle("33333333-3333-4333-8333-333333333333")).toBeTruthy();
    expect(d.getByText(/under 2048 bits/)).toBeTruthy();
    // Tab stays inside: from the last control, the closed technical details,
    // back to the first. The controls hidden in them are left out.
    const first = d.getAllByRole("button")[0]!;
    const last = technical.querySelector("summary")!;
    last.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(first);
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(last);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(opener);

    // Close, and a click on the backdrop, close it too.
    fireEvent.click(opener);
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(opener);
    fireEvent.mouseDown(screen.getByRole("dialog"));
    expect(screen.queryByRole("dialog")).not.toBeNull();
    fireEvent.mouseDown(document.querySelector("[data-backdrop]")!);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  // The assessment of a 4096-bit RSA certificate on a host nobody has
  // described, as the worker stores it.
  const rsaAssessment = {
    priority: "medium",
    exposure: "vulnerable",
    classical: "acceptable",
    purposes: ["signature", "key_transport"],
    assumed: true,
    assumedFacts: ["confidentialityYears", "purpose"],
    reasonCodes: ["quantum_vulnerable_signature", "shor_factoring", "transition_by_2035"],
    missingFacts: [],
    citations: ["https://csrc.nist.gov/pubs/ir/8547/final"],
    recommendations: [
      { code: "replace_with", purpose: "signature", algorithms: ["ML-DSA", "SLH-DSA"] },
      { code: "replace_with", purpose: "authentication", algorithms: ["ML-DSA", "SLH-DSA"] },
      { code: "replace_with", purpose: "key_transport", algorithms: ["ML-KEM"] },
      { code: "replace_with", purpose: "encryption", algorithms: ["ML-KEM"] },
    ],
    deadlines: [
      { code: "nist_deprecated_after", date: "2030-12-31" },
      { code: "nist_disallowed_after", date: "2035-12-31" },
      { code: "us_federal_move_by", purpose: "key_exchange", date: "2030-12-31" },
      { code: "us_federal_move_by", purpose: "signature", date: "2031-12-31" },
    ],
    context: { sensitivity: "unknown", confidentialityYears: 2, exposure: "internet", criticality: "unknown", revision: 0 },
    ruleId: "rsa-2048-and-up",
    rulesetVersion: "2026.12.1",
    rulesetDigest: "sha256:" + "a".repeat(64),
    policyVersion: "1",
    contextRevision: 0,
  };

  it("shows each finding's priority, filters by it, and counts by it", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, {
      ...summary,
      byPriority: summary.byPriority.map((c) => (c.key === "pending" ? { ...c, count: 2 } : c)),
    });
    replies["/v1/findings"] = json(200, {
      items: [
        finding(1, { assessment: { ...rsaAssessment, priority: "high", assumed: false, assumedFacts: [] }, rankingPending: false }),
        finding(2, { assessment: rsaAssessment, rankingPending: true, fingerprint: "2".repeat(64) }),
        finding(3, { fingerprint: "3".repeat(64) }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/findings";
    render(<App />);
    const table = await loadedTable();
    const rows = within(table).getAllByRole("row");
    expect(within(rows[1]!).getByText("High").dataset.priority).toBe("high");
    expect(within(rows[1]!).queryByText("assumed")).toBeNull();
    expect(within(rows[2]!).getByText("Medium")).toBeTruthy();
    expect(within(rows[2]!).getByText("assumed").getAttribute("title")).toBe(
      "Rests on a default for how long the host's data must stay secret, what the key is used for.",
    );
    expect(within(rows[2]!).getByText("updating")).toBeTruthy();
    expect(within(rows[3]!).getByText("Not ranked yet")).toBeTruthy();

    // The cards count by priority; the pending card shows while the worker catches up.
    const cards = screen.getByRole("group", { name: "Current findings by priority" });
    expect(
      within(cards)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["5High", "6Medium", "1Low", "0Unknown", "2Not ranked yet"]);
    fireEvent.click(within(cards).getByRole("button", { name: /High/ }));
    await waitFor(() => expect(findingsQuery()?.get("priority")).toBe("high"));
    expect(window.location.hash).toBe("#/findings?priority=high");
    expect((screen.getByLabelText("Priority") as HTMLSelectElement).value).toBe("high");
    fireEvent.change(screen.getByLabelText("Priority"), { target: { value: "pending" } });
    await waitFor(() => expect(findingsQuery()?.get("priority")).toBe("pending"));
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Priority: Not ranked yet" }));
    await waitFor(() => expect(findingsQuery()?.has("priority")).toBe(false));
    fireEvent.change(screen.getByLabelText("Sort by"), { target: { value: "asset" } });
    await waitFor(() => expect(window.location.hash).toBe("#/findings?sort=asset"));
    expect(screen.queryByRole("button", { name: "Clear filters" })).toBeNull();
  });

  it("explains a priority: why, what to move to, by when, and what it assumed", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(1, { assessment: rsaAssessment, rankingPending: false })], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "RSA 1024-bit Source code, line 42" }));
    const d = within(screen.getByRole("dialog"));
    expect(d.getByText("Vulnerable to a quantum computer")).toBeTruthy();
    expect(d.getByText("Acceptable today")).toBeTruthy();
    expect(d.getByText("signatures, key transport")).toBeTruthy();
    // It opens with the risk and what to do, before why.
    expect(d.getByText("A quantum computer could forge its signatures.")).toBeTruthy();
    expect(d.getAllByRole("heading").map((h) => h.textContent)).toEqual([
      "RSA 1024-bit on web-01",
      "What to do",
      "Why this priority",
      "Assumed",
      "Deadlines",
      "Sources",
      "Why this rating",
      "Exposure",
      "Evidence",
    ]);
    expect(d.getByText("Assumed: The internet can reach it")).toBeTruthy();
    expect(d.getByText("Assumed: 2 years")).toBeTruthy();
    expect(d.getByText("NIST plans to retire it by 2035 (IR 8547).")).toBeTruthy();
    // Advice for the uses this finding has, not for every use of RSA.
    expect(d.getByText("Move for signatures to ML-DSA or SLH-DSA.")).toBeTruthy();
    expect(d.getByText(/^Move key transport to key establishment with ML-KEM\. ML-KEM sets up a shared key/)).toBeTruthy();
    expect(d.queryByText(/^Move encryption to/)).toBeNull();
    // Two pieces of advice, one reminder.
    expect(d.getAllByText("Before you remove this, check which clients still use it.")).toHaveLength(1);
    expect(d.getByText("NIST deprecates it after 31 December 2030.")).toBeTruthy();
    expect(d.getByText("NIST disallows it after 31 December 2035.")).toBeTruthy();
    expect(d.getByText("Designated US federal systems must move key exchange by 31 December 2030.")).toBeTruthy();
    expect(d.getByText("Designated US federal systems must move signatures by 31 December 2031.")).toBeTruthy();
    expect(d.getByText("Deadlines are shown for planning. They never change the priority.")).toBeTruthy();
    expect(d.getByText(/Nobody has said how long the host's data must stay secret, or what the key is used for/).textContent).toMatch(
      /set this host's details in Fleet/,
    );
    const source = d.getByRole("link", { name: "https://csrc.nist.gov/pubs/ir/8547/final" });
    expect(source.getAttribute("rel")).toBe("noopener noreferrer");
    expect(d.getByText("Ranked by rule rsa-2048-and-up in rules 2026.12.1, policy 1, host details not set.")).toBeTruthy();
    expect(d.queryByText("Would help to know")).toBeNull();
  });

  it("names a resistant use's rules release, and shows codes it does not know as they are", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    const resistant = {
      ...rsaAssessment,
      priority: "low",
      exposure: "resistant",
      purposes: [],
      assumed: false,
      assumedFacts: [],
      reasonCodes: ["nist_pqc_standard", "brand_new_reason"],
      missingFacts: ["keyBits", "made_up_fact"],
      citations: [],
      recommendations: [{ code: "future_advice", algorithms: ["X"] }],
      deadlines: [{ code: "future_deadline", purpose: "signature", date: "2040-01-02" }],
      contextRevision: 4,
    };
    replies["/v1/findings"] = json(200, { items: [finding(1, { assessment: resistant, rankingPending: false })], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "RSA 1024-bit Source code, line 42" }));
    const d = within(screen.getByRole("dialog"));
    expect(d.getByText("Resistant under current NIST standards, as of rules 2026.12.1")).toBeTruthy();
    expect(d.getByText("A NIST post-quantum standard.")).toBeTruthy();
    expect(d.getByText("brand_new_reason")).toBeTruthy();
    expect(d.getByText("the key size")).toBeTruthy();
    expect(d.getByText("made_up_fact")).toBeTruthy();
    expect(d.getByText("future_advice: X")).toBeTruthy();
    expect(d.getByText("future_deadline (signature): 2 January 2040")).toBeTruthy();
    expect(d.getByText(/host details revision 4\.$/)).toBeTruthy();
    expect(d.queryByText("Assumed")).toBeNull();
    expect(d.queryByText("Used for")).toBeNull();
  });

  // F6 and F5: a TLS version alone is Low with a neutral tooltip and says
  // what still needs verifying; a key size the name states is shown as such.
  it("never calls a TLS version alone safe, and shows a key size from the name", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    const tls = {
      ...rsaAssessment,
      priority: "low",
      exposure: "not_applicable",
      purposes: ["other"],
      assumed: false,
      assumedFacts: [],
      reasonCodes: ["version_recorded_needs_verification", "protocol_version_informational"],
      missingFacts: ["key_exchange", "authentication"],
      recommendations: [],
      deadlines: [],
      ruleId: "tlsv1-3",
    };
    const aes = {
      ...tls,
      exposure: "resistant",
      purposes: ["encryption"],
      reasonCodes: ["not_quantum_vulnerable", "symmetric_no_transition"],
      missingFacts: [],
      recommendations: [{ code: "prefer_for_long_term_secrecy", algorithms: ["AES"], keyBits: 256 }],
      keyBits: 128,
      keyBitsFromName: true,
      ruleId: "aes-128-192",
    };
    replies["/v1/findings"] = json(200, {
      items: [
        finding(1, { assessment: tls, rankingPending: false }),
        finding(2, { assessment: aes, rankingPending: false, fingerprint: "2".repeat(64) }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/findings";
    render(<App />);
    const table = await loadedTable();
    const rows = within(table).getAllByRole("row");
    const neutral = "Low: the version alone shows no quantum risk, but it is not a sign of safety. Check the key exchange and authentication.";
    expect(within(rows[1]!).getByText("Low").getAttribute("title")).toBe(neutral);
    expect(within(rows[2]!).getByText("Low").getAttribute("title")).toBe("Not open to a quantum computer under current NIST standards.");
    openRow(rows[1]!);
    let d = within(screen.getByRole("dialog"));
    expect(d.getByText("Version recorded. Key exchange and authentication still need verification.")).toBeTruthy();
    expect(d.getByText("the key exchange")).toBeTruthy();
    expect(d.getByText("the authentication")).toBeTruthy();
    expect(d.queryByText("Not vulnerable to a quantum computer under current NIST standards.")).toBeNull();
    expect(d.queryByText("Key size assessed")).toBeNull();
    fireEvent.click(d.getByRole("button", { name: "Close" }));
    openRow(rows[2]!);
    d = within(screen.getByRole("dialog"));
    expect(d.getByText("128 bits, as the algorithm's name states")).toBeTruthy();
  });

  // TLS 1.0 on nginx, as PR 1's rules rate it: NIST and IETF both
  // disallow it, and NIST, first on the tie, names the headline.
  const q = { nist: "1111aaaa1111aaaa", ietf: "2222bbbb2222bbbb", support: "3333cccc3333cccc", until: "4444dddd4444dddd" };
  const tlsv1 = {
    ...rsaAssessment,
    priority: "high",
    exposure: "not_applicable",
    classical: "disallowed",
    headlineAuthority: "NIST",
    ratings: [
      {
        authority: "NIST",
        classical: "disallowed",
        basis: q.nist,
        support: [q.support],
        until: { date: "2030-12-31", quote: q.until },
        note: "A note shown with the rating.",
      },
      { authority: "IETF", classical: "disallowed", basis: q.ietf },
    ],
    exposureBasis: "",
    purposes: ["other"],
    assumed: false,
    assumedFacts: [],
    reasonCodes: ["weak_today"],
    ruleId: "tlsv1",
  };
  const quote = (authority: string, over: Record<string, string>) => ({
    authority,
    authorityLabel: authority,
    source: "s",
    title: "T",
    url: "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
    status: "final",
    category: "SP",
    section: "Sec. 1",
    quote: "Q",
    ...over,
  });
  const tlsQuotes = {
    [q.nist]: quote("NIST", {
      title: "Guidelines for TLS Implementations",
      category: "SP",
      section: "Sec. 3.1",
      quote: "These servers shall not use TLS 1.0.",
      note: "A note on the source.",
    }),
    [q.ietf]: quote("IETF", {
      title: "Deprecating TLS 1.0 and TLS 1.1",
      url: "https://www.rfc-editor.org/rfc/rfc8996.html",
      category: "BCP",
      section: "Sec. 4",
      quote: "TLS 1.0 MUST NOT be used.",
    }),
    [q.support]: quote("NIST", { title: "Supporting text", section: "Sec. 2", quote: "A supporting sentence.", url: "javascript:alert(1)" }),
    [q.until]: quote("NIST", { title: "A dated draft", status: "draft", section: "Table 9", quote: "Deprecated through 2030." }),
  };

  it("shows each finding's headline rating with its source, and sorts by it first", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    const unknown = {
      ...tlsv1,
      classical: "unknown",
      headlineAuthority: "",
      ratings: [{ authority: "NIST", classical: "unknown", basis: q.nist, missingFacts: ["usage"] }],
    };
    const unrated = { ...tlsv1, classical: "unknown", headlineAuthority: "", ratings: [] };
    replies["/v1/findings"] = json(200, {
      items: [
        finding(1, { assessment: tlsv1, rankingPending: false, quotes: tlsQuotes }),
        finding(2, { assessment: unknown, rankingPending: false, fingerprint: "2".repeat(64), quotes: tlsQuotes }),
        finding(3, { assessment: unrated, rankingPending: false, fingerprint: "3".repeat(64), quotes: {} }),
        finding(4, { fingerprint: "4".repeat(64) }),
        finding(5, {
          assessment: { ...unknown, ratings: [{ authority: "NIST", classical: "unknown", basis: q.nist }] },
          rankingPending: false,
          fingerprint: "5".repeat(64),
          quotes: tlsQuotes,
        }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/findings";
    render(<App />);
    const table = await loadedTable();
    expect(findingsQuery()?.get("sort")).toBe("rating");
    expect((screen.getByLabelText("Sort by") as HTMLSelectElement).value).toBe("rating");
    const rows = within(table).getAllByRole("row");
    expect(within(rows[0]!).getAllByRole("columnheader")[1]!.textContent).toBe("Rating");
    expect(within(rows[1]!).getByText("Disallowed · NIST").dataset.rating).toBe("disallowed");
    expect(within(rows[2]!).getByText("Can't tell").getAttribute("title")).toBe("A source covers it but needs what the key is used for.");
    expect(within(rows[3]!).getByText("Not rated").getAttribute("title")).toBe("No source used by the rules rates it.");
    expect(rows[4]!.querySelector('td[data-label="Rating"]')?.textContent).toBe("Not rated yet");
    expect(within(rows[5]!).getByText("Can't tell").getAttribute("title")).toBe("A source covers it but cannot rate it from what is known.");
    openRow(rows[5]!);
    const badge = within(screen.getByRole("list", { name: "Rating by source" }))
      .getAllByRole("listitem")[0]!
      .querySelector("[data-rating]");
    expect(badge?.textContent).toBe("NIST: Can't tell");
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Close" }));
    expectLabelledByColumn(table);
    // Priority stays a sort of its own.
    fireEvent.change(screen.getByLabelText("Sort by"), { target: { value: "priority" } });
    await waitFor(() => expect(findingsQuery()?.get("sort")).toBe("priority"));
    expect(window.location.hash).toBe("#/findings?sort=priority");
    expect(screen.queryByRole("button", { name: "Clear filters" })).toBeNull();
  });

  it("shows a badge per source, marks the one that sets the headline, and says why", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(1, { assessment: tlsv1, rankingPending: false, quotes: tlsQuotes })], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "RSA 1024-bit Source code, line 42" }));
    const d = within(screen.getByRole("dialog"));
    const badges = within(d.getByRole("list", { name: "Rating by source" })).getAllByRole("listitem");
    expect(badges.map((b) => b.querySelector("[data-rating]")!.textContent)).toEqual([
      "NIST: Disallowed · sets the headline",
      "IETF: Disallowed",
      "BSI: Not covered",
      "UK NCSC: Not covered",
    ]);
    expect(badges[0]!.querySelector<HTMLElement>("[data-rating]")!.dataset.rating).toBe("disallowed");
    expect(badges[2]!.querySelector<HTMLElement>("[data-rating]")!.dataset.rating).toBe("none");

    // Why this rating: each source's own words, with where they come from.
    const nist = within(badges[0]!);
    expect(nist.getByText("These servers shall not use TLS 1.0.").tagName).toBe("BLOCKQUOTE");
    expect(nist.getByText("Guidelines for TLS Implementations (SP), Sec. 3.1")).toBeTruthy();
    const link = nist.getAllByRole("link", { name: "Read the source" })[0]!;
    expect(link.getAttribute("href")).toBe("https://csrc.nist.gov/pubs/sp/800/52/r2/final");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
    expect(nist.getByText("A note on the source.")).toBeTruthy();
    expect(nist.getByText("A note shown with the rating.")).toBeTruthy();
    expect(nist.getByText("Supported by")).toBeTruthy();
    // Only https links are drawn: the supporting quote's other scheme is not.
    expect(nist.getAllByRole("link", { name: "Read the source" }).map((l) => l.getAttribute("href"))).toEqual([
      "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
      "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
    ]);
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(nist.getByText("A supporting sentence.")).toBeTruthy();
    expect(nist.getByText("Date set by the source: 31 December 2030")).toBeTruthy();
    expect(nist.getByText("Shown for planning. It does not change the rating.")).toBeTruthy();
    expect(nist.getByText("Deprecated through 2030.")).toBeTruthy();
    expect(nist.getByText("A dated draft (SP, draft), Table 9")).toBeTruthy();
    const ietf = within(badges[1]!);
    expect(ietf.getByText("TLS 1.0 MUST NOT be used.")).toBeTruthy();
    expect(ietf.getByText("Deprecating TLS 1.0 and TLS 1.1 (BCP), Sec. 4")).toBeTruthy();
    expect(within(badges[2]!).getByText("BSI does not rate it.")).toBeTruthy();

    // The priority panel says where the priority comes from.
    expect(d.getByRole("heading", { name: "Why this rating" })).toBeTruthy();
    expect(d.getByRole("heading", { name: "Why this priority" })).toBeTruthy();
    expect(d.getByText("The priority comes from the headline rating plus the host details.")).toBeTruthy();
    expect(d.getByText("Disallowed today")).toBeTruthy();
    expect(d.queryByText(/is QuantumRadar’s assessment/)).toBeNull();
  });

  // Item 1: the priority line gives the reason that applies to this
  // finding, from its own reason codes, not the tier's "or" definition.
  it("says why a finding has its priority, from its own reasons", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    const tls10 = { ...tlsv1, reasonCodes: ["weak_today", "deprecated_protocol_version"], missingFacts: ["key_exchange", "authentication"] };
    const rsaKex = {
      ...rsaAssessment,
      purposes: ["key_exchange"],
      assumedFacts: ["confidentialityYears"],
      reasonCodes: ["quantum_vulnerable_short_lived_secret", "shor_factoring", "transition_by_2035"],
    };
    replies["/v1/findings"] = json(200, {
      items: [
        finding(1, { assessment: tls10, rankingPending: false, quotes: tlsQuotes }),
        finding(2, { assessment: rsaKex, rankingPending: false, fingerprint: "2".repeat(64) }),
        finding(3, { assessment: { ...tls10, classical: "deprecated", headlineAuthority: "" }, rankingPending: false, fingerprint: "3".repeat(64) }),
        finding(4, { assessment: { ...tls10, classical: "broken" }, rankingPending: false, fingerprint: "4".repeat(64) }),
        finding(5, { assessment: { ...rsaKex, reasonCodes: ["shor_factoring"] }, rankingPending: false, fingerprint: "5".repeat(64) }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/findings";
    render(<App />);
    const table = await loadedTable();
    const line = (row: number) => {
      openRow(within(table).getAllByRole("row")[row]!);
      const dialog = screen.getByRole("dialog");
      const text = dialog.querySelector("[data-reason]")!.textContent;
      const or = within(dialog).queryByText(/weak today, or open to a quantum computer/);
      fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
      return { text, or };
    };
    // TLS 1.0: High because NIST disallows it today; never the "or" sentence.
    expect(line(1)).toEqual({ text: "High: NIST disallows it today.", or: null });
    // RSA key exchange on a host whose secrecy period is assumed: Medium, for its own reason only.
    expect(line(2)).toEqual({ text: "Medium: A quantum computer could break its key exchange; the data must stay secret under 5 years.", or: null });
    expect(line(3).text).toBe("High: a source deprecates it today.");
    expect(line(4).text).toBe("High: NIST rates it broken today.");
    // With no ranking reason the tier's own meaning is all there is to say.
    expect(line(5).text).toBe("Open to a quantum computer: plan the move.");
    // The badge's tooltip still defines the tier.
    expect(within(within(table).getAllByRole("row")[1]!).getByText("High").getAttribute("title")).toMatch(/^Move first/);
  });

  // Item 2: a finding not ranked yet has concerns not known yet, never "none".
  it("says a finding's concerns are not known until it is ranked", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, {
      items: [
        finding(2, { concerns: [] }),
        finding(3, { assessment: tlsv1, rankingPending: false, concerns: ["legacy_algorithm"], fingerprint: "3".repeat(64) }),
        finding(4, { assessment: rsaAssessment, rankingPending: false, concerns: [], fingerprint: "4".repeat(64) }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/findings";
    render(<App />);
    const rows = within(await loadedTable()).getAllByRole("row");
    const concerns = (row: number) => {
      openRow(rows[row]!);
      const dialog = screen.getByRole("dialog");
      const value = [...dialog.querySelectorAll("dt")].find((dt) => dt.textContent === "Concerns")!.nextElementSibling!;
      const said = { text: value.textContent, help: value.querySelector("[title]")?.getAttribute("title") };
      fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
      return said;
    };
    expect(concerns(1)).toEqual({ text: "not known yet", help: "Not known until the worker ranks it." });
    expect(concerns(2).text).toMatch(/^Legacy algorithm .*deprecates, disallows or rates broken/);
    expect(concerns(3).text).toBe("none");
  });

  // Item 4: names, not IDs, on the header, the filter chips and the algorithm list.
  it("names the signed-in person, the chosen host and the algorithm, not their IDs", async () => {
    const host = "11111111-1111-4111-8111-111111111111";
    replies["/auth/session"] = json(200, { subject: "0c9a6e1e-5f0f-4d84-9d0e-1d1c5a8a3f10", name: "Olga Operator", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, {
      ...summary,
      byAlgorithm: [
        { key: "TLSV1", name: "TLSv1", count: 1 },
        { key: "EC", count: 5 },
      ],
    });
    replies["/v1/findings"] = json(200, { items: [finding(1)], nextCursor: null });
    // A reload with the filters in the address still shows the names.
    window.location.hash = `#/findings?assetId=${host}&algorithm=tlsv1&concern=weak_key&priority=high&state=stale`;
    render(<App />);
    await loadedTable();
    expect(screen.getByRole("banner").textContent).toBe("Olga Operator Viewer");
    expect(screen.queryByText(/0c9a6e1e/)).toBeNull();
    await screen.findByRole("button", { name: "Remove filter Host: web-01" });
    expect(screen.getAllByRole("button", { name: /^Remove filter/ }).map((b) => b.getAttribute("aria-label"))).toEqual([
      "Remove filter Show: Not seen recently",
      "Remove filter Priority: High",
      "Remove filter Concern: Weak key",
      "Remove filter Host: web-01",
      "Remove filter Algorithm: TLS 1.0",
    ]);
    expect(within(screen.getByLabelText("Algorithm")).getByRole("option", { name: "TLS 1.0 (1)" })).toBeTruthy();
    expect(screen.queryByText(host)).toBeNull();
  });

  it("names a chosen host the summary does not list from its findings, or plainly", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, { ...summary, byAsset: [] });
    replies["/v1/findings"] = json(200, { items: [finding(1, { assetName: "db-02" })], nextCursor: null });
    window.location.hash = "#/findings?assetId=33333333-3333-4333-8333-333333333333";
    render(<App />);
    expect(await screen.findByRole("button", { name: "Remove filter Host: the chosen host" })).toBeTruthy();
    expect(screen.getByRole("banner").textContent).toBe("viewer-1 Viewer");
    act(() => {
      window.location.hash = "#/findings?assetId=11111111-1111-4111-8111-111111111111";
    });
    expect(await screen.findByRole("button", { name: "Remove filter Host: db-02" })).toBeTruthy();
  });

  it("says what a source needs to rate it, and when the quotes are not at hand", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    const sha1 = {
      ...tlsv1,
      classical: "unknown",
      headlineAuthority: "",
      ratings: [{ authority: "NIST", classical: "unknown", basis: q.nist, missingFacts: ["usage", "made_up_fact"] }],
    };
    replies["/v1/findings"] = json(200, {
      items: [
        finding(1, { assessment: sha1, rankingPending: false, quotes: tlsQuotes }),
        finding(2, { assessment: tlsv1, rankingPending: true, fingerprint: "2".repeat(64), quotes: {} }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/findings";
    render(<App />);
    const rows = within(await loadedTable()).getAllByRole("row");
    openRow(rows[1]!);
    let d = within(screen.getByRole("dialog"));
    let badges = within(d.getByRole("list", { name: "Rating by source" })).getAllByRole("listitem");
    expect(badges[0]!.querySelector("[data-rating]")!.textContent).toBe("NIST: Can't tell: needs what the key is used for, made_up_fact");
    expect(badges[0]!.querySelector<HTMLElement>("[data-rating]")!.dataset.rating).toBe("unknown");
    expect(d.getByText("No source gives a known rating, so the headline is not known.")).toBeTruthy();
    fireEvent.click(d.getByRole("button", { name: "Close" }));

    openRow(rows[2]!);
    d = within(screen.getByRole("dialog"));
    badges = within(d.getByRole("list", { name: "Rating by source" })).getAllByRole("listitem");
    expect(badges[0]!.querySelector("[data-rating]")!.textContent).toBe("NIST: Disallowed · sets the headline");
    expect(d.getAllByText("The quoted text returns once this finding is ranked again.")).toHaveLength(2);
  });

  it("says when a finding has not been ranked yet", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(1)], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "RSA 1024-bit Source code, line 42" }));
    expect(within(screen.getByRole("dialog")).getByText(/The worker has not ranked it yet/)).toBeTruthy();
    // No findings waiting: no pending card.
    expect(within(screen.getByRole("group", { name: "Current findings by priority" })).getAllByRole("button")).toHaveLength(4);
  });

  it("explains when a finding's evidence is gone", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/findings/summary"] = json(200, summary);
    replies["/v1/findings"] = json(200, { items: [finding(2, { detector: "made-up", artifactKind: "thing", state: "odd" })], nextCursor: null });
    window.location.hash = "#/findings";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "RSA thing" }));
    const d = within(screen.getByRole("dialog"));
    expect(d.getByText(/past the time it is kept/)).toBeTruthy();
    // Unknown codes are shown as they are.
    expect(d.getAllByText("made-up")[0]).toBeTruthy();
    expect(d.getByText("odd")).toBeTruthy();
  });

  it("groups the side menu, and opens the licences from the user menu", async () => {
    replies["/auth/session"] = json(200, { subject: "vw-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    render(<App />);
    const nav = await screen.findByRole("navigation", { name: "Sections" });
    const groups = within(nav).getAllByRole("list");
    // A viewer has no administration page, so that group is not there.
    expect(
      groups.map((g) => [
        g.getAttribute("aria-label"),
        within(g)
          .getAllByRole("link")
          .map((l) => l.textContent),
      ]),
    ).toEqual([
      ["Overview", ["Home", "Coverage"]],
      ["Risk", ["Findings"]],
      ["Inventory", ["Scans"]],
    ]);
    fireEvent.click(screen.getByRole("button", { name: "vw-1 Viewer" }));
    // The test's document does not follow links; the browser tests do.
    expect(screen.getByRole("link", { name: "Licences" }).getAttribute("href")).toBe("#/licences");
    act(() => {
      window.location.hash = "#/licences";
    });
    const notices = await screen.findByRole("region", { name: "Third-party notices" });
    for (const part of ["Lucide icons", "Inter (Latin subset)", "react-dom", "Go standard library"]) expect(notices.textContent).toContain(part);
    expect(within(nav).queryByRole("link", { current: "page" })).toBeNull();
  });

  it("signs out with the CSRF token", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/auth/logout"] = json(200, {});
    vi.spyOn(document, "cookie", "get").mockReturnValue("__Host-qr_csrf=csrf-value");
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, hash: "", assign });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Viewer|Operator|Administrator/ }));
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/"));
    const logout = requests.find((r) => r.url === "/auth/logout");
    expect(logout?.init?.method).toBe("POST");
    expect(logout?.init?.headers).toMatchObject({ "X-CSRF-Token": "csrf-value" });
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

  it("checks display names as the server does, and tidies spaces", () => {
    for (const ok of ["web-01", "Web server 1", "Café (Paris) #2", "数据库 主", "x".repeat(96)]) expect(isDisplayName(ok)).toBe(true);
    for (const bad of [
      "",
      " lead",
      "trail ",
      "two  spaces",
      "x".repeat(97),
      "ü".repeat(49),
      "tab\there",
      "bidi\u202eevil",
      "zero\u200bwidth",
      "nbsp\u00a0x",
    ])
      expect(isDisplayName(bad)).toBe(false);
    expect(tidyName("  Web   server  1 ")).toBe("Web server 1");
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
const testCA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0E=\n-----END CERTIFICATE-----\n";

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
    vi.spyOn(crypto, "randomUUID").mockImplementation(
      () => `dddddddd-0000-4000-8000-00000000000${++n}` as `${string}-${string}-${string}-${string}-${string}`,
    );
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
    context: { sensitivity: "unknown", confidentialityYears: null, exposure: "unknown", criticality: "unknown", revision: 0 },
    findingsByPriority: [
      { key: "high", count: 2 },
      { key: "medium", count: 5 },
      { key: "low", count: 0 },
      { key: "unknown", count: 0 },
      { key: "pending", count: 0 },
    ],
  };
  const ack = (id: string, replayed = false) => json(200, { resourceId: id, replayed });

  it("is offered to operators only", async () => {
    replies["/auth/session"] = json(200, { subject: "vw-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    // An unknown or forbidden route falls back to Home.
    await screen.findByRole("heading", { name: "Get started" });
    expect(screen.queryByRole("link", { name: "Fleet" })).toBeNull();
    expect(requests.some((r) => r.url.startsWith("/v1/assets") || r.url.startsWith("/v1/collectors"))).toBe(false);
  });

  it("lists assets in words, as cards on a phone with each line labelled by its column", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, {
      items: [asset, { ...asset, id: "aaaaaaaa-0000-4000-8000-0000000000a9", kind: "repository", status: "retired", displayHandle: "repo 9" }],
      nextCursor: null,
    });
    window.location.hash = "#/fleet";
    render(<App />);
    const table = await loadedTable();
    const [first, second] = within(table).getAllByRole("row").slice(1);
    expect(within(first!).getByText("Host")).toBeTruthy();
    expect(within(first!).getByText("Expected")).toBeTruthy();
    expect(within(second!).getByText("Repository")).toBeTruthy();
    expect(within(second!).getByText("Retired")).toBeTruthy();
    expectLabelledByColumn(table);
  });

  it("queues a scan for the assigned scope without revising the schedule", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    const path = `/v1/assets/${assetA}/scopes/${scopeS}/scan`;
    replies[path] = ack(scopeS);
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    fireEvent.click(screen.getByRole("button", { name: "Scan now" }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0]).toMatchObject({ method: "POST", url: path });
    expect((await screen.findAllByText(/Scan queued for the next collector/)).length).toBeGreaterThan(0);
  });

  it("registers an asset once, with the same ID when sent again", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    // What is scanned and when, in words; the revision waits in the technical details.
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    const drawer = within(screen.getByRole("dialog"));
    const scanned = drawer.getByRole("region", { name: "What is scanned" });
    expect([...scanned.querySelectorAll("dd")].map((d) => d.textContent)).toEqual([
      "etc",
      "x509",
      "12 hours after its last complete or partial scan. Results count as out of date after 24 hours.",
    ]);
    expect(drawer.getByText("Revision 3").closest("details")).toBeTruthy();
    expect(drawer.getByText("and more not shown")).toBeTruthy();
    fireEvent.click(drawer.getByRole("button", { name: "Close" }));
    fireEvent.click(screen.getByText("Register a repository or another asset"));
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(screen.getByRole("alert").textContent).toMatch(/namespace and identifier use letters/);
    expect(writes()).toEqual([]);

    // Identifiers may not hold spaces; names may, and are sent tidied.
    fireEvent.change(screen.getByLabelText("Namespace"), { target: { value: "site" } });
    fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "host 2" } });
    fireEvent.change(screen.getByLabelText("Display name"), { target: { value: "  Web   server 2 " } });
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(writes()).toEqual([]);
    fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "host-2" } });
    fireEvent.change(screen.getByLabelText("Display name"), { target: { value: "Web\u202eserver" } });
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(screen.getByRole("alert").textContent).toBe("The display name has a character it may not hold, or is too long.");
    expect(writes()).toEqual([]);
    fireEvent.change(screen.getByLabelText("Display name"), { target: { value: "  Web   server 2 " } });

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
    expect(await screen.findByText("Saved.", { selector: "p:not([data-toast])" })).toBeTruthy();
    // The same words are announced once, in a toast that goes after a while.
    expect(within(screen.getByRole("status")).getByText("Saved.")).toBeTruthy();
    const sent = writes();
    expect(sent.length).toBe(2);
    for (const w of sent) {
      expect(w).toMatchObject({
        method: "PUT",
        url: path,
        body: { kind: "host", namespace: "site", externalIdentity: "host-2", displayHandle: "Web server 2" },
      });
      expect(w.headers["X-CSRF-Token"]).toBe(csrf);
      expect(w.headers["Content-Type"]).toBe("application/json");
    }
    await waitFor(() => expect(requests.filter((r) => r.url.startsWith("/v1/assets?")).length).toBe(listed + 1));
    // The next asset gets a new ID.
    expect((screen.getByLabelText("Identifier") as HTMLInputElement).value).toBe("");
    fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "host-3" } });
    fireEvent.change(screen.getByLabelText("Display name"), { target: { value: "web-3" } });
    for (let i = 2; i <= 9; i++) replies[`/v1/assets/dddddddd-0000-4000-8000-00000000000${i}`] = ack("x");
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    await waitFor(() => expect(writes().length).toBe(3));
    expect(writes()[2]?.url).not.toBe(path);
    expect(writes()[2]?.body).toMatchObject({ externalIdentity: "host-3" });
  });

  it("revises a scope, assigns collectors and issues enrollments for one asset", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    replies["/v1/collectors"] = json(200, {
      items: [
        {
          id: collectorC,
          status: "active",
          heartbeat: null,
          version: "0.4.0",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
        {
          id: "eeeeeeee-0000-4000-8000-000000000001",
          status: "active",
          heartbeat: null,
          version: "0.4.0",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
        {
          id: "eeeeeeee-0000-4000-8000-000000000002",
          status: "revoked",
          heartbeat: null,
          version: "0.4.0",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
      ],
      nextCursor: null,
    });
    window.location.hash = "#/fleet";
    render(<App />);
    const manage = await screen.findByRole("button", { name: "web-1" });
    manage.focus();
    fireEvent.click(manage);

    // An existing scope is prefilled; its revision is the active one plus one, never typed.
    fireEvent.change(screen.getByLabelText("Scope"), { target: { value: scopeS } });
    expect(screen.queryByLabelText("Revision")).toBeNull();
    // A detector the console does not describe stays ticked.
    expect((screen.getByRole("checkbox", { name: "x509" }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole("checkbox", { name: /^Certificates/ }) as HTMLInputElement).checked).toBe(false);
    fireEvent.click(screen.getByRole("checkbox", { name: /^Installed crypto packages/ }));
    replies[`/v1/assets/${assetA}/scopes/${scopeS}`] = ack(scopeS);
    replies["/v1/assets"] = json(200, { items: [{ ...asset, scopes: [{ ...asset.scopes[0], revision: 4 }] }], nextCursor: null });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("Saved.", { selector: "p:not([data-toast])" })).toBeTruthy();
    expect(writes().at(-1)).toMatchObject({
      method: "PUT",
      url: `/v1/assets/${assetA}/scopes/${scopeS}`,
      body: { revision: 4, selectorHandles: ["etc"], detectors: ["x509", "dpkg-installed"], freshnessHours: 24 },
    });

    await waitFor(() => expect(screen.getByText("Revision 4")).toBeTruthy());
    expect(screen.queryByText(/The scope changed/)).toBeNull();
    expect((screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement).disabled).toBe(false);

    // A stale draft must not acquire another operator's revision.
    replies[`/v1/assets/${assetA}/scopes/${scopeS}`] = json(409, { code: "scope_revision_stale", requestId: "req-5" });
    replies["/v1/assets"] = json(200, { items: [{ ...asset, scopes: [{ ...asset.scopes[0], revision: 7 }] }], nextCursor: null });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/scope_revision_stale.*req-5/);
    replies[`/v1/assets/${assetA}/scopes/${scopeS}`] = ack(scopeS);
    await waitFor(() => expect(screen.getByText("Revision 7")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect((screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement).disabled).toBe(true);
    expect(writes().at(-1)?.body).toMatchObject({ revision: 5 });
    fireEvent.click(screen.getByRole("button", { name: "Discard draft and reload scope" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(writes().at(-1)?.body).toMatchObject({ revision: 8, detectors: ["x509"] }));

    // A new scope gets its own ID, the default detectors and the chosen schedule; a bad field sends nothing.
    fireEvent.change(screen.getByLabelText("Scope"), { target: { value: "new" } });
    const none = writes().length;
    fireEvent.click(screen.getByRole("button", { name: "Add scope" }));
    expect(screen.getByText("Enter at least one folder name from the host's policy.json.")).toBeTruthy();
    expect(writes().length).toBe(none);
    fireEvent.change(screen.getByLabelText("Folder names"), { target: { value: "opt" } });
    for (const box of screen.getAllByRole("checkbox")) if ((box as HTMLInputElement).checked) fireEvent.click(box);
    fireEvent.click(screen.getByRole("button", { name: "Add scope" }));
    expect(screen.getByText("Choose at least one thing to look for.")).toBeTruthy();
    expect(writes().length).toBe(none);
    fireEvent.click(screen.getByRole("checkbox", { name: /^Programs using crypto libraries/ }));
    fireEvent.change(screen.getByLabelText("Scan frequency"), { target: { value: "6" } });
    expect(screen.getByText(/Results count as out of date after 8 hours/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Scan frequency"), { target: { value: "168" } });
    // Every mocked ID answers, so the test learns which one the form chose.
    for (let i = 1; i <= 9; i++) replies[`/v1/assets/${assetA}/scopes/dddddddd-0000-4000-8000-00000000000${i}`] = ack(scopeS);
    fireEvent.click(screen.getByRole("button", { name: "Add scope" }));
    await waitFor(() => expect(writes().length).toBe(none + 1));
    expect(writes().at(-1)?.url).toMatch(new RegExp(`^/v1/assets/${assetA}/scopes/dddddddd-0000-4000-8000-00000000000\\d$`));
    expect(writes().at(-1)?.body).toEqual({ revision: 1, selectorHandles: ["opt"], detectors: ["elf-needed"], scanHours: 168, freshnessHours: 210 });

    // Assignments: collectors are chosen from the enrolled, active ones that are not assigned yet.
    const other = "eeeeeeee-0000-4000-8000-000000000001";
    const select = screen.getByLabelText("Collector") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["", other]);
    expect(select.options[1]?.textContent).toBe("Collector with no host · version 0.4.0 · last heard from never");
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    expect(screen.getByText("Choose a collector.")).toBeTruthy();
    replies[`/v1/collectors/${other}/assignments/${assetA}`] = ack(assetA);
    fireEvent.change(select, { target: { value: other } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(writes().at(-1)?.url).toBe(`/v1/collectors/${other}/assignments/${assetA}`));
    expect(writes().at(-1)?.body).toEqual({ expiresAt: null });
    fireEvent.change(screen.getByLabelText("Until (optional)"), { target: { value: "2020-01-01T00:00" } });
    fireEvent.change(screen.getByLabelText("Collector"), { target: { value: other } });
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
    // Ending an assignment asks first. Nothing is sent until confirmed;
    // focus rests on Cancel, and Escape cancels without closing the drawer.
    const sent = writes().length;
    fireEvent.click(screen.getByRole("button", { name: "End assignment of collector 1" }));
    const ask = screen.getByRole("group", { name: /^Stop this collector from scanning web-1\? A scan it is sending now is refused\.$/ });
    expect(document.activeElement).toBe(within(ask).getByRole("button", { name: "Cancel" }));
    // Only Escape answers the question; other keys leave it open.
    fireEvent.keyDown(document.activeElement!, { key: "Shift" });
    expect(screen.getByRole("group", { name: /Stop this collector/ })).toBeTruthy();
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    expect(screen.queryByRole("group", { name: /Stop this collector/ })).toBeNull();
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "End assignment of collector 1" }));
    fireEvent.click(screen.getByRole("button", { name: "End assignment of collector 1" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(writes().length).toBe(sent);
    fireEvent.click(screen.getByRole("button", { name: "End assignment of collector 1" }));
    fireEvent.click(screen.getByRole("button", { name: "End assignment" }));
    expect(await screen.findByText("No change: it was already so.", { selector: "p:not([data-toast])" })).toBeTruthy();
    expect(writes().at(-1)).toMatchObject({ method: "DELETE", url: `/v1/collectors/${collectorC}/assignments/${assetA}`, body: undefined });

    // An enrollment's authorization is shown once and can be revoked.
    const enrollment = "ffffffff-0000-4000-8000-000000000001";
    replies[`/v1/assets/${assetA}/enrollments`] = json(201, {
      enrollmentId: enrollment,
      authorization: "secret-auth-1",
      expiresAt: "2026-12-12T00:00:00Z",
    });
    fireEvent.click(screen.getByRole("button", { name: "Issue an enrollment" }));
    expect(await screen.findByText("secret-auth-1")).toBeTruthy();
    const post = writes().at(-1);
    expect(post).toMatchObject({ method: "POST", url: `/v1/assets/${assetA}/enrollments`, body: undefined });
    expect(post?.headers["Content-Type"]).toBeUndefined();
    expect(post?.headers["X-CSRF-Token"]).toBe(csrf);
    replies[`/v1/assets/${assetA}/enrollments/${enrollment}`] = ack(enrollment);
    fireEvent.click(screen.getByRole("button", { name: "Revoke it" }));
    expect(screen.getByRole("group", { name: /install command stops working/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Revoke enrollment" }));
    expect(await screen.findByText("The enrollment is revoked.")).toBeTruthy();
    expect(screen.queryByText("secret-auth-1")).toBeNull();
    expect(writes().at(-1)).toMatchObject({ method: "DELETE", url: `/v1/assets/${assetA}/enrollments/${enrollment}` });
    expect(screen.getByRole("button", { name: "Issue a new enrollment" })).toBeTruthy();

    // The panel stays open while the list reloads, and closes on request.
    expect(screen.getByRole("heading", { name: "web-1" })).toBeTruthy();
    // Saves reload the list quietly: the table never left, so focus goes
    // back to the very button that opened the drawer.
    expect(manage.isConnected).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("heading", { name: "web-1" })).toBeNull();
    expect(document.activeElement).toBe(manage);
  });

  it("changes a collector's status, and asks before revoking", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    const revoked = "cccccccc-0000-4000-8000-000000000002";
    replies["/v1/collectors"] = json(200, {
      items: [
        {
          id: collectorC,
          status: "active",
          heartbeat: null,
          version: "0.3.0",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
        {
          id: revoked,
          status: "revoked",
          heartbeat: null,
          version: "0.3.0",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
      ],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    // A revoked collector cannot change again: only the active one has a menu.
    expect(within(await loadedTable()).getAllByRole("rowheader")).toHaveLength(2);
    const more = screen.getAllByRole("button", { name: /^More for/ });
    expect(more).toHaveLength(1);
    expect(more[0]!.closest("tr")!.textContent).toContain("Active");
    fireEvent.click(more[0]!);
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    const select = screen.getByLabelText("New status") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["suspended", "revoked"]);

    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    expect(screen.getByText("Enter a reason code.")).toBeTruthy();
    expect(writes()).toEqual([]);
    const path = `/v1/collectors/${collectorC}/status`;
    replies[path] = ack(collectorC);
    fireEvent.change(screen.getByLabelText("Reason code"), { target: { value: "maintenance" } });
    const listed = requests.filter((r) => r.url.startsWith("/v1/collectors?")).length;
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    expect(await screen.findByText("Saved.", { selector: "p:not([data-toast])" })).toBeTruthy();
    expect(writes()).toMatchObject([{ method: "PUT", url: path, body: { status: "suspended", reasonCode: "maintenance" } }]);
    // The list reads again, so the new status shows behind the drawer.
    await waitFor(() => expect(requests.filter((r) => r.url.startsWith("/v1/collectors?")).length).toBe(listed + 1));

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

  it("gives a new host an optional display name with spaces", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/install"] = json(200, { server: "qr.example", ca: testCA, release: "v1.2.3" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a host" }));
    const wiz = () => within(screen.getByRole("region", { name: "Add a host" }));
    const step = () => screen.getByRole("listitem", { current: "step" }).textContent;
    fireEvent.change(screen.getByLabelText("Host name"), { target: { value: "web-9" } });
    fireEvent.change(screen.getByLabelText("Display name (optional)"), { target: { value: "Web\tserver" } });
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(screen.getByRole("alert").textContent).toBe("The display name has a character it may not hold, or is too long.");
    expect(step()).toBe("Name the host");
    fireEvent.change(screen.getByLabelText("Display name (optional)"), { target: { value: "  Web   server 9 " } });
    for (let k = 0; k < 3; k++) fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(step()).toBe("Review");
    expect(wiz().getByText("Web server 9", { exact: false }).textContent).toBe("Web server 9 (web-9, in group default)");
    fireEvent.click(wiz().getByRole("button", { name: "Add the host" }));
    await waitFor(() => expect(requests.some((r) => r.init?.method === "PUT")).toBe(true));
    const put = requests.find((r) => r.init?.method === "PUT")!;
    expect(JSON.parse(String(put.init?.body))).toEqual({
      kind: "host",
      namespace: "default",
      externalIdentity: "web-9",
      displayHandle: "Web server 9",
    });
  });

  it("starts a new host with the usual places, with /etc alone one choice away", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/install"] = json(200, { server: "qr.example", ca: testCA, release: "v1.2.3" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a host" }));
    fireEvent.change(screen.getByLabelText("Host name"), { target: { value: "web-2" } });
    const next = () => fireEvent.click(within(screen.getByRole("region", { name: "Add a host" })).getByRole("button", { name: "Next" }));
    next();
    next();
    const policy = () => JSON.parse(screen.getByLabelText("policy.json").textContent ?? "") as { selectors: object };
    const where = screen.getByLabelText<HTMLSelectElement>("Folders to read");
    expect(where.value).toBe("usual");
    expect(policy()).toEqual(JSON.parse(policyJSON(usualFolders, true)));
    expect(screen.getByText(/Folders this host does not have are left out/)).toBeTruthy();
    // The usual places hold what every detector needs.
    expect(screen.queryByRole("button", { name: /^Add \// })).toBeNull();
    fireEvent.change(where, { target: { value: "etc" } });
    expect(policy()).toEqual({ selectors: { etc: { root: "/etc", exclude: [] } } });
    expect(screen.getByRole("button", { name: "Add /var/lib/dpkg" })).toBeTruthy();
    // Own folders are typed, and / is refused.
    fireEvent.change(where, { target: { value: "own" } });
    fireEvent.change(screen.getByLabelText("Folder on the host"), { target: { value: "/" } });
    next();
    expect(screen.getByRole("alert").textContent).toBe("A folder is an absolute path such as /etc.");
    fireEvent.change(where, { target: { value: "usual" } });
    next();
    expect(screen.getByText(/^The usual places \(12 folders\): etc \(\/etc\), local-etc /)).toBeTruthy();
    for (let i = 1; i <= 9; i++) {
      replies[`/v1/assets/dddddddd-0000-4000-8000-00000000000${i}`] = ack("x");
      for (let j = 1; j <= 9; j++)
        replies[`/v1/assets/dddddddd-0000-4000-8000-00000000000${i}/scopes/dddddddd-0000-4000-8000-00000000000${j}`] = ack("x");
    }
    fireEvent.click(screen.getByRole("button", { name: "Add the host" }));
    // The installer reads the same places by itself, so it is given none.
    expect((await screen.findByLabelText("Install command")).textContent).toMatch(/--version v1\.2\.3$/);
    expect(writes().at(-1)?.body).toMatchObject({
      selectorHandles: usualFolders.map((f) => f.handle),
      detectors: ["x509-certificate", "public-key", "crypto-config", "dpkg-installed", "elf-needed"],
    });
  });

  it("adds a host step by step, with replay-safe IDs", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/install"] = json(200, { server: "qr.example", ca: testCA, release: "v1.2.3" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a host" }));
    const wiz = () => within(screen.getByRole("region", { name: "Add a host" }));
    const step = () => screen.getByRole("listitem", { current: "step" }).textContent;
    expect(step()).toBe("Name the host");

    // 1. The name is required and checked before moving on.
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(screen.getByRole("alert").textContent).toMatch(/Enter the host's name/);
    expect(step()).toBe("Name the host");
    fireEvent.change(screen.getByLabelText("Host name"), { target: { value: "web-2" } });
    expect((screen.getByLabelText("Group") as HTMLInputElement).value).toBe("default");
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(step()).toBe("What to look for");
    // Focus follows the step, for keyboard and screen reader users.
    expect(document.activeElement?.textContent).toBe("What to look for");

    // 2. Sensible defaults are ticked; at least one is required.
    const ticked = () =>
      screen
        .getAllByRole("checkbox")
        .filter((b) => (b as HTMLInputElement).checked)
        .map((b) => b.closest("label")?.querySelector("strong")?.textContent);
    expect(ticked()).toEqual(["Certificates", "Public keys", "Crypto settings", "Installed crypto packages", "Programs using crypto libraries"]);
    for (const box of screen.getAllByRole("checkbox")) if ((box as HTMLInputElement).checked) fireEvent.click(box);
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(screen.getByRole("alert").textContent).toMatch(/at least one/);
    fireEvent.click(screen.getByRole("checkbox", { name: /^Certificates/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /^Installed crypto packages/ }));
    expect((screen.getByLabelText("Scan frequency") as HTMLSelectElement).value).toBe("24");
    fireEvent.change(screen.getByLabelText("Daily time in UTC (optional)"), { target: { value: "04:30" } });
    fireEvent.change(screen.getByLabelText("Scan frequency"), { target: { value: "12" } });
    expect(screen.queryByLabelText("Daily time in UTC (optional)")).toBeNull();
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(step()).toBe("Where to look");

    // 3. Folders: the package database is suggested because it was ticked,
    // and the policy the host needs is shown as it changes.
    const policy = () => JSON.parse(screen.getByLabelText("policy.json").textContent ?? "") as unknown;
    fireEvent.change(screen.getByLabelText("Folders to read"), { target: { value: "etc" } });
    expect(screen.queryByLabelText("Folder on the host")).toBeNull();
    expect(policy()).toEqual({ selectors: { etc: { root: "/etc", exclude: [] } } });
    expect(screen.getByRole("region", { name: "policy.json" }).tabIndex).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "Add /var/lib/dpkg" }));
    expect(screen.queryByRole("button", { name: "Add /var/lib/dpkg" })).toBeNull();
    expect(policy()).toEqual({ selectors: { etc: { root: "/etc", exclude: [] }, dpkg: { root: "/var/lib/dpkg", exclude: [] } } });
    // Overlapping folders are refused before anything is sent.
    fireEvent.click(screen.getByRole("button", { name: "Add a folder" }));
    const names = screen.getAllByLabelText("Name");
    const roots = screen.getAllByLabelText("Folder on the host");
    fireEvent.change(names[2]!, { target: { value: "ssl" } });
    fireEvent.change(roots[2]!, { target: { value: "/etc/ssl" } });
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(screen.getByRole("alert").textContent).toBe("/etc and /etc/ssl overlap; files would be counted twice. Keep one.");
    // Two folders under one name are refused too.
    fireEvent.change(roots[2]!, { target: { value: "/srv/ssl" } });
    fireEvent.change(names[2]!, { target: { value: "etc" } });
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    expect(screen.getByRole("alert").textContent).toBe("Give each folder its own name.");
    expect(screen.getAllByLabelText("Name").map((n) => n.getAttribute("aria-invalid"))).toEqual([null, null, "true"]);
    fireEvent.click(screen.getAllByRole("button", { name: /^Remove folder/ })[2]!);
    // Copying the policy uses the clipboard and says so.
    const writeText = vi.fn(async () => {});
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await screen.findByRole("button", { name: "Copied" });
    expect(writeText).toHaveBeenCalledWith(screen.getByLabelText("policy.json").textContent);
    // A changed policy is a new text: the button offers to copy again.
    fireEvent.change(screen.getAllByLabelText("Name")[0]!, { target: { value: "config" } });
    expect(screen.getByRole("button", { name: "Copy" })).toBeTruthy();
    fireEvent.change(screen.getAllByLabelText("Name")[0]!, { target: { value: "etc" } });
    fireEvent.click(wiz().getByRole("button", { name: "Next" }));

    // 4. Review, then create. A failed first try is sent again with the same IDs.
    expect(step()).toBe("Review");
    expect(screen.getByText("Certificates, Installed crypto packages")).toBeTruthy();
    expect(screen.getByText("etc (/etc), dpkg (/var/lib/dpkg)")).toBeTruthy();
    for (let i = 1; i <= 9; i++) {
      replies[`/v1/assets/dddddddd-0000-4000-8000-00000000000${i}`] = ack("x");
      for (let j = 1; j <= 9; j++)
        replies[`/v1/assets/dddddddd-0000-4000-8000-00000000000${i}/scopes/dddddddd-0000-4000-8000-00000000000${j}`] = json(503, {
          code: "unavailable",
          requestId: "req-8",
        });
    }
    const listed = requests.filter((r) => r.url.startsWith("/v1/assets?")).length;
    fireEvent.click(screen.getByRole("button", { name: "Add the host" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/unavailable.*req-8/);
    const [register, scope] = writes();
    expect(register).toMatchObject({
      method: "PUT",
      body: { kind: "host", namespace: "default", externalIdentity: "web-2", displayHandle: "web-2" },
    });
    expect(scope?.body).toEqual({
      revision: 1,
      selectorHandles: ["etc", "dpkg"],
      detectors: ["x509-certificate", "dpkg-installed"],
      scanHours: 12,
      freshnessHours: 15,
    });
    expect(scope?.url.startsWith(`${register?.url}/scopes/`)).toBe(true);
    // Once registered, the name is fixed: going back cannot change it.
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect((screen.getByLabelText("Host name") as HTMLInputElement).disabled).toBe(true);
    for (let k = 0; k < 3; k++) fireEvent.click(wiz().getByRole("button", { name: "Next" }));
    replies[scope!.url] = ack("x");
    fireEvent.click(screen.getByRole("button", { name: "Add the host" }));
    // The retry sends only the scope again, to the same URL.
    expect(await wiz().findByRole("status")).toBeTruthy();
    expect(
      writes()
        .slice(2)
        .map((w) => w.url),
    ).toEqual([scope!.url]);
    await waitFor(() => expect(requests.filter((r) => r.url.startsWith("/v1/assets?")).length).toBeGreaterThan(listed));

    // 5. Install: a command with the server's settings and the chosen folders, and an enrollment for this host.
    expect(step()).toBe("Install the collector");
    const command = await screen.findByLabelText("Install command");
    // A command wider than a phone's screen scrolls; a keyboard can reach it.
    expect(screen.getByRole("region", { name: "Install command" })).toBe(command);
    expect(command.tabIndex).toBe(0);
    expect(command.textContent).toContain("cat > quantumradar-ca.pem <<'QUANTUMRADAR_CA_END'\n" + testCA + "QUANTUMRADAR_CA_END\n");
    expect(command.textContent).toMatch(
      /sudo sh collector-install\.sh --server qr\.example --ca quantumradar-ca\.pem --ask-authorization --version v1\.2\.3 --selector etc=\/etc --selector dpkg=\/var\/lib\/dpkg$/,
    );
    const enroll = `${register!.url}/enrollments`;
    replies[enroll] = json(201, {
      enrollmentId: "ffffffff-0000-4000-8000-000000000002",
      authorization: "secret-auth-2",
      expiresAt: "2026-12-12T00:00:00Z",
    });
    fireEvent.click(screen.getByRole("button", { name: "Issue an enrollment" }));
    expect(await screen.findByText("secret-auth-2")).toBeTruthy();
    expect(writes().at(-1)).toMatchObject({ method: "POST", url: enroll });
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.queryByText("secret-auth-2")).toBeNull();
    expect(screen.getByRole("button", { name: "Add a host" })).toBeTruthy();
  });

  it("describes a host for ranking, as the next revision", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies[`/v1/assets/${assetA}/context`] = ack(assetA);
    window.location.hash = "#/fleet";
    render(<App />);
    expect(await screen.findByText("Assumed: faces the internet, data secret 2 years")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "web-1" }));
    const form = within(screen.getByRole("dialog"));
    expect((form.getByLabelText("Reachable from") as HTMLSelectElement).value).toBe("unknown");
    fireEvent.change(form.getByLabelText("Reachable from"), { target: { value: "internet" } });
    fireEvent.change(form.getByLabelText("Criticality"), { target: { value: "high" } });
    fireEvent.change(form.getByLabelText("Sensitivity"), { target: { value: "moderate" } });

    // Years out of range are explained, and nothing is sent.
    const years = form.getByLabelText("Years the data must stay secret");
    for (const bad of ["201", "1.5", "-1", "ten"]) {
      fireEvent.change(years, { target: { value: bad } });
      fireEvent.click(form.getByRole("button", { name: "Save details" }));
      expect((await form.findByRole("alert")).textContent).toBe("The years must be a whole number from 0 to 200, or empty.");
    }
    expect(requests.some((r) => r.url.endsWith("/context"))).toBe(false);

    fireEvent.change(years, { target: { value: " 10 " } });
    fireEvent.click(form.getByRole("button", { name: "Save details" }));
    expect(await form.findByText("Saved.")).toBeTruthy();
    const put = requests.find((r) => r.url === `/v1/assets/${assetA}/context`)!;
    expect(put.init?.method).toBe("PUT");
    expect(JSON.parse(String(put.init?.body))).toEqual({
      revision: 1,
      sensitivity: "moderate",
      confidentialityYears: 10,
      exposure: "internet",
      criticality: "high",
    });
  });

  it("shows a host's description, keeps values it does not offer, and explains a stale save", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    const described = {
      ...asset,
      context: { sensitivity: "secret", confidentialityYears: 1, exposure: "internal", criticality: "low", revision: 3 },
    };
    replies["/v1/assets"] = json(200, { items: [described], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies[`/v1/assets/${assetA}/context`] = json(409, { code: "context_revision_stale", requestId: "req-9" });
    window.location.hash = "#/fleet";
    render(<App />);
    expect(await screen.findByText("Internal network only · criticality low · sensitivity secret · secret 1 year")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "web-1" }));
    const form = within(screen.getByRole("dialog"));
    expect((form.getByLabelText("Sensitivity") as HTMLSelectElement).value).toBe("secret");
    fireEvent.change(form.getByLabelText("Years the data must stay secret"), { target: { value: "" } });
    fireEvent.click(form.getByRole("button", { name: "Save details" }));
    expect((await form.findByRole("alert")).textContent).toMatch(/changed since the page loaded.*req-9/);
    const put = requests.find((r) => r.url === `/v1/assets/${assetA}/context`)!;
    expect(JSON.parse(String(put.init?.body))).toMatchObject({ revision: 4, sensitivity: "secret", confidentialityYears: null });
    const newer = { ...asset, context: { ...described.context, exposure: "isolated", revision: 4 } };
    replies["/v1/assets"] = json(200, { items: [newer], nextCursor: null });
    // The list read after the refusal still showed revision 3: the refusal
    // is explained, and Save stays disabled. No second save is sent.
    const save = form.getByRole("button", { name: "Save details" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.click(save);
    expect(requests.filter((r) => r.url === `/v1/assets/${assetA}/context`)).toHaveLength(1);
    expect(form.getByText(/Your save was refused because newer details are saved/)).toBeTruthy();
    // Reloading before the list caught up keeps the draft and its revision;
    // once revision 4 arrives, it is shown beside the draft.
    const reload = form.getByRole("button", { name: "Reload the saved details" });
    fireEvent.click(reload);
    expect(await form.findByText("Saved (revision 4)")).toBeTruthy();
    expect((form.getByLabelText("Reachable from") as HTMLSelectElement).value).toBe("internal");
    expect(save.disabled).toBe(true);
    fireEvent.click(form.getByRole("button", { name: "Reload the saved details" }));
    expect((form.getByLabelText("Reachable from") as HTMLSelectElement).value).toBe("isolated");
    expect(save.disabled).toBe(false);
  });

  // F7: the draft is bound to the revision it started from. Another
  // operator's save is shown beside the draft, and nothing is sent until
  // the operator reloads; a refused save is never retried blindly.
  it("refuses to save a draft over a description someone else saved, and shows both", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    const theirs = {
      ...asset,
      context: { sensitivity: "high", confidentialityYears: 7, exposure: "internal", criticality: "low", revision: 1 },
    };
    let current: typeof asset | typeof theirs = asset;
    replies["/v1/assets"] = () => json(200, { items: [current], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies[`/v1/assets/${assetA}/context`] = json(409, { code: "context_revision_stale", requestId: "req-7" });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    const form = within(screen.getByRole("dialog"));
    fireEvent.change(form.getByLabelText("Reachable from"), { target: { value: "isolated" } });
    fireEvent.change(form.getByLabelText("Criticality"), { target: { value: "high" } });
    // Another operator saved revision 1 after this draft began at revision 0.
    current = theirs;
    fireEvent.click(form.getByRole("button", { name: "Save details" }));
    expect((await form.findByRole("alert")).textContent).toMatch(/changed since the page loaded.*req-7/);
    const conflict = within(await form.findByRole("region", { name: "Someone else saved this host's details" }));
    // Until the list catches up, the refusal is explained without values.
    expect(await conflict.findByText("Saved (revision 1)")).toBeTruthy();
    expect(JSON.parse(String(requests.find((r) => r.url.endsWith("/context"))?.init?.body))).toMatchObject({ revision: 1 });

    // Saved and proposed values, side by side.
    const rows = conflict.getAllByRole("row").map((r) => Array.from(r.children).map((c) => c.textContent));
    expect(rows).toEqual([
      ["Field", "Saved (revision 1)", "Your draft"],
      ["Reachable from", "Internal network only", "Isolated"],
      ["Criticality", "Low", "High"],
      ["Sensitivity", "High", "Not known"],
      ["Years the data must stay secret", "7", "Not known"],
    ]);
    // Saving again is refused: nothing more is sent until a reload.
    const save = form.getByRole("button", { name: "Save details" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.click(save);
    expect(requests.filter((r) => r.url.endsWith("/context"))).toHaveLength(1);

    // Reloading replaces the draft with what is saved, at that revision.
    replies[`/v1/assets/${assetA}/context`] = ack(assetA);
    fireEvent.click(conflict.getByRole("button", { name: "Reload the saved details" }));
    expect(form.queryByRole("region", { name: "Someone else saved this host's details" })).toBeNull();
    expect((form.getByLabelText("Reachable from") as HTMLSelectElement).value).toBe("internal");
    expect((form.getByLabelText("Years the data must stay secret") as HTMLInputElement).value).toBe("7");
    fireEvent.change(form.getByLabelText("Criticality"), { target: { value: "high" } });
    fireEvent.click(form.getByRole("button", { name: "Save details" }));
    expect(await form.findByText("Saved.")).toBeTruthy();
    const puts = requests.filter((r) => r.url.endsWith("/context"));
    expect(puts).toHaveLength(2);
    expect(JSON.parse(String(puts[1]?.init?.body))).toEqual({
      revision: 2,
      sensitivity: "high",
      confidentialityYears: 7,
      exposure: "internal",
      criticality: "high",
    });
  });

  it("notices a newer description when the list reloads, before any save", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    let current = asset;
    replies["/v1/assets"] = () => json(200, { items: [current], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies[`/v1/collectors/${collectorC}/assignments/${assetA}`] = ack(collectorC);
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    const form = within(screen.getByRole("dialog"));
    fireEvent.change(form.getByLabelText("Criticality"), { target: { value: "high" } });
    // Another write on the panel reloads the list, which now holds revision 1.
    current = { ...asset, context: { ...asset.context, criticality: "moderate", revision: 1 } };
    fireEvent.click(screen.getByRole("button", { name: "End assignment of collector 1" }));
    fireEvent.click(screen.getByRole("button", { name: "End assignment" }));
    expect(await form.findByRole("region", { name: "Someone else saved this host's details" })).toBeTruthy();
    // The draft is kept as typed, and cannot be sent over revision 1.
    expect((form.getByLabelText("Criticality") as HTMLSelectElement).value).toBe("high");
    const save = form.getByRole("button", { name: "Save details" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.submit(save.closest("form")!);
    expect(requests.some((r) => r.url.endsWith("/context"))).toBe(false);
  });

  it("says sensitivity does not affect the ranking, and shows each default beside its field", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    const form = within(screen.getByRole("dialog"));
    const hint = (label: string) => {
      const id = form.getByLabelText(label).getAttribute("aria-describedby")!;
      return document.getElementById(id)!.textContent;
    };
    expect(hint("Sensitivity")).toBe("Recorded for reference. Does not affect Policy v1.");
    expect(hint("Reachable from")).toBe("Can the internet reach this host? If not known, ranking assumes the internet can reach it.");
    expect(hint("Years the data must stay secret")).toBe(
      "A whole number from 0 to 200. 5 or more ranks its key exchange High. If empty, ranking assumes 2 years.",
    );
    expect(hint("Criticality")).toBe(
      "How much would it matter if this host were compromised? If not known, nothing is assumed: internet-facing signatures stay Medium.",
    );
  });

  it("treats a refusal that is not a revision conflict as an error, not a conflict", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies[`/v1/assets/${assetA}/context`] = json(403, { code: "csrf_failed", requestId: "req-4" });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    const form = within(screen.getByRole("dialog"));
    fireEvent.click(form.getByRole("button", { name: "Save details" }));
    expect((await form.findByRole("alert")).textContent).toMatch(/security check failed.*req-4/);
    expect(form.queryByRole("region", { name: "Someone else saved this host's details" })).toBeNull();
    // The operator may try again: the draft still rests on revision 0.
    replies[`/v1/assets/${assetA}/context`] = ack(assetA, true);
    fireEvent.click(form.getByRole("button", { name: "Save details" }));
    expect(await form.findByText("No change: it was already so.")).toBeTruthy();
    const puts = requests.filter((r) => r.url.endsWith("/context")).map((r) => JSON.parse(String(r.init?.body)).revision);
    expect(puts).toEqual([1, 1]);
  });

  // Each host's last scan comes from one read of the newest scans.
  group("shows how each host's last scan went", () => {
    const at = "2026-12-12T11:58:00Z";
    const newest = {
      id: "33333333-3333-4333-8333-333333333333",
      assetId: assetA,
      assetName: "web-1",
      collectorId: collectorC,
      mode: "full",
      source: "host",
      startedAt: at,
      receivedAt: at,
      finishedAt: at,
      state: "sealed",
      outcome: "partial",
      projectedAt: at,
      projection: "projected",
      batches: 1,
      observations: 3,
      visited: 5,
      eligible: 8,
      coverage: [],
      omissions: [],
    };
    const cell = async (scans: () => Reply) => {
      replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
      replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
      replies["/v1/scans"] = scans;
      window.location.hash = "#/fleet";
      render(<App />);
      await loadedTable();
      await waitFor(() => expect(document.querySelector('td[data-label="Last scan"]')?.textContent).not.toBe(""));
      return within(document.querySelector<HTMLElement>('td[data-label="Last scan"]')!);
    };

    it("by its newest scan", async () => {
      const older = { ...newest, id: "44444444-4444-4444-8444-444444444444", outcome: "complete" };
      const last = await cell(() => json(200, { items: [newest, older], nextCursor: null }));
      expect(last.getByText("Partial")).toBeTruthy();
      expect(last.queryByText("Complete")).toBeNull();
    });
    it("saying not scanned only when the list is whole", async () => {
      expect((await cell(() => json(200, { items: [], nextCursor: null }))).getByText("Not scanned yet")).toBeTruthy();
      cleanup();
      const last = await cell(() => json(200, { items: [], nextCursor: "more" }));
      expect(last.getByRole("link", { name: "Scans of web-1" }).getAttribute("href")).toBe(`#/scan?assetId=${assetA}`);
      expect(last.queryByText("Not scanned yet")).toBeNull();
    });
    it("saying so when it cannot be read", async () => {
      const last = await cell(() => json(503, { code: "unavailable", requestId: "r" }));
      expect(last.getByText("Could not be read just now")).toBeTruthy();
    });
  });

  it("does not claim a schedule for a repository, which the server never plans", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [{ ...asset, kind: "repository" }], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    const scanned = within(screen.getByRole("dialog")).getByRole("region", { name: "What is scanned" });
    expect(scanned.textContent).toContain("When a scan report is uploaded for it.");
    expect(scanned.textContent).not.toContain("last complete scan");
    expect(within(scanned).queryByRole("button", { name: "Scan now" })).toBeNull();
  });

  it("shows findings by priority, and offers to set details only where nobody has", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    const known = {
      ...asset,
      id: "aaaaaaaa-0000-4000-8000-0000000000a8",
      displayHandle: "db-1",
      context: { ...asset.context, exposure: "internal", revision: 2 },
    };
    replies["/v1/assets"] = json(200, { items: [asset, known], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    await loadedTable();
    const counts = screen.getByRole("list", { name: "Findings on web-1" });
    expect(counts.textContent).toMatch(/2.*5/);
    expect(screen.queryByRole("button", { name: "Set details of db-1" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Set details of web-1" }));
    expect(within(screen.getByRole("dialog")).getByRole("region", { name: "Host details" })).toBeTruthy();
  });

  it("goes from adding a host to its first findings without leaving the flow", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/install"] = json(200, { server: "qr.example", ca: testCA, release: "v1.2.3" });
    replies["/v1/assets"] = json(200, { items: [], nextCursor: null });
    let enrolled = false;
    let scans: unknown[] = [];
    replies["/v1/scans"] = () => json(200, { items: scans, nextCursor: null });
    window.location.hash = "#/fleet/add";
    render(<App />);
    fireEvent.change(await screen.findByLabelText("Host name"), { target: { value: "web-9" } });
    for (let k = 0; k < 3; k++) fireEvent.click(screen.getByRole("button", { name: "Next" }));
    // What the ranking will assume is said before anything is created.
    expect(screen.getByText("Assumed: faces the internet, data secret 2 years")).toBeTruthy();
    // Every mocked ID answers.
    const e = "ffffffff-0000-4000-8000-000000000003";
    const ids = Array.from({ length: 9 }, (_, i) => `dddddddd-0000-4000-8000-00000000000${i + 1}`);
    for (const id of ids) {
      replies[`/v1/assets/${id}`] = ack(id);
      for (const s of ids) replies[`/v1/assets/${id}/scopes/${s}`] = ack(s);
      replies[`/v1/assets/${id}/enrollments`] = json(201, { enrollmentId: e, authorization: "secret-auth-3", expiresAt: "2099-01-01T00:00:00Z" });
      replies[`/v1/assets/${id}/enrollments/${e}`] = () =>
        json(200, {
          enrollmentId: e,
          state: enrolled ? "enrolled" : "waiting",
          expiresAt: "2099-01-01T00:00:00Z",
          collectorId: enrolled ? collectorC : null,
        });
    }
    fireEvent.click(screen.getByRole("button", { name: "Add the host" }));
    fireEvent.click(await screen.findByRole("button", { name: "Issue an enrollment" }));
    await screen.findByText("secret-auth-3");
    const step = () => screen.getByRole("listitem", { current: "step" }).textContent;
    expect(step()).toBe("Install the collector");

    vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
    enrolled = true;
    await waitFor(() => expect(step()).toBe("See its findings"), { timeout: pollMs * 2 });
    expect(document.activeElement?.textContent).toBe("See its findings");
    expect(screen.queryByText("secret-auth-3")).toBeNull();
    const first = await screen.findByRole("region", { name: "First scan" });
    expect(await within(first).findByText(/first scan/)).toBeTruthy();
    expect(within(first).queryByRole("link", { name: "Open the scan" })).toBeNull();

    // Closing and following the host's scan is the same question again.
    cleanup();
    const at = "2026-12-12T11:58:00Z";
    scans = [
      {
        id: "33333333-3333-4333-8333-333333333333",
        assetId: assetA,
        assetName: "web-9",
        collectorId: collectorC,
        mode: "full",
        source: "host",
        startedAt: at,
        receivedAt: at,
        finishedAt: at,
        state: "sealed",
        outcome: "complete",
        projectedAt: at,
        projection: "projected",
        batches: 1,
        observations: 3,
        visited: 5,
        eligible: 5,
        coverage: [],
        omissions: [],
        note: null,
      },
    ];
    replies["/v1/findings"] = json(200, { items: [finding(1)], nextCursor: null });
    render(<FirstScan assetId={assetA} />);
    expect(await screen.findByRole("link", { name: "RSA 1024-bit" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Open the scan" }).getAttribute("href")).toBe("#/scan/33333333-3333-4333-8333-333333333333");
    expect(screen.getByRole("link", { name: "See all of this host's findings" }).getAttribute("href")).toBe(`#/findings?assetId=${assetA}`);
    expect(requests.some((r) => r.url.startsWith("/v1/findings?") && r.url.includes(`assetId=${assetA}`))).toBe(true);
  }, 15_000);

  it("explains a refused write", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, { items: [asset], nextCursor: null });
    replies[`/v1/collectors/${collectorC}/assignments/${assetA}`] = json(403, { code: "csrf_failed", requestId: "req-3" });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    window.location.hash = "#/fleet";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "web-1" }));
    fireEvent.click(screen.getByRole("button", { name: "End assignment of collector 1" }));
    fireEvent.click(screen.getByRole("button", { name: "End assignment" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/security check failed.*req-3/);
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
    context: { sensitivity: "unknown", confidentialityYears: null, exposure: "unknown", criticality: "unknown", revision: 0 },
    findingsByPriority: [],
  };
  const collector = {
    id: "cccccccc-0000-4000-8000-000000000001",
    status: "active",
    heartbeat: null,
    version: "1",
    capabilities: [],
    lastScanId: null,
    assets: [],
    assetsTruncated: false,
    ...healthy,
  };
  const progress = (p: Partial<Progress>): Progress => ({ coverage: zero, findings: none, assets: none, collectors: none, ...p });
  const doneKeys = (p: Progress) =>
    steps(p)
      .filter((s) => s.done)
      .map((s) => s.key);

  it("checks each step off from its own evidence", () => {
    expect(doneKeys(progress({}))).toEqual([]);
    expect(doneKeys(progress({ assets: { items: [hostA], nextCursor: null } }))).toEqual(["asset"]);
    const scoped = {
      ...hostA,
      scopes: [{ scopeId: "s", revision: 1, selectorHandles: ["etc"], detectors: ["x509"], freshnessHours: 24, origin: "operator" }],
    };
    expect(doneKeys(progress({ assets: { items: [scoped], nextCursor: null } }))).toEqual(["asset", "scope"]);
    // A collector without a scope leaves the scope step open.
    expect(doneKeys(progress({ assets: { items: [hostA], nextCursor: null }, collectors: { items: [collector], nextCursor: null } }))).toEqual([
      "asset",
      "collector",
    ]);
    expect(doneKeys(progress({ collectors: { items: [collector], nextCursor: null } }))).toEqual(["asset", "collector"]);
    expect(doneKeys(progress({ collectors: { items: [{ ...collector, lastScanId: "x" }], nextCursor: null } }))).toEqual([
      "asset",
      "scope",
      "collector",
      "scan",
    ]);
  });

  it("lets later evidence prove earlier steps, so viewers get a true list", () => {
    // Viewers cannot list assets or collectors.
    const viewer = { assets: null, collectors: null };
    expect(doneKeys(progress({ ...viewer, coverage: { ...zero, expected: 1, registered: 1, unknown: 1 } }))).toEqual(["asset", "scope"]);
    for (const outcome of ["complete", "partial", "failed", "stale"] as const) {
      expect(doneKeys(progress({ ...viewer, coverage: { ...zero, expected: 1, registered: 1, [outcome]: 1 } }))).toEqual([
        "asset",
        "scope",
        "collector",
        "scan",
      ]);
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
    expect(next.textContent).toMatch(/Choose what to scan.*Next step/);
    expect(screen.getByRole("link", { name: "Choose in Fleet" }).getAttribute("href")).toBe("#/fleet");
    // Only the next step has a button.
    expect(screen.queryByRole("link", { name: "Add a host" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Open findings" })).toBeNull();
  });

  it("tells a viewer who does the steps they cannot", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, zero);
    replies["/v1/findings"] = json(200, none);
    render(<App />);
    expect(await screen.findByText("An operator or administrator does this step.")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Add a host" })).toBeNull();
    expect(requests.some((r) => r.url.startsWith("/v1/assets") || r.url.startsWith("/v1/collectors"))).toBe(false);
  });

  it("lets a viewer open findings once a scan has run", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, { ...zero, expected: 1, registered: 1, complete: 1 });
    replies["/v1/findings"] = json(200, none);
    render(<App />);
    const next = await screen.findByRole("listitem", { current: "step" });
    expect(within(next).getByRole("link", { name: "Open findings" }).getAttribute("href")).toBe("#/findings");
    expect(screen.queryByText("An operator or administrator does this step.")).toBeNull();
  });

  it("says so once everything is done", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [finding(1)], nextCursor: null });
    render(<App />);
    // The setup steps give way to what to fix next.
    expect(await screen.findByRole("heading", { name: "Fix next" })).toBeTruthy();
    expect(screen.queryByText(/steps done/)).toBeNull();
    expect(screen.queryByRole("listitem", { current: "step" })).toBeNull();
  });

  // serve answers the findings list as the server does: in priority order,
  // by priority filter, a page at a time.
  const order = ["high", "medium", "low", "unknown", "pending"];
  const serve = (all: { priority: string; reason?: string; name: string }[]) => {
    const rows = order
      .flatMap((level) => all.filter((f) => f.priority === level))
      .map(({ priority, reason, name }, i) => ({
        priority,
        row: finding(2, {
          fingerprint: String(i).padStart(64, "0"),
          state: "present",
          identity: name,
          assessment:
            priority === "pending" ? null : { priority, classical: "acceptable", reasonCodes: [reason ?? "x"], assumed: false, assumedFacts: [] },
          rankingPending: priority === "pending",
        }),
      }));
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = (url: string) => {
      const q = new URL(url, "https://qr.example").searchParams;
      const [from, limit, priority] = [Number(q.get("cursor") ?? 0), Number(q.get("limit")), q.get("priority")];
      if (limit > 100) return json(400, { code: "invalid_limit", requestId: "r" });
      const some = rows.filter((r) => !priority || r.priority === priority);
      const next = from + limit;
      return json(200, { items: some.slice(from, next).map((r) => r.row), nextCursor: next < some.length ? String(next) : null });
    };
  };
  const safe = (n: number) => Array.from({ length: n }, (_, i) => ({ priority: "low", reason: "not_quantum_vulnerable", name: `SAFE-${i}` }));
  const fixNextCard = async () => within(await screen.findByRole("region", { name: "Fix next" }));
  const fixNextNames = async () => {
    const rows = await (await fixNextCard()).findAllByRole("rowheader");
    return rows.map((r) => within(r).getByRole("link").textContent);
  };

  it("leaves quantum-safe Low findings out of Fix next, and keeps the rest in order", async () => {
    serve([...safe(3), { priority: "medium", name: "RSA" }, { priority: "high", name: "MD5" }, { priority: "medium", name: "ECDSA" }]);
    render(<App />);
    expect(await fixNextNames()).toEqual(["MD5", "RSA", "ECDSA"]);
    expect((await fixNextCard()).queryByText(/were checked/)).toBeNull();
  });

  it("shows the first five findings to fix, reading no more than it needs", async () => {
    serve([...safe(3), ...["A", "B", "C", "D", "E", "F"].map((name) => ({ priority: "high", name }))]);
    render(<App />);
    expect(await fixNextNames()).toEqual(["A", "B", "C", "D", "E"]);
    expect(requests.filter((r) => r.url.startsWith("/v1/findings?"))).toHaveLength(2);
  });

  it("still shows what is not known to be safe behind many safe findings", async () => {
    serve([
      ...safe(130),
      { priority: "low", reason: "version_recorded_needs_verification", name: "TLSv1.3" },
      { priority: "unknown", reason: "not_enough_to_rank", name: "MYSTERY" },
      { priority: "pending", name: "NEW" },
      { priority: "high", reason: "weak_today", name: "MD5" },
    ]);
    render(<App />);
    expect(await fixNextNames()).toEqual(["MD5", "TLS 1.3", "MYSTERY", "NEW"]);
  });

  it("lists each finding once when only a few are safe", async () => {
    serve([...safe(1), { priority: "unknown", name: "MYSTERY" }, { priority: "pending", name: "NEW" }, { priority: "medium", name: "RSA" }]);
    render(<App />);
    expect(await fixNextNames()).toEqual(["RSA", "MYSTERY", "NEW"]);
  });

  it("says there is nothing to fix when every finding is quantum-safe", async () => {
    serve(safe(130));
    render(<App />);
    const card = await fixNextCard();
    expect(card.getByText("Nothing to fix: no current finding is weak today or open to a quantum computer")).toBeTruthy();
    expect(card.queryByText(/found no cryptography/)).toBeNull();
    expect(card.getByRole("link", { name: "Check that the scans covered everything" }).getAttribute("href")).toBe("#/coverage");
  });

  it("says the scans found nothing when there are no findings", async () => {
    serve([]);
    render(<App />);
    expect((await fixNextCard()).getByText("Nothing to fix: the last scans found no cryptography to report")).toBeTruthy();
  });

  it("never says there is nothing to fix when it did not read every Low finding", async () => {
    serve(safe(501));
    render(<App />);
    let card = await fixNextCard();
    expect(card.queryByText(/Nothing to fix/)).toBeNull();
    expect(card.getByText("None to fix among the findings checked")).toBeTruthy();
    expect(card.getByText(/Only the first 500 Low findings were checked/)).toBeTruthy();
    expect(card.getByRole("link", { name: "Open the Low findings" }).getAttribute("href")).toBe("#/findings?priority=low");
    cleanup();
    // With something to show, the list says the same under it.
    serve([...safe(501), { priority: "unknown", name: "MYSTERY" }]);
    render(<App />);
    expect(await fixNextNames()).toEqual(["MYSTERY"]);
    card = await fixNextCard();
    expect(card.getByText(/Only the first 500 Low findings were checked/)).toBeTruthy();
  });

  it("opens the Add a host wizard from its link", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, none);
    window.location.hash = "#/fleet/add";
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Add a host" })).toBeTruthy();
    // Closing leaves the link, so following it again reopens the wizard.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(window.location.hash).toBe("#/fleet");
    expect(screen.queryByRole("heading", { name: "Add a host" })).toBeNull();
    // Let the page see the move to #/fleet, as it would before a person can
    // click again.
    await act(() => new Promise((resolve) => setTimeout(resolve, 0)));
    window.location.hash = "#/fleet/add";
    expect(await screen.findByRole("heading", { name: "Add a host" })).toBeTruthy();
  });

  it("keeps the wizard closed when Cancel comes before its effects have run", async () => {
    // Testing Library turns act off while it waits, so on a slow machine a
    // click can land after the wizard is on screen but before React has run
    // its effects. Here that order is made certain: render outside act and
    // click as soon as the heading appears.
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/assets"] = json(200, none);
    window.location.hash = "#/fleet/add";
    const actEnvironment = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean };
    const wasAct = actEnvironment.IS_REACT_ACT_ENVIRONMENT;
    actEnvironment.IS_REACT_ACT_ENVIRONMENT = false;
    const host = document.body.appendChild(document.createElement("div"));
    const root = createRoot(host);
    try {
      root.render(<App />);
      await new Promise<void>((resolve) => {
        const opened = () => {
          if (!host.querySelector("#add-host-title")) return;
          observer.disconnect();
          [...host.querySelectorAll("button")].find((b) => b.textContent === "Cancel")?.click();
          resolve();
        };
        const observer = new MutationObserver(opened);
        observer.observe(host, { childList: true, subtree: true });
      });
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(window.location.hash).toBe("#/fleet");
      expect(host.querySelector("#add-host-title")).toBeNull();
    } finally {
      root.unmount();
      host.remove();
      actEnvironment.IS_REACT_ACT_ENVIRONMENT = wasAct;
    }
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
    // On an empty Fleet one button, in the empty state, opens the wizard in place.
    window.location.hash = "#/fleet";
    render(<App />);
    await screen.findByText(/No hosts are registered yet/);
    const open = screen.getByRole("button", { name: "Add a host" });
    expect(screen.getAllByRole("button", { name: "Add a host" })).toHaveLength(1);
    fireEvent.click(open);
    expect(screen.getByRole("heading", { name: "Add a host" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add a host" })).toBeNull();
  });
});

group("host scope", () => {
  it("accepts only plain absolute folders the collector allows", () => {
    expect(folderProblem({ handle: "etc", root: "/etc" })).toBe("");
    expect(folderProblem({ handle: "dpkg", root: "/var/lib/dpkg" })).toBe("");
    for (const root of ["etc", "/", "/etc/", "//etc", "/etc/../root", "/etc/./ssl", "/my folder", "/etc$x", ""]) {
      expect(folderProblem({ handle: "x", root })).not.toBe("");
    }
    for (const handle of ["", "has space", "a/b", "x".repeat(97)]) expect(folderProblem({ handle, root: "/etc" })).not.toBe("");
  });

  it("finds folders that hold one another, but not siblings with a shared prefix", () => {
    expect(
      overlapping([
        { handle: "a", root: "/etc" },
        { handle: "b", root: "/etc/ssl" },
      ]),
    ).not.toBeNull();
    expect(
      overlapping([
        { handle: "a", root: "/usr/lib" },
        { handle: "b", root: "/usr" },
      ]),
    ).not.toBeNull();
    expect(
      overlapping([
        { handle: "a", root: "/etc" },
        { handle: "b", root: "/etc" },
      ]),
    ).not.toBeNull();
    expect(
      overlapping([
        { handle: "a", root: "/etc" },
        { handle: "b", root: "/etcetera" },
      ]),
    ).toBeNull();
    expect(
      overlapping([
        { handle: "a", root: "/etcetera" },
        { handle: "b", root: "/etc" },
      ]),
    ).toBeNull();
    expect(
      overlapping([
        { handle: "a", root: "/etc" },
        { handle: "b", root: "/var/lib/dpkg" },
        { handle: "c", root: "/usr/bin" },
      ]),
    ).toBeNull();
  });

  it("starts a new host with the list the install script uses by itself", () => {
    const script = readFileSync(join(process.cwd(), "../deploy/collector/install.sh"), "utf8");
    const list = /^usual_folders='([^']*)'$/m.exec(script)?.[1]?.trim().split(/\s+/);
    expect(list).toEqual(usualFolders.map((f) => `${f.handle}=${f.root}`));
    // Every one is a folder the console and the installer accept, none holds
    // another, and the root folder is not among them.
    for (const f of usualFolders) expect(folderProblem(f)).toBe("");
    expect(overlapping(usualFolders)).toBeNull();
    expect(JSON.parse(policyJSON(usualFolders, true)).selectors.dpkg).toEqual({ root: "/var/lib/dpkg", exclude: [], default: true });
  });

  it("writes the policy exactly as the install script does", () => {
    const folders = [
      { handle: "etc", root: "/etc" },
      { handle: "dpkg", root: "/var/lib/dpkg" },
    ];
    // install.sh builds {"selectors":{"etc":{"root":"/etc","exclude":[]},...}} from --selector flags.
    expect(JSON.stringify(JSON.parse(policyJSON(folders)))).toBe(
      '{"selectors":{"etc":{"root":"/etc","exclude":[]},"dpkg":{"root":"/var/lib/dpkg","exclude":[]}}}',
    );
    expect(selectorFlags(folders)).toBe("--selector etc=/etc --selector dpkg=/var/lib/dpkg");
  });
});

group("install command", () => {
  const sel = "--selector etc=/etc --selector dpkg=/var/lib/dpkg";
  const tail = "sha256sum --ignore-missing -c SHA256SUMS &&\nsudo sh collector-install.sh";
  it("fills in the server, release, CA and folders", () => {
    const c = installCommand("qr.example", "v1.2.3", testCA, sel);
    expect(c).toBe(
      [
        "cat > quantumradar-ca.pem <<'QUANTUMRADAR_CA_END'",
        "-----BEGIN CERTIFICATE-----",
        "MIIBszCCAVmgAwIBAgIUQ0E=",
        "-----END CERTIFICATE-----",
        "QUANTUMRADAR_CA_END",
        "curl -fsSLO https://github.com/Rockstarravo/quantumradar/releases/download/v1.2.3/collector-install.sh &&",
        "curl -fsSLO https://github.com/Rockstarravo/quantumradar/releases/download/v1.2.3/SHA256SUMS &&",
        "sha256sum --ignore-missing -c SHA256SUMS &&",
        `sudo sh collector-install.sh --server qr.example --ca quantumradar-ca.pem --ask-authorization --version v1.2.3 ${sel}`,
      ].join("\n"),
    );
    expect(installCommand("[fd00::1]", "v10.0.1", testCA + testCA, "")).toContain(
      `${tail} --server [fd00::1] --ca quantumradar-ca.pem --ask-authorization --version v10.0.1`,
    );
  });
  it("fills in a trial release with its whole version", () => {
    expect(installCommand("qr.example", "v0.1.0-rc.1", testCA, "")).toBe(
      [
        "cat > quantumradar-ca.pem <<'QUANTUMRADAR_CA_END'",
        "-----BEGIN CERTIFICATE-----",
        "MIIBszCCAVmgAwIBAgIUQ0E=",
        "-----END CERTIFICATE-----",
        "QUANTUMRADAR_CA_END",
        "curl -fsSLO https://github.com/Rockstarravo/quantumradar/releases/download/v0.1.0-rc.1/collector-install.sh &&",
        "curl -fsSLO https://github.com/Rockstarravo/quantumradar/releases/download/v0.1.0-rc.1/SHA256SUMS &&",
        "sha256sum --ignore-missing -c SHA256SUMS &&",
        "sudo sh collector-install.sh --server qr.example --ca quantumradar-ca.pem --ask-authorization --version v0.1.0-rc.1",
      ].join("\n"),
    );
    expect(releasePattern.test("v1234.0.0-rc.1234")).toBe(true);
    // The same forms install.sh refuses, and the same number limits as the release itself.
    for (const release of [
      "v1.2.3-rc.",
      "v1.2.3-rc",
      "v1.2.3-beta.1",
      "v1.2.3-RC.1",
      "v1.2.3-rc.1.2",
      "v1.2.3-rc.12345",
      "v1.2.3-rc.1 && id",
      "v1.2.3-rc.1\n",
      " v1.2.3-rc.1",
    ])
      expect(installCommand("qr.example", release, testCA, "")).toBe("");
  });
  it("never carries anything that is not in an accepted form", () => {
    for (const server of ["", "qr.example; rm -rf /", "$(id)", "qr example", "qr.example:8443", "a\nb"])
      expect(installCommand(server, "v1.2.3", testCA, sel)).toBe("");
    for (const release of ["", "1.2.3", "v1.2", "v1.2.3-rc1", "v1.2.3 && id", "latest"])
      expect(installCommand("qr.example", release, testCA, sel)).toBe("");
    // A CA not in the server's form is left out; the command names ca.pem instead.
    const inside = (line: string) => testCA.replace("-----END", `${line}\n-----END`);
    for (const ca of [
      "",
      "x",
      testCA + "EOF\n",
      testCA.replace("MIIB", "MI'IB"),
      "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
      // A line that could end a here-document, or is not whole base64 groups.
      inside("EOF"),
      inside("QUANTUMRADAR_CA_END"),
      inside("AAAAA"),
      inside("A".repeat(68)),
    ]) {
      expect(usableCA(ca)).toBe("");
      const c = installCommand("qr.example", "v1.2.3", ca, sel);
      expect(c.startsWith("curl ")).toBe(true);
      expect(c).toContain("--ca ca.pem --ask-authorization");
    }
    // Without folders the installer reads the usual places, so folders not
    // in hostScope's form give no command rather than a wider one.
    for (const bad of ["--selector etc=/etc; id", "--selector etc=relative", "--selector e tc=/etc", "-selector etc=/etc", `${sel} `]) {
      expect(installCommand("qr.example", "v1.2.3", "", bad)).toBe("");
    }
  });
  it("counts down to expiry", () => {
    const at = Date.parse("2026-12-12T00:10:00Z");
    expect(remaining("2026-12-12T00:10:00Z", at - 600_000)).toBe("10:00");
    expect(remaining("2026-12-12T00:10:00Z", at - 61_500)).toBe("1:01");
    expect(remaining("2026-12-12T00:10:00Z", at - 9_000)).toBe("0:09");
    expect(remaining("2026-12-12T00:10:00Z", at - 999)).toBe("");
    expect(remaining("2026-12-12T00:10:00Z", at + 5_000)).toBe("");
    expect(remaining("not a time", at)).toBe("");
  });
});

group("enrollment", () => {
  const asset = "aaaaaaaa-0000-4000-8000-0000000000e1";
  const id = "ffffffff-0000-4000-8000-0000000000e1";
  const statusPath = `/v1/assets/${asset}/enrollments/${id}`;
  let clipboard: string[];
  let state: string;
  beforeEach(() => {
    vi.useFakeTimers({ now: Date.parse("2026-12-12T00:00:00Z") });
    vi.spyOn(document, "cookie", "get").mockReturnValue(`__Host-qr_csrf=${csrf}`);
    vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
    clipboard = [];
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn(async (t: string) => void clipboard.push(t)) } });
    state = "waiting";
    replies["/v1/install"] = json(200, { server: "qr.example", ca: testCA, release: "v1.2.3" });
    replies[`/v1/assets/${asset}/enrollments`] = json(201, { enrollmentId: id, authorization: "secret-auth-9", expiresAt: "2026-12-12T00:10:00Z" });
    replies[statusPath] = (_url, init) =>
      init?.method === "DELETE"
        ? json(200, { resourceId: id, replayed: false })
        : json(200, { enrollmentId: id, state, expiresAt: "2026-12-12T00:10:00Z", collectorId: state === "enrolled" ? collectorC : null });
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });
  const tick = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));
  const polls = () => requests.filter((r) => r.url === statusPath && (r.init?.method ?? "GET") === "GET");
  const issue = async (onEnrolled = vi.fn()) => {
    render(<Enrollment assetId={asset} selectors="--selector etc=/etc" onEnrolled={onEnrolled} />);
    await tick(0);
    fireEvent.click(screen.getByRole("button", { name: "Issue an enrollment" }));
    await tick(0);
    return onEnrolled;
  };

  it("waits for the collector in the background and reports it assigned", async () => {
    const onEnrolled = await issue();
    expect(screen.getByRole("status").textContent).toBe("Waiting for the collector to enroll…");
    expect(screen.getByText("Expires in 10:00.")).toBeTruthy();
    await tick(pollMs);
    expect(screen.getByText("Expires in 9:55.")).toBeTruthy();
    expect(polls()).toHaveLength(1);
    // Polls never count as activity, and never carry the authorization.
    expect(new Headers(polls()[0]!.init?.headers).get("QR-Background")).toBe("1");
    expect(requests.some((r) => r.url.includes("secret-auth-9") || String(r.init?.body ?? "").includes("secret-auth-9"))).toBe(false);
    state = "enrolled";
    await tick(pollMs);
    expect(screen.getByRole("status").textContent).toMatch(/^The collector is enrolled and assigned to this host/);
    expect(screen.queryByText("secret-auth-9")).toBeNull();
    expect(screen.queryByLabelText("Install command")).toBeNull();
    expect(onEnrolled).toHaveBeenCalledTimes(1);
    // Once enrolled it stops asking.
    await tick(pollMs * 4);
    expect(polls()).toHaveLength(2);
    expect(onEnrolled).toHaveBeenCalledTimes(1);
  });

  it("says when a check fails, offering sign-in only when the session ended", async () => {
    await issue();
    let fail = json(503, { code: "unavailable", requestId: "req-6" });
    replies[statusPath] = () => fail;
    await tick(pollMs);
    const line = () => screen.getByText(/Could not check just now/);
    expect(line().textContent).toMatch(/Could not check just now: .*req-6/);
    expect(within(line()).queryByRole("link")).toBeNull();
    fail = json(401, { code: "unauthenticated", requestId: "req-7" });
    await tick(pollMs);
    expect(line().textContent).toBe("Could not check just now: Your session has ended. Sign in again");
    expect(within(line()).getByRole("link", { name: "Sign in again" })).toBeTruthy();
    // A good answer clears it.
    replies[statusPath] = json(200, { enrollmentId: id, state: "waiting", expiresAt: "2026-12-12T00:10:00Z", collectorId: null });
    await tick(pollMs);
    expect(screen.queryByText(/Could not check just now/)).toBeNull();
  });

  it("clears the authorization once copied", async () => {
    await issue();
    fireEvent.click(screen.getByRole("button", { name: "Copy authorization" }));
    await tick(0);
    expect(clipboard).toEqual(["secret-auth-9"]);
    expect(screen.queryByText("secret-auth-9")).toBeNull();
    expect(screen.getByText(/copied and cleared from this page/)).toBeTruthy();
    expect(window.location.href).not.toContain("secret-auth-9");
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain("secret-auth-9");
    // The command never holds it.
    fireEvent.click(screen.getByRole("button", { name: "Copy command" }));
    await tick(0);
    expect(clipboard[1]).toContain("--ask-authorization");
    expect(clipboard[1]).not.toContain("secret-auth-9");
  });

  it("clears the authorization after 60 seconds even if not copied", async () => {
    await issue();
    await tick(secretMs - 1);
    expect(screen.getByText("secret-auth-9")).toBeTruthy();
    await tick(1);
    expect(screen.queryByText("secret-auth-9")).toBeNull();
    expect(screen.getByText(/cleared from this page after 60 seconds/)).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Waiting for the collector to enroll…");
  });

  it("offers a new enrollment once one expires", async () => {
    await issue();
    state = "expired";
    await tick(pollMs);
    expect(screen.getByRole("alert").textContent).toMatch(/expired before a collector used it/);
    expect(screen.queryByText("secret-auth-9")).toBeNull();
    expect(screen.getByRole("button", { name: "Issue a new enrollment" })).toBeTruthy();
    await tick(pollMs * 3);
    expect(polls()).toHaveLength(1);
  });

  it("stops waiting when revoked, and drops a reply that arrives late", async () => {
    // Hold the next status reply until after the revoke.
    const real = fetch;
    let release: () => void = () => {};
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === statusPath && (init?.method ?? "GET") === "GET") await new Promise<void>((r) => (release = r));
        return real(url, init);
      }),
    );
    const onEnrolled = await issue();
    await tick(pollMs);
    state = "enrolled";
    fireEvent.click(screen.getByRole("button", { name: "Revoke it" }));
    fireEvent.click(screen.getByRole("button", { name: "Revoke enrollment" }));
    await tick(0);
    expect(screen.getByText("The enrollment is revoked.")).toBeTruthy();
    expect(screen.queryByText("secret-auth-9")).toBeNull();
    release();
    await tick(0);
    expect(screen.getByText("The enrollment is revoked.")).toBeTruthy();
    expect(onEnrolled).not.toHaveBeenCalled();
    await tick(pollMs * 3);
    expect(polls()).toHaveLength(1);
  });

  it("asks for settings the server does not have", async () => {
    replies["/v1/install"] = json(200, { server: "qr.example", ca: "", release: "" });
    await issue();
    // Without a command there is nothing to copy, and the page says what is missing.
    expect(screen.queryByLabelText("Install command")).toBeNull();
    expect(screen.queryByRole("button", { name: "Copy command" })).toBeNull();
    expect(screen.getByText("Fill in the server address and the collector release to see the command.")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Collector release"), { target: { value: "v2.0.0" } });
    const c = screen.getByLabelText("Install command").textContent!;
    expect(c.startsWith("curl ")).toBe(true);
    expect(c).toContain("--server qr.example --ca ca.pem --ask-authorization --version v2.0.0 --selector etc=/etc");
    expect(screen.getByText(/First copy the server's CA certificate to the host as ca\.pem/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Server address"), { target: { value: "qr.example; id" } });
    expect(screen.queryByLabelText("Install command")).toBeNull();
  });
});

group("live views", () => {
  const now = Date.parse("2026-12-12T12:00:00Z");
  const host = "11111111-1111-4111-8111-111111111111";
  const scanA = "33333333-3333-4333-8333-333333333333";
  const scanB = "44444444-4444-4444-8444-444444444444";
  const scan = (over: Partial<ScanStatus> = {}): ScanStatus => ({
    id: scanA,
    assetId: host,
    assetName: "web-01",
    collectorId: "cccccccc-0000-4000-8000-000000000001",
    mode: "full",
    source: "host",
    startedAt: "2026-12-12T11:58:00Z",
    receivedAt: "2026-12-12T11:58:00Z",
    finishedAt: null,
    state: "open",
    outcome: null,
    projectedAt: null,
    projection: null,
    batches: 2,
    observations: 140,
    visited: 0,
    eligible: null,
    coverage: [],
    omissions: [],
    note: null,
    ...over,
  });
  const sealed = (over: Partial<ScanStatus> = {}) =>
    scan({
      id: scanB,
      assetName: "db-01",
      assetId: "22222222-2222-4222-8222-222222222222",
      receivedAt: "2026-12-12T09:00:00Z",
      finishedAt: "2026-12-12T09:05:00Z",
      state: "sealed",
      outcome: "partial",
      projection: "projected",
      visited: 5,
      eligible: 8,
      coverage: [
        {
          detector: "x509-certificate",
          detectorVersion: "1",
          eligible: 8,
          visited: 5,
          skipped: 1,
          inaccessible: 2,
          unsupported: 0,
          budgetExceeded: 0,
        },
      ],
      ...over,
    });
  beforeEach(() => {
    vi.useFakeTimers({ now });
    vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });
  const tick = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));
  const reads = (prefix: string) => requests.filter((r) => r.url.startsWith(prefix));
  const background = (r: { init: RequestInit | undefined }) => new Headers(r.init?.headers).get("QR-Background") === "1";

  it("guides a host operator without mistaking incomplete coverage for a clean scan", () => {
    expect(scanGuidance(undefined)).toContain("first scan");
    expect(scanGuidance(scan())).toContain("Receiving");
    expect(scanGuidance(scan({ state: "expired" }))).toContain("timed out");
    expect(scanGuidance(sealed({ outcome: "failed" }))).toContain("Collection failed");
    expect(scanGuidance(sealed({ projection: "failed" }))).toContain("could not be updated");
    expect(scanGuidance(sealed({ projection: "pending" }))).toContain("earlier data");
    expect(scanGuidance(sealed())).toContain("partial");
    // A partial scan says why, in words, for every scan, not only one setup.
    expect(scanGuidance(sealed({ omissions: ["unsupported", "inaccessible"] }))).toBe(
      "Coverage was partial: some items are never read, such as symbolic links and special files; some files could not be read.",
    );
    expect(partialReason(sealed({ omissions: ["excluded", "budget", "spool", "unstable", "cancelled", "brand_new"] }))).toBe(
      "Some paths are excluded by the scope; a size, depth or time limit was reached; the collector had no room to keep results; files changed during the scan; the scan was stopped; brand_new.",
    );
    expect(partialReason(sealed())).toBe("");
    expect(partialReason(sealed({ outcome: "complete", omissions: ["excluded"] }))).toBe("");
    expect(scanGuidance(sealed({ outcome: "complete", observations: 0 }))).toContain("scope");
    expect(scanGuidance(sealed({ outcome: "complete", observations: 1 }))).toContain("review priorities");
  });

  it("says where a scan is, in words", () => {
    expect(scanChips(scan())).toEqual([{ text: "Running", tone: "running" }]);
    expect(scanChips(scan({ state: "expired" }))).toEqual([{ text: "Timed out", tone: "bad" }]);
    expect(scanChips(sealed({ outcome: "complete" })).map((c) => c.text)).toEqual(["Complete"]);
    expect(scanChips(sealed({ projection: "pending" })).map((c) => c.text)).toEqual(["Partial", "Updating findings"]);
    expect(scanChips(sealed({ outcome: "failed", projection: "failed" }))).toEqual([
      { text: "Failed", tone: "bad" },
      { text: "Findings not updated", tone: "bad" },
    ]);
    expect(progressText(scan())).toBe("2 batches and 140 items received so far");
    expect(progressText(scan({ batches: 1, observations: 1 }))).toBe("1 batch and 1 item received so far");
    expect(progressText(scan({ state: "expired", batches: 1 }))).toBe("Stopped after 1 batch; nothing from it was kept");
    expect(progressText(sealed())).toBe("Read 5 of 8");
    expect(progressText(sealed({ visited: 1200, eligible: 15000 }))).toBe("Read 1,200 of 15,000");
    expect(progressText(sealed({ eligible: null }))).toBe("Read 5; the total was not known");
  });

  it("reads list filters from a link, dropping what it does not know", () => {
    expect(scanFiltersFrom(`assetId=${host.toUpperCase()}&state=open`)).toEqual({ assetId: host, state: "open" });
    expect(scanFiltersFrom("assetId=../v1/audit&state=done&sort=x")).toEqual({ assetId: "", state: "" });
    expect(listHash({ assetId: "", state: "" })).toBe("#/scan");
    expect(listHash({ assetId: host, state: "expired" })).toBe(`#/scan?assetId=${host}&state=expired`);
  });

  it("tells times relative to now", () => {
    expect(relativeTime("2026-12-12T11:59:30Z", now)).toBe("just now");
    expect(relativeTime("2026-12-12T11:59:15Z", now)).toBe("1 minute ago");
    expect(relativeTime("2026-12-12T11:15:00Z", now)).toBe("45 minutes ago");
    expect(relativeTime("2026-12-12T09:00:00Z", now)).toBe("3 hours ago");
    expect(relativeTime("2026-12-12T11:00:00Z", now)).toBe("1 hour ago");
    expect(relativeTime("2026-12-11T12:00:00Z", now)).toBe("yesterday");
    expect(relativeTime("2026-12-10T12:00:00Z", now)).toBe("2 days ago");
    expect(relativeTime("2026-12-12T14:00:00Z", now)).toBe("in 2 hours");
    expect(relativeTime("not a time", now)).toBe("not a time");
  });

  it("never lets a late background answer replace a newer read", async () => {
    const pending: ((v: string) => void)[] = [];
    const fetcher = vi.fn(() => new Promise<string>((resolve) => pending.push(resolve)));
    const { result } = renderHook(() => useLoad(fetcher, "k"));
    await act(async () => pending[0]!("first"));
    act(() => result.current[2]());
    expect(fetcher).toHaveBeenLastCalledWith(expect.objectContaining({ background: true }));
    act(() => result.current[1]());
    expect(fetcher).toHaveBeenLastCalledWith(expect.objectContaining({ background: false }));
    await act(async () => pending[2]!("retried"));
    await act(async () => pending[1]!("late refresh"));
    expect(result.current[0]).toEqual({ state: "ok", value: "retried" });
  });

  it("lists scans with names, states and progress, and keeps them fresh in the background", async () => {
    const empty = "55555555-5555-4555-8555-555555555555";
    let items = [
      scan(),
      sealed({ omissions: ["inaccessible"] }),
      sealed({ id: empty, assetName: "empty-01", outcome: "complete", visited: 0, eligible: 0 }),
    ];
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/scans"] = () => json(200, { items, nextCursor: null });
    window.location.hash = "#/scan";
    render(<App />);
    await tick(0);
    const table = screen.getByRole("table");
    expectLabelledByColumn(table);
    expect(within(table).getByText("web-01")).toBeTruthy();
    expect(within(table).getByText("Running")).toBeTruthy();
    expect(within(table).getByText("2 minutes ago")).toBeTruthy();
    expect(within(table).getByText("Partial")).toBeTruthy();
    expect(within(table).getByText("Some files could not be read.").closest("tr")!.textContent).toContain("Partial");
    expect(within(table).getByRole("progressbar", { name: "Read 5 of 8" })).toBeTruthy();
    expect(within(table).getByRole("progressbar", { name: "2 batches and 140 items received so far" })).toBeTruthy();
    // A scan with nothing to read is done, not empty.
    const none = within(table).getByRole("progressbar", { name: "Read 0 of 0" }) as HTMLProgressElement;
    expect([none.value, none.max]).toEqual([1, 1]);
    fireEvent.click(within(table).getByRole("button", { name: "More for Scan of db-01" }));
    expect(screen.getByRole("link", { name: "Only scans of db-01" }).getAttribute("href")).toBe(
      "#/scan?assetId=22222222-2222-4222-8222-222222222222",
    );
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    const first = reads("/v1/scans");
    expect(first).toHaveLength(1);
    expect(background(first[0]!)).toBe(false);

    // The running scan finishes; the page follows without a reload.
    items = [sealed({ id: scanA, assetName: "web-01", outcome: "complete", projection: "pending" }), sealed()];
    await tick(refreshMs - 1);
    expect(reads("/v1/scans")).toHaveLength(1);
    await tick(1);
    expect(reads("/v1/scans")).toHaveLength(2);
    expect(background(reads("/v1/scans")[1]!)).toBe(true);
    expect(within(screen.getByRole("table")).getByText("Updating findings")).toBeTruthy();
    expect(within(screen.getByRole("table")).queryByText("Running")).toBeNull();
    expect(screen.queryByText("Loading…")).toBeNull();

    // A refresh that fails keeps what the page shows.
    replies["/v1/scans"] = json(503, { code: "unavailable", requestId: "req-9" });
    await tick(refreshMs);
    expect(within(screen.getByRole("table")).getByText("Updating findings")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    // Opening a row shows that scan; its host is the row's name.
    fireEvent.click(within(screen.getByRole("table")).getByRole("button", { name: "web-01" }));
    expect(window.location.hash).toBe(`#/scan/${scanA}`);
    window.location.hash = "#/scan";
    // One that finds the session over says so.
    replies["/v1/scans"] = json(401, { code: "unauthenticated", requestId: "req-10" });
    await tick(refreshMs);
    expect(screen.getByRole("alert").textContent).toMatch(/Your session has ended/);
  });

  it("narrows the list to a host and a state from the address", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/scans"] = (url) => json(200, { items: url.includes("state=expired") ? [] : [scan()], nextCursor: null });
    window.location.hash = `#/scan?assetId=${host}`;
    render(<App />);
    await tick(0);
    const q = () => new URLSearchParams(reads("/v1/scans?").at(-1)!.url.split("?")[1]);
    expect(q().get("assetId")).toBe(host);
    expect(q().has("state")).toBe(false);
    expect(screen.getByRole("button", { name: "Remove filter Host: web-01" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "View host findings" }).getAttribute("href")).toBe(`#/findings?assetId=${host}`);
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "expired" } });
    expect(window.location.hash).toBe(`#/scan?assetId=${host}&state=expired`);
    // The browser announces the new address on its own schedule.
    await vi.waitFor(() => expect(q().get("state")).toBe("expired"));
    await tick(0);
    expect(screen.queryByRole("link", { name: "View host findings" })).toBeNull();
    expect(screen.getByText("No scans match")).toBeTruthy();
    expect(screen.getByText("Show all scans to see the rest.")).toBeTruthy();
    // Taking the host off shows every host's scans, still in that state.
    fireEvent.click(screen.getByRole("button", { name: /^Remove filter Host:/ }));
    expect(window.location.hash).toBe("#/scan?state=expired");
  });

  it("shows one scan, refreshing only while it can still change", async () => {
    let current = scan();
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies[`/v1/scans/${scanA}`] = () => json(200, current);
    window.location.hash = `#/scan/${scanA.toUpperCase()}`;
    render(<App />);
    await tick(0);
    expect(screen.getByRole("heading", { name: "Scan" })).toBeTruthy();
    expect(screen.getByText("still running")).toBeTruthy();
    expect(screen.getByText(/Updates every 15 seconds/)).toBeTruthy();
    current = sealed({ id: scanA, assetName: "web-01", projection: "pending", coverage: sealed().coverage });
    await tick(refreshMs);
    expect(screen.getByText("Certificates")).toBeTruthy();
    expect(screen.getByText("Read 5 of 8")).toBeTruthy();
    expectLabelledByColumn(screen.getByRole("table"));
    expect(screen.getByText("Updating findings")).toBeTruthy();
    current = { ...current, projection: "projected" };
    await tick(refreshMs);
    expect(screen.queryByText("Updating findings")).toBeNull();
    expect(screen.queryByText(/Updates every 15 seconds/)).toBeNull();
    const seen = reads(`/v1/scans/${scanA}`).length;
    expect(seen).toBe(3);
    await tick(refreshMs * 4);
    expect(reads(`/v1/scans/${scanA}`)).toHaveLength(seen);
  });

  it("says what happens next after a scan that went wrong, and lets an operator update the findings again", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(`__Host-qr_csrf=${csrf}`);
    let current = sealed({ id: scanA, assetName: "web-01", outcome: "failed", projection: "failed" });
    replies["/auth/session"] = json(200, { subject: "operator-1", role: "operator" });
    replies[`/v1/scans/${scanA}`] = () => json(200, current);
    replies[`/v1/scans/${scanA}/projection/retry`] = json(202, { resourceId: scanA, replayed: false });
    window.location.hash = `#/scan/${scanA}`;
    const view = render(<App />);
    await tick(0);
    const next = screen.getByRole("region", { name: "What happens next" });
    expect(next.textContent).toMatch(/collector reported that this scan failed\. It tries again at the collector's next check-in/);
    expect(next.textContent).toMatch(/findings could not be updated from it/);
    // A failed findings update does not poll: nothing changes on its own.
    await tick(refreshMs * 2);
    expect(reads(`/v1/scans/${scanA}`)).toHaveLength(1);

    current = { ...current, projection: "pending" };
    fireEvent.click(within(next).getByRole("button", { name: "Update the findings again" }));
    await tick(0);
    expect(writes().at(-1)).toMatchObject({ method: "POST", url: `/v1/scans/${scanA}/projection/retry`, body: undefined });
    expect(writes().at(-1)?.headers["X-CSRF-Token"]).toBe(csrf);
    expect(screen.getByText("Queued again. The findings will update shortly.", { selector: "[data-toast] *, [data-toast]" })).toBeTruthy();
    // The page reads the scan again at once, then keeps watching it.
    expect(requests.filter((r) => r.url === `/v1/scans/${scanA}`)).toHaveLength(2);
    expect(screen.getByText("Updating findings")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Update the findings again" })).toBeNull();
    expect(screen.getByText(/Updates every 15 seconds/)).toBeTruthy();
    view.unmount();

    // Someone else got there first: the refusal is explained.
    current = sealed({ id: scanA, assetName: "web-01", outcome: "complete", projection: "failed" });
    replies[`/v1/scans/${scanA}/projection/retry`] = json(404, { code: "projection_not_failed", requestId: "req-9" });
    const again = render(<App />);
    await tick(0);
    expect(screen.getByRole("region", { name: "What happens next" }).textContent).not.toMatch(/collector reported/);
    fireEvent.click(screen.getByRole("button", { name: "Update the findings again" }));
    await tick(0);
    expect(screen.getByRole("alert").textContent).toBe(
      "This scan is not waiting for a retry. Someone may have retried it already; the page shows its latest state (projection_not_failed, request req-9).",
    );
    // Read again after the refusal too (two reads from the first render).
    expect(requests.filter((r) => r.url === `/v1/scans/${scanA}`)).toHaveLength(4);
    again.unmount();
  });

  it("tells a viewer who can update the findings, and stays quiet when a scan went to plan", async () => {
    let current = sealed({ id: scanA, assetName: "web-01", outcome: "partial", projection: "failed", omissions: ["unsupported"] });
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies[`/v1/scans/${scanA}`] = () => json(200, current);
    window.location.hash = `#/scan/${scanA}`;
    const view = render(<App />);
    await tick(0);
    const next = screen.getByRole("region", { name: "What happens next" });
    expect(next.textContent).toMatch(/a partial scan never marks a finding as removed/);
    expect(next.textContent).toMatch(/not read all of its scope: some items are never read, such as symbolic links and special files\./);
    expect(within(next).queryByRole("button")).toBeNull();
    expect(next.textContent).toMatch(/Ask an operator to update the findings again/);
    view.unmount();

    current = scan({ id: scanA, state: "expired" });
    const expired = render(<App />);
    await tick(0);
    expect(screen.getByRole("region", { name: "What happens next" }).textContent).toMatch(/stopped sending before this scan finished/);
    expired.unmount();

    const complete = { id: scanA, outcome: "complete" as const };
    for (const quiet of [sealed({ ...complete, projection: "projected" }), sealed({ ...complete, projection: "pending" }), scan({ id: scanA })]) {
      current = quiet;
      const ok = render(<App />);
      await tick(0);
      expect(screen.getByRole("heading", { name: "Scan" })).toBeTruthy();
      expect(screen.queryByRole("region", { name: "What happens next" })).toBeNull();
      ok.unmount();
    }
  });

  const note = (over: Partial<ScanNote> = {}): ScanNote => ({
    folders: [{ name: "etc", state: "read", sameAs: null }],
    detectors: [{ detector: "x509-certificate", reads: [".crt", ".pem"], files: 1200 }],
    notLookedFor: ["crypto-config", "proc-maps"],
    skipped: [],
    passedOver: 0,
    ...over,
  });

  it("gives a scan's reasons in words, from its note", () => {
    expect(noteReason(note())).toBe("");
    expect(
      noteReason(
        note({
          skipped: [
            { reason: "links", count: 2 },
            { reason: "brand_new", count: 1 },
          ],
        }),
      ),
    ).toBe("Symbolic links are never followed; brand_new.");
    const absent = { name: "opt", state: "absent", sameAs: null };
    expect(noteReason(note({ folders: [absent] }))).toBe("None of the folders to read are on this host.");
    const partial = sealed({ omissions: ["unsupported"], note: note({ skipped: [{ reason: "too_large", count: 1 }] }) });
    expect(partialReason(partial)).toBe("Some files are too large for their type.");
    // A note without a reason leaves the collector's own codes.
    expect(partialReason({ ...partial, note: note() })).toBe("Some items are never read, such as symbolic links and special files.");
  });

  it("shows what a scan covered and skipped", async () => {
    let current = sealed({
      id: scanA,
      note: note({
        folders: [
          { name: "etc", state: "read", sameAs: null },
          { name: "opt", state: "absent", sameAs: null },
          { name: "programs", state: "partial", sameAs: null },
          { name: "srv", state: "not_reached", sameAs: null },
          { name: "system-programs", state: "same", sameAs: "programs" },
          { name: "tomorrow", state: "brand_new", sameAs: null },
        ],
        detectors: [
          { detector: "x509-certificate", reads: [".crt", ".pem"], files: 1200 },
          { detector: "dpkg-installed", reads: ["the dpkg database"], files: 0 },
          { detector: "public-key", reads: [".pub"], files: 0 },
        ],
        skipped: [
          { reason: "links", count: 1263 },
          { reason: "brand_new", count: 1 },
        ],
        passedOver: 4100,
      }),
    });
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies[`/v1/scans/${scanA}`] = () => json(200, current);
    window.location.hash = `#/scan/${scanA}`;
    const show = async () => {
      const view = render(<App />);
      await tick(0);
      return view;
    };
    const covered = () => screen.getByRole("region", { name: "What this scan covered" });
    const rows = (name: string) =>
      within(within(covered()).getByRole("table", { name }))
        .getAllByRole("row")
        .slice(1)
        .map((r) => [...r.children].map((c) => c.textContent));
    let view = await show();
    for (const t of within(covered()).getAllByRole("table")) expectLabelledByColumn(t);
    expect(rows("Folders")).toEqual([
      ["etc", "Read in full"],
      ["opt", "Not on this host"],
      ["programs", "Partly read"],
      ["srv", "Not reached"],
      ["system-programs", "Same as programs, read there"],
      ["tomorrow", "brand_new"],
    ]);
    expect(rows("What it looked for")).toEqual([
      ["Certificates", ".crt.pem", "1,200"],
      ["Installed crypto packages", "the dpkg database", "None found, so packages were not checked"],
      ["Public keys", ".pub", "None found"],
    ]);
    expect(rows("What it skipped")).toEqual([
      ["Symbolic links, never followed", "1,263"],
      ["brand_new", "1"],
    ]);
    expect(covered().textContent).toContain("4,100 files were left alone, because their types are not among those above.");
    expect(covered().textContent).toContain("Not looked for: Crypto settings, Running programs.");
    view.unmount();

    // A complete scan says that nothing was skipped.
    current = sealed({ id: scanA, outcome: "complete", note: note({ passedOver: 1 }) });
    view = await show();
    expect(covered().textContent).toContain("It skipped nothing it was asked to read.");
    expect(covered().textContent).toContain("1 file was left alone, because its type is not among those above.");
    view.unmount();

    // A failed one names the folder it could not open.
    current = sealed({ id: scanA, outcome: "failed", note: note({ folders: [{ name: "opt", state: "failed", sameAs: null }] }) });
    view = await show();
    expect(rows("Folders")).toEqual([["opt", "Could not be opened"]]);
    expect(screen.getByText("The folder opt could not be opened.")).toBeTruthy();
    expect(covered().textContent).toContain("Every file it met was of a type it reads.");
    view.unmount();

    // A scan from before notes says so; a repository's, or one still
    // running, has nothing to say yet.
    current = sealed({ id: scanA });
    view = await show();
    expect(covered().textContent).toContain("This scan did not record what it covered and skipped.");
    view.unmount();
    for (const none of [sealed({ id: scanA, source: "git" }), scan({ id: scanA })]) {
      current = none;
      view = await show();
      expect(screen.queryByRole("region", { name: "What this scan covered" })).toBeNull();
      view.unmount();
    }
  });

  it("refuses a link that does not name a scan, without asking the server", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    window.location.hash = "#/scan/..%2Fv1%2Faudit";
    render(<App />);
    await tick(0);
    expect(screen.getByRole("alert").textContent).toMatch(/does not name a scan/);
    expect(requests.some((r) => r.url.startsWith("/v1/scans") || r.url.startsWith("/v1/audit"))).toBe(false);
  });

  it("names the hosts each collector serves, and copies its ID", async () => {
    const clipboard: string[] = [];
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn(async (t: string) => void clipboard.push(t)) } });
    const id = "aaaaaaaa-0000-4000-8000-000000000001";
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = json(200, {
      items: [
        {
          id,
          status: "suspended",
          heartbeat: null,
          version: "0.3.0",
          capabilities: ["public-key:1", "future-detector:2"],
          lastScanId: scanA,
          assets: [
            { assetId: host, name: "Web server 1", expiresAt: null },
            { assetId: "22222222-2222-4222-8222-222222222222", name: "db-01", expiresAt: "2026-12-12T14:00:00Z" },
          ],
          assetsTruncated: true,
          ...healthy,
        },
        {
          id: "aaaaaaaa-0000-4000-8000-000000000002",
          status: "active",
          heartbeat: null,
          version: "",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
      ],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    await tick(0);
    expectLabelledByColumn(screen.getByRole("table"));
    const [first, second] = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    expect(within(first!).getByRole("rowheader").textContent).toBe("Collector on Web server 1, db-01 and more");
    expect(within(first!).getByText("Suspended")).toBeTruthy();
    expect(within(first!).getByText("Public keys, future-detector")).toBeTruthy();
    expect(
      within(first!)
        .getByRole("link", { name: /Latest scan/ })
        .getAttribute("href"),
    ).toBe(`#/scan/${scanA}`);
    expect(within(second!).getByText("Collector with no host")).toBeTruthy();
    expect(within(second!).getByText("none")).toBeTruthy();
    // The drawer names every host it scans, and keeps the ID in the technical details.
    fireEvent.click(within(first!).getByRole("button", { name: /^Collector on/ }));
    const drawer = within(screen.getByRole("dialog"));
    expect(drawer.getByRole("link", { name: "Web server 1" }).getAttribute("href")).toBe(`#/scan?assetId=${host}`);
    expect(drawer.getByText("in 2 hours")).toBeTruthy();
    expect(drawer.getByText("in 2 hours").parentElement!.textContent!.trim()).toBe("until in 2 hours");
    expect(drawer.getByText("and more not shown")).toBeTruthy();
    expect(drawer.getByTitle(id).closest("details")).toBeTruthy();
    const copy = drawer.getByRole("button", { name: "Copy the collector ID" });
    await act(async () => fireEvent.click(copy));
    expect(clipboard).toEqual([id]);
    expect(copy.textContent).toBe("Copied");
    // Once copied, a screen reader hears that, not the instruction again.
    expect(drawer.getByRole("button", { name: "Copied" })).toBe(copy);
    expect(capabilityLabel("x509-certificate:1")).toBe("Certificates");
  });

  it("shows each collector's state from the server, and refreshes them in the background", async () => {
    const collector = (id: string, heartbeat: string | null, state: string) => ({
      id,
      status: "active",
      heartbeat,
      version: "0.3.0",
      capabilities: [],
      lastScanId: null,
      assets: [],
      assetsTruncated: false,
      ...healthy,
      state,
    });
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    let late = false;
    replies["/v1/collectors"] = () =>
      json(200, {
        items: [
          collector("aaaaaaaa-0000-4000-8000-000000000001", "2026-12-12T11:50:00Z", late ? "late" : "healthy"),
          collector("aaaaaaaa-0000-4000-8000-000000000002", "2026-12-11T08:00:00Z", "offline"),
          collector("aaaaaaaa-0000-4000-8000-000000000003", null, "never_connected"),
          collector("aaaaaaaa-0000-4000-8000-000000000004", null, "sleeping"),
        ],
        nextCursor: null,
      });
    window.location.hash = "#/collectors";
    render(<App />);
    await tick(0);
    const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    // The server's rule decides; an unknown state is shown as it is.
    expect(rows.map((r) => r.querySelector("[data-state]")?.textContent)).toEqual(["Healthy", "Offline", "Never connected", "sleeping"]);
    expect(rows.map((r) => r.querySelector<HTMLElement>("[data-state]")?.dataset.state)).toEqual(["ok", "bad", "muted", "muted"]);
    expect(within(rows[0]!).getByText("10 minutes ago")).toBeTruthy();
    expect(within(rows[1]!).getByText("yesterday").getAttribute("title")).toBeTruthy();
    // The next refresh shows what the server now says, read in the background.
    late = true;
    await tick(refreshMs);
    expect(reads("/v1/collectors").length).toBeGreaterThan(1);
    expect(reads("/v1/collectors").slice(1).every(background)).toBe(true);
    const later = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    expect(later[0]!.querySelector("[data-state]")?.textContent).toBe("Late");
  });
});

group("feedback", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("brings focus back into a drawer when the control holding it was removed", () => {
    function Panel() {
      const [shown, setShown] = useState(true);
      return (
        <Drawer title="Panel" onClose={() => undefined}>
          {shown && (
            <button type="button" onClick={() => setShown(false)}>
              Remove me
            </button>
          )}
          <button type="button">Stay</button>
        </Drawer>
      );
    }
    render(
      <>
        <button type="button">Behind</button>
        <Panel />
      </>,
    );
    const remove = screen.getByRole("button", { name: "Remove me" });
    remove.focus();
    fireEvent.click(remove);
    expect(document.activeElement).toBe(document.body);
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement?.getAttribute("aria-label")).toBe("Close");
    document.body.focus();
    (document.activeElement as HTMLElement | null)?.blur();
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement?.textContent).toBe("Stay");
  });

  it("offers sign-in when a save finds the session ended, and only then", async () => {
    let fail: ApiError = new ApiError(401, "unauthenticated", "req-4");
    function Saver() {
      const [outcome, run] = useAction();
      return (
        <>
          <button
            type="button"
            onClick={() =>
              void run(async () => {
                throw fail;
              })
            }
          >
            Save
          </button>
          <OutcomeLine outcome={outcome} />
        </>
      );
    }
    render(
      <ToastProvider>
        <Saver />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Your session has ended. Sign in again");
    expect(within(alert).getByRole("link", { name: "Sign in again" })).toBeTruthy();
    fail = new ApiError(403, "forbidden", "req-5");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/Your role does not allow this/));
    expect(within(screen.getByRole("alert")).queryByRole("link")).toBeNull();
  });

  it("confirms in a toast that goes after a while, three at most", () => {
    vi.useFakeTimers();
    let show: (t: string) => void = () => undefined;
    function Probe() {
      show = useToast();
      return null;
    }
    render(
      <ToastProvider>
        <Probe />
      </ToastProvider>,
    );
    const region = screen.getByRole("status");
    expect(region.getAttribute("aria-live")).toBe("polite");
    act(() => show("one"));
    act(() => vi.advanceTimersByTime(toastMs / 2));
    act(() => ["two", "three", "four"].forEach((t) => show(t)));
    expect([...region.querySelectorAll("[data-toast]")].map((t) => t.textContent)).toEqual(["two", "three", "four"]);
    act(() => vi.advanceTimersByTime(toastMs - 1));
    expect(region.querySelectorAll("[data-toast]")).toHaveLength(3);
    act(() => vi.advanceTimersByTime(1));
    expect(region.querySelectorAll("[data-toast]")).toHaveLength(0);
  });

  it("does nothing outside a provider", () => {
    let show: (t: string) => void = () => undefined;
    function Probe() {
      show = useToast();
      return null;
    }
    render(<Probe />);
    expect(() => show("nobody listens")).not.toThrow();
    expect(screen.queryByText("nobody listens")).toBeNull();
  });

  it("shows placeholders while loading, still saying so to screen readers", () => {
    render(<Status load={{ state: "loading" }} />);
    const status = screen.getByRole("status");
    expect(within(status).getByText("Loading…").getAttribute("aria-hidden")).toBeNull();
    expect(status.querySelectorAll('[data-skeleton][aria-hidden="true"]')).toHaveLength(3);
  });

  it("changes a collector's status in a drawer that keeps and returns focus", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = json(200, {
      items: [
        {
          id: "cccccccc-0000-4000-8000-000000000009",
          status: "active",
          heartbeat: null,
          version: "1",
          capabilities: [],
          lastScanId: null,
          assets: [],
          assetsTruncated: false,
          ...healthy,
        },
      ],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    const open = await screen.findByRole("button", { name: /^More for/ });
    open.focus();
    fireEvent.click(open);
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    const dialog = screen.getByRole("dialog");
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(document.activeElement?.textContent).toBe("Change status: Collector with no host");
    expect(document.body.className).toMatch(/locked/);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(open);
    expect(document.body.className).toBe("");
  });
});

group("System health", () => {
  const health = {
    status: "warn",
    checks: [
      { area: "TLS certificate", status: "warn", message: "expires on 2027-01-01, in 20 days; replace it soon" },
      { area: "database", status: "ok", message: "connected, schema version 6" },
      { area: "worker", status: "fail", message: "cannot read the job queue" },
    ],
    asOf: new Date().toISOString(),
  };

  it("is offered to administrators only", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    window.location.hash = "#/health";
    render(<App />);
    // A forbidden route falls back to Home.
    await screen.findByRole("heading", { name: "Home" });
    expect(screen.getByRole("link", { name: "Collectors" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "System health" })).toBeNull();
    expect(requests.some((r) => r.url.startsWith("/v1/system/health"))).toBe(false);
  });

  it("shows each check in words, as cards on a phone, and checks again on request", async () => {
    replies["/auth/session"] = json(200, { subject: "admin-1", role: "administrator" });
    replies["/v1/system/health"] = json(200, health);
    window.location.hash = "#/health";
    render(<App />);
    const table = await screen.findByRole("table");
    expect(screen.getByRole("link", { name: "System health" }).getAttribute("aria-current")).toBe("page");
    expect(screen.getByText(/The server is running; some things need attention soon\./)).toBeTruthy();
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      "TLS certificateNeeds attentionexpires on 2027-01-01, in 20 days; replace it soon",
      "DatabaseOKconnected, schema version 6",
      "WorkerFailingcannot read the job queue",
    ]);
    expectLabelledByColumn(table);
    const before = requests.filter((r) => r.url === "/v1/system/health").length;
    fireEvent.click(screen.getByRole("button", { name: "Check again" }));
    await waitFor(() => expect(requests.filter((r) => r.url === "/v1/system/health").length).toBe(before + 1));
  });

  it("explains a failed read", async () => {
    replies["/auth/session"] = json(200, { subject: "admin-1", role: "administrator" });
    replies["/v1/system/health"] = json(503, { code: "unavailable", requestId: "req-9" });
    window.location.hash = "#/health";
    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeTruthy();
  });
});

group("collector health", () => {
  const now = Date.parse("2026-12-12T12:00:00Z");
  const ago = (t: string) => relativeTime(t, now);
  const facts = (over: Partial<CollectorFacts>): CollectorFacts => ({
    state: "healthy",
    status: "active",
    heartbeat: "2026-12-12T11:50:00Z",
    scansWaiting: 0,
    oldestWaitingAt: null,
    lastError: null,
    scansDropped: { dropped: 0, expired: 0, damaged: 0, refused: 0 },
    hostHref: null,
    ...over,
  });
  const hours = (h: number) => new Date(now - h * 3600_000).toISOString();
  const check = "sudo sh collector-install.sh --check";

  it("says what is wrong, what is being done and what to do, for every state", () => {
    const suspended = collectorAdvice(facts({ state: "refused", status: "suspended" }), now, ago);
    expect(suspended.problem).toBe("This collector is suspended, so the server refuses its scans.");
    expect(suspended.steps).toEqual([{ kind: "reactivate", text: "Let it send scans again:" }]);
    const revoked = collectorAdvice(facts({ state: "refused", status: "revoked" }), now, ago);
    expect(revoked.problem).toBe("This collector is revoked and can never send scans again.");
    expect(revoked.steps).toEqual([{ kind: "link", text: "Enroll the host again with a new collector:", href: "#/fleet/add", action: "Add a host" }]);
    const rejected = collectorAdvice(facts({ state: "refused", lastError: "rejected" }), now, ago);
    expect(rejected.problem).toMatch(/refused this collector's certificate/);
    expect(rejected.steps[0]).toMatchObject({ kind: "link", href: "#/fleet/add" });

    const dropping = collectorAdvice(
      facts({ state: "dropping", scansDropped: { dropped: 3, expired: 2, damaged: 0, refused: 1 }, hostHref: "#/scan?assetId=a" }),
      now,
      ago,
    );
    expect(dropping.problem).toBe("3 scans from this host were dropped, so its findings may be out of date.");
    expect(dropping.doing).toBe(
      "It keeps scanning on its timer. Why they were dropped: 2 too old to send (scans wait at most 7 days), 1 refused by the server.",
    );
    expect(dropping.steps).toEqual([
      { kind: "command", text: "Check the collector on the host:", command: check },
      { kind: "command", text: "Then scan again now:", command: "sudo systemctl start quantumradar-collector.service" },
      { kind: "link", text: "See the new scan arrive:", href: "#/scan?assetId=a", action: "Open the host's scans" },
    ]);
    const one = collectorAdvice(facts({ state: "dropping", scansDropped: { dropped: 1, expired: 0, damaged: 1, refused: 0 } }), now, ago);
    expect(one.problem).toBe("1 scan from this host was dropped, so its findings may be out of date.");
    expect(one.steps).toHaveLength(2);

    const offline = collectorAdvice(facts({ state: "offline", heartbeat: hours(30) }), now, ago);
    expect(offline.problem).toBe("Last heard from yesterday.");
    expect(offline.steps.map((s) => (s.kind === "command" ? s.command : ""))).toEqual([check, "systemctl status quantumradar-collector"]);
    expect(collectorAdvice(facts({ state: "offline", heartbeat: null }), now, ago).problem).toBe("Not heard from.");

    const late = collectorAdvice(facts({ state: "late", heartbeat: hours(1) }), now, ago);
    expect(late.problem).toBe("It missed its last two runs; last heard from 1 hour ago.");
    expect(collectorAdvice(facts({ state: "late", heartbeat: null }), now, ago).problem).toMatch(/last heard from never/);

    const behind = collectorAdvice(facts({ state: "behind", scansWaiting: 3, oldestWaitingAt: hours(2) }), now, ago);
    expect(behind.problem).toBe("3 scans are waiting to send, the oldest from 2 hours ago.");
    expect(behind.doing).toBe("It resends them on every run.");
    // Under a day old, there is nothing to do yet; over a day, check.
    expect(behind.steps).toEqual([]);
    expect(collectorAdvice(facts({ state: "behind", scansWaiting: 1, oldestWaitingAt: hours(24) }), now, ago).steps).toEqual([]);
    const old = collectorAdvice(facts({ state: "behind", scansWaiting: 1, oldestWaitingAt: hours(24.01) }), now, ago);
    expect(old.problem).toBe("1 scan is waiting to send, the oldest from yesterday.");
    expect(old.steps).toEqual([{ kind: "command", text: "Check the collector on the host:", command: check }]);
    expect(collectorAdvice(facts({ state: "behind", scansWaiting: 2 }), now, ago).problem).toBe("2 scans are waiting to send.");
    expect(collectorAdvice(facts({ state: "behind", scansWaiting: null }), now, ago).problem).toBe("0 scans are waiting to send.");

    const never = collectorAdvice(facts({ state: "never_connected", heartbeat: null }), now, ago);
    expect(never.steps.map((s) => (s.kind === "command" ? s.command : ""))).toEqual([
      "sudo systemctl enable --now quantumradar-collector.timer",
      check,
    ]);
    expect(collectorAdvice(facts({}), now, ago)).toEqual({ problem: "Nothing needs doing.", doing: "It reports on every run.", steps: [] });
    expect(collectorAdvice(facts({ state: "sleeping" }), now, ago).problem).toBe(
      "The server reports the state sleeping, which this console does not know yet.",
    );
  });

  it("names states, reasons and filters in words, and keeps unknown codes", () => {
    expect(collectorStateLabel("dropping")).toBe("Scans dropped");
    expect(collectorStateLabel("sleeping")).toBe("sleeping");
    expect(collectorStateTone("behind")).toBe("warn");
    expect(collectorStateTone("sleeping")).toBe("muted");
    expect(droppedReasons({ dropped: 5, expired: 0, damaged: 1, refused: 0 })).toBe(
      "1 damaged on the host's disk, 4 for reasons the host did not keep",
    );
    expect(stateFilter("state=behind,late&x=1")).toBe("behind,late");
    expect(stateFilter("")).toBe("");
    expect(filterLabel("attention")).toBe("collectors that need attention");
    expect(filterLabel("behind,never_connected,odd")).toBe("collectors that are behind or never connected or odd");
  });

  const collector = (over: Record<string, unknown>) => ({
    id: "dddddddd-0000-4000-8000-000000000001",
    status: "active",
    heartbeat: "2026-12-12T11:50:00Z",
    version: "0.5.0",
    capabilities: [],
    lastScanId: null,
    assets: [{ assetId: "11111111-1111-4111-8111-111111111111", name: "web-1", expiresAt: null }],
    assetsTruncated: false,
    ...healthy,
    ...over,
  });

  beforeEach(() => {
    vi.useFakeTimers({ now, shouldAdvanceTime: true });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("explains a collector that is behind in its drawer, with a command to copy", async () => {
    const clipboard: string[] = [];
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn(async (t: string) => void clipboard.push(t)) } });
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = json(200, {
      items: [collector({ state: "behind", scansWaiting: 3, oldestWaitingAt: "2026-12-10T12:00:00Z", lastError: "unavailable" })],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    const details = await screen.findByRole("button", { name: "Collector on web-1" });
    expect(screen.getByRole("table").querySelector("[data-state]")?.textContent).toBe("Behind");
    expectLabelledByColumn(screen.getByRole("table"));
    details.focus();
    fireEvent.click(details);
    const dialog = screen.getByRole("dialog");
    // Focus lands on the heading, so a screen reader starts there.
    expect(document.activeElement?.textContent).toBe("Collector on web-1");
    expect(within(dialog).getByText("3 scans are waiting to send, the oldest from 2 days ago.")).toBeTruthy();
    expect(within(dialog).getByText("It resends them on every run.")).toBeTruthy();
    expect(within(dialog).getByText("the server could not be reached")).toBeTruthy();
    const copy = within(dialog).getByRole("button", { name: `Copy the command ${check}` });
    await act(async () => fireEvent.click(copy));
    expect(clipboard).toEqual([check]);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(details);
  });

  it("reactivates a suspended collector only after a confirmation", async () => {
    const id = "dddddddd-0000-4000-8000-000000000001";
    let status = "suspended";
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = () => json(200, { items: [collector(status === "active" ? {} : { status, state: "refused" })], nextCursor: null });
    replies[`/v1/collectors/${id}/status`] = () => {
      status = "active";
      return json(200, { resourceId: id, replayed: false });
    };
    window.location.hash = "#/collectors";
    render(
      <ToastProvider>
        <App />
      </ToastProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Collector on web-1" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("Refused")).toBeTruthy();
    expect(within(dialog).getByText("This collector is suspended, so the server refuses its scans.")).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "Reactivate: Collector on web-1" }));
    // Asking changes nothing yet; focus rests on Cancel.
    expect(requests.some((r) => r.init?.method === "PUT")).toBe(false);
    expect(document.activeElement?.textContent).toBe("Cancel");
    fireEvent.click(within(dialog).getByRole("button", { name: "Reactivate" }));
    await waitFor(() => expect(screen.getAllByText("Collector reactivated.").length).toBeGreaterThan(0));
    const put = requests.find((r) => r.init?.method === "PUT");
    expect(JSON.parse(String(put?.init?.body))).toEqual({ status: "active", reasonCode: "reactivated" });
    // The list reads again and the drawer follows it.
    await waitFor(() => expect(within(screen.getByRole("dialog")).getByText("Healthy")).toBeTruthy());
    expect(within(screen.getByRole("dialog")).getByText("Nothing needs doing.")).toBeTruthy();
  });

  it("links straight to the next step for a refused or dropping collector", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = json(200, {
      items: [
        collector({ state: "refused", lastError: "rejected" }),
        collector({
          id: "dddddddd-0000-4000-8000-000000000002",
          assets: [{ assetId: "11111111-1111-4111-8111-111111111111", name: "web-2", expiresAt: null }],
          state: "dropping",
          scansDropped: { dropped: 2, expired: 2, damaged: 0, refused: 0 },
        }),
      ],
      nextCursor: null,
    });
    window.location.hash = "#/collectors";
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Collector on web-1" }));
    expect(within(screen.getByRole("dialog")).getByRole("link", { name: "Add a host" }).getAttribute("href")).toBe("#/fleet/add");
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Collector on web-2" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("2 scans from this host were dropped, so its findings may be out of date.")).toBeTruthy();
    expect(within(dialog).getByRole("link", { name: "Open the host's scans" }).getAttribute("href")).toBe(
      "#/scan?assetId=11111111-1111-4111-8111-111111111111",
    );
    expect(within(dialog).getAllByRole("button", { name: /^Copy the command/ })).toHaveLength(2);
  });

  it("filters by state from the link, and changes the filter", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = (url) =>
      json(200, { items: url.includes("state=behind") ? [collector({ state: "behind", scansWaiting: 1 })] : [], nextCursor: null });
    window.location.hash = "#/collectors?state=attention";
    render(<App />);
    expect(await screen.findByText("No collectors that need attention")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Show all collectors" }).getAttribute("href")).toBe("#/collectors");
    expect(requests.some((r) => r.url.startsWith("/v1/collectors?") && r.url.includes("state=attention"))).toBe(true);
    const select = screen.getByLabelText("Show") as HTMLSelectElement;
    expect(select.value).toBe("attention");
    await act(async () => {
      fireEvent.change(select, { target: { value: "behind" } });
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    expect(window.location.hash).toBe("#/collectors?state=behind");
    expect(await screen.findByText("Behind", { selector: "[data-state]" })).toBeTruthy();
    await act(async () => {
      fireEvent.change(select, { target: { value: "" } });
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    expect(window.location.hash).toBe("#/collectors");
  });

  it("keeps a filter it does not know, for the server to explain", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/collectors"] = json(400, { code: "invalid_filter", requestId: "r" });
    window.location.hash = "#/collectors?state=sleeping";
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toMatch(/A filter has a value the server does not know/);
    expect((screen.getByLabelText("Show") as HTMLSelectElement).value).toBe("sleeping");
  });

  const summary = (attention: number) => ({ byState: { healthy: 1 }, attention, total: attention + 1 });

  it("counts collectors that need attention on Home and Fleet", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    replies["/v1/assets"] = json(200, { items: [], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies["/v1/collectors/summary"] = json(200, summary(2));
    render(<App />);
    const link = await screen.findByRole("link", { name: "Open Collectors" });
    expect(link.getAttribute("href")).toBe("#/collectors?state=attention");
    expect(link.parentElement?.textContent).toBe("2 collectors need attention. Open Collectors");
    cleanup();
    replies["/v1/collectors/summary"] = json(200, summary(1));
    window.location.hash = "#/fleet";
    render(<App />);
    expect((await screen.findByRole("link", { name: "Open Collectors" })).parentElement?.textContent).toBe(
      "1 collector needs attention. Open Collectors",
    );
  });

  it("shows an operator the collectors by state on Home, and says when a count could not be read", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    replies["/v1/assets"] = json(200, { items: [], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies["/v1/collectors/summary"] = json(200, { byState: { healthy: 3, late: 1 }, attention: 1, total: 4 });
    render(<App />);
    const card = await screen.findByRole("region", { name: "Collector health" });
    const links = within(card).getAllByRole("link");
    expect(links.map((a) => a.getAttribute("href"))).toEqual(["#/collectors", "#/collectors?state=late", "#/collectors?state=healthy"]);
    expect(screen.getByText("The counts could not be read just now. Reload the page to try again.")).toBeTruthy();
    cleanup();
    replies["/v1/collectors/summary"] = json(200, { byState: {}, attention: 0, total: 0 });
    render(<App />);
    expect(within(await screen.findByRole("region", { name: "Collector health" })).getByText("No collector is enrolled yet.")).toBeTruthy();
  });

  it("says in words when a scope is scanned", () => {
    const every = (scanHours?: number, freshnessHours = 0, dailyUTC?: string) =>
      scheduleText({ freshnessHours, ...(scanHours ? { scanHours } : {}), ...(dailyUTC ? { dailyUTC } : {}) });
    expect([every(24, 30, "04:30"), every(1), every(6), every(168), every(0, 24), every(0, 2), every(0, 0)]).toEqual([
      "Every day at 04:30 UTC",
      "Every hour",
      "Every 6 hours",
      "Every week",
      "12 hours after its last complete or partial scan",
      "1 hour after its last complete or partial scan",
      "Each time the collector checks in",
    ]);
    expect(freshnessText(0)).toBe("Results never count as out of date.");
  });

  it("counts current findings by headline rating on Home", async () => {
    replies["/auth/session"] = json(200, { subject: "viewer-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    const counts = { byPriority: [{ key: "high", count: 1 }], hosts: { affected: 1, total: 4 }, rulesVersion: "2026.12" };
    const byHeadline = (pending: number) => [
      { key: "broken", count: 1 },
      { key: "disallowed", count: 4 },
      { key: "deprecated", count: 0 },
      { key: "acceptable", count: 1200 },
      { key: "unknown", count: 2 },
      { key: "pending", count: pending },
    ];
    replies["/v1/findings/summary"] = json(200, { ...counts, byHeadline: byHeadline(0) });
    render(<App />);
    let card = await screen.findByRole("region", { name: "Findings by rating" });
    expect([...card.querySelectorAll("li")].map((li) => li.textContent)).toEqual([
      "1 Broken",
      "4 Disallowed",
      "0 Deprecated",
      "1,200 Acceptable",
      "2 Can't tell",
    ]);
    // Each count opens the findings it counts.
    expect(
      within(card)
        .getAllByRole("link")
        .map((a) => a.getAttribute("href")),
    ).toEqual(["broken", "disallowed", "deprecated", "acceptable", "unknown"].map((r) => `#/findings?rating=${r}`));
    expect(screen.getByText("1 of 4 hosts have a current finding that a source rates broken, disallowed or deprecated.")).toBeTruthy();
    expect(screen.getByText("2026.12")).toBeTruthy();
    cleanup();
    // Pending shows only while the worker catches up.
    replies["/v1/findings/summary"] = json(200, { ...counts, byHeadline: byHeadline(3) });
    render(<App />);
    card = await screen.findByRole("region", { name: "Findings by rating" });
    expect(card.querySelectorAll("li")[5]?.textContent).toBe("3 Not ranked yet");
    cleanup();
    // The count is a hint: without it Home still shows the checklist.
    replies["/v1/findings/summary"] = json(503, { code: "unavailable", requestId: "r" });
    render(<App />);
    await screen.findByText(/steps done/);
    expect(screen.queryByRole("region", { name: "Findings by rating" })).toBeNull();
  });

  it("shows no count when none need attention or the count cannot be read", async () => {
    replies["/auth/session"] = json(200, { subject: "op-1", role: "operator" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    replies["/v1/assets"] = json(200, { items: [], nextCursor: null });
    replies["/v1/collectors"] = json(200, { items: [], nextCursor: null });
    replies["/v1/collectors/summary"] = json(200, summary(0));
    render(<App />);
    await screen.findByText(/steps done/);
    expect(screen.queryByRole("link", { name: "Open Collectors" })).toBeNull();
    cleanup();
    replies["/v1/collectors/summary"] = json(503, { code: "unavailable", requestId: "r" });
    render(<App />);
    await screen.findByText(/steps done/);
    expect(screen.queryByRole("link", { name: "Open Collectors" })).toBeNull();
    cleanup();
    window.location.hash = "#/fleet";
    render(<App />);
    await screen.findByText(/No hosts are registered yet/);
    await waitFor(() => expect(requests.filter((r) => r.url === "/v1/collectors/summary").length).toBe(3));
    expect(screen.queryByRole("link", { name: "Open Collectors" })).toBeNull();
  });

  it("does not ask for the count for a viewer", async () => {
    replies["/auth/session"] = json(200, { subject: "v-1", role: "viewer" });
    replies["/v1/coverage"] = json(200, coverage);
    replies["/v1/findings"] = json(200, { items: [], nextCursor: null });
    render(<App />);
    await screen.findByText(/steps done/);
    expect(requests.some((r) => r.url.startsWith("/v1/collectors"))).toBe(false);
  });

  it("links a health check to the page it is about, and only inside the console", async () => {
    expect(checkLink("collectors?state=dropping")).toEqual({ href: "#/collectors?state=dropping", text: "Open Collectors" });
    expect(checkLink("collectors")).toEqual({ href: "#/collectors", text: "Open Collectors" });
    for (const bad of [undefined, "", "https://example.com", "//example.com", "../x", "collectors?state=<b>", "Collectors", "collectors#x"]) {
      expect(checkLink(bad)).toBeNull();
    }
    replies["/auth/session"] = json(200, { subject: "admin-1", role: "administrator" });
    replies["/v1/system/health"] = json(200, {
      status: "warn",
      checks: [
        {
          area: "collectors",
          status: "warn",
          message: "Scans from 1 host were dropped in the last 7 days, so their findings may be out of date: web-1.",
          link: "collectors?state=dropping",
        },
        { area: "worker", status: "ok", message: "running", link: "javascript:alert(1)" },
      ],
      asOf: new Date(now).toISOString(),
    });
    window.location.hash = "#/health";
    render(<App />);
    const link = await screen.findByRole("link", { name: "Open Collectors" });
    expect(link.getAttribute("href")).toBe("#/collectors?state=dropping");
    expect(within(screen.getByRole("table")).getAllByRole("link")).toHaveLength(1);
  });
});
