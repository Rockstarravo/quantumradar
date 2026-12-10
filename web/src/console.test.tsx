import { afterEach, beforeEach, describe as group, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "./App";
import { summarize } from "./views/FindingsView";
import { ApiError, csrfToken, describe, getJSON } from "./api";

type Reply = { status: number; body: unknown };

let replies: Record<string, Reply | ((url: string) => Reply)>;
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
      const reply = typeof r === "function" ? r(url) : r;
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
    expect(describe(err)).toBe("Your role cannot see this (request req-9).");
  });

  it("describes each kind of failure", () => {
    expect(describe(new ApiError(0, "network_error", ""))).toMatch(/could not be reached/);
    expect(describe(new ApiError(429, "rate_limited", "r"))).toMatch(/Too many requests/);
    expect(describe(new ApiError(503, "unavailable", "r"))).toMatch(/unavailable/);
    expect(describe(new ApiError(400, "invalid_cursor", "r"))).toBe("The request was refused: invalid_cursor (request r).");
    expect(describe(new Error("x"))).toBe("Something went wrong.");
  });

  it("reports an unreachable server", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("offline"))));
    const err = await getJSON("/v1/coverage").catch((e: unknown) => e);
    expect((err as ApiError).status).toBe(0);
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
});
