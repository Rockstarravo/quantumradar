// A real collector, run on this machine against the quickstart, through a
// relay in front of the server's collector listener that the test stops and
// starts. It walks one collector through the states the console shows:
// never connected, behind (its scan waits while the listener is down),
// healthy once it is delivered, refused while suspended, and dropping once
// a waiting scan expires, which System health also warns about. Late and
// Offline need 30 minutes or a day of silence, so the console's unit tests
// and the server's integration tests cover them instead.
//
// QR_E2E_COLLECTOR names the collector binary (CI copies it from the
// server image), and QR_E2E_SHOTS the folder for the screenshot of each
// state. The screenshots show only the Collectors and System health pages,
// never an enrollment authorization.
import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, connect, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import type { Page } from "@playwright/test";
import { expect, expectAccessible, test } from "./helpers";
import { stateDir } from "../state";

const run = promisify(execFile);

const collector = process.env.QR_E2E_COLLECTOR ?? "";
const ca = process.env.QR_E2E_CA ?? "";
const shots = process.env.QR_E2E_SHOTS ?? `${stateDir}/shots`;
const enrollURL = process.env.QR_E2E_ENROLL_URL ?? "https://localhost:8443";
const listener = new URL(process.env.QR_E2E_COLLECTOR_URL ?? "https://localhost:9443");

// The detectors a host scope runs, as the server names them.
const detectors = ["x509-certificate", "public-key", "crypto-config", "dpkg-installed", "elf-needed"];

// Relay forwards a local port to the collector listener while it is up;
// while it is down nothing listens there, as if the listener had stopped.
class Relay {
  private server: Server | null = null;
  private readonly sockets = new Set<Socket>();
  constructor(readonly port: number) {}

  async start() {
    const server = createServer((inbound) => {
      const outbound = connect(Number(listener.port || 443), listener.hostname);
      for (const s of [inbound, outbound]) {
        this.sockets.add(s);
        s.on("close", () => this.sockets.delete(s));
        s.on("error", () => s.destroy());
      }
      inbound.pipe(outbound).pipe(inbound);
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.port, "127.0.0.1", resolve);
    });
    this.server = server;
  }

  async stop() {
    const server = this.server;
    this.server = null;
    for (const s of this.sockets) s.destroy();
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  get url() {
    return `https://localhost:${this.port}`;
  }
}

// api calls the console's API from the signed-in page, as the console
// itself does: same origin, session cookie and CSRF token.
async function api<T>(page: Page, method: string, path: string, body?: unknown): Promise<T> {
  const result = await page.evaluate(
    async ({ method, path, body }) => {
      const csrf = document.cookie
        .split(";")
        .map((c) => c.trim().split("="))
        .find(([name]) => name === "__Host-qr_csrf")?.[1];
      const resp = await fetch(path, {
        method,
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrf ?? "" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: resp.status, text: await resp.text() };
    },
    { method, path, body },
  );
  if (result.status >= 300) throw new Error(`${method} ${path}: ${result.status} ${result.text}`);
  return JSON.parse(result.text) as T;
}

test.describe.configure({ mode: "serial" });

test("a collector's stuck and dropped scans show in the console with a next step", async ({ page }) => {
  test.setTimeout(6 * 60_000);
  if (!collector || !existsSync(collector)) throw new Error("set QR_E2E_COLLECTOR to the collector binary (see e2e/README.md)");
  mkdirSync(shots, { recursive: true, mode: 0o700 });

  const asset = randomUUID();
  const scope = randomUUID();
  const handle = `e2e-${asset.slice(0, 8)}`;
  const work = mkdtempSync(join(tmpdir(), "qr-e2e-collector-"));
  const state = join(work, "state");
  const root = join(work, "root");
  mkdirSync(state, { mode: 0o700 });
  mkdirSync(root);
  writeFileSync(join(root, "nginx.conf"), "ssl_protocols TLSv1;\n");
  writeFileSync(join(work, "policy.json"), JSON.stringify({ selectors: { [handle]: { root, exclude: [] } } }));
  const relay = new Relay(19443 + Math.floor(Math.random() * 500));

  const cli = (...args: string[]) => run(collector, args, { timeout: 120_000 }).catch((e: { stdout?: string; stderr?: string }) => e);
  const scan = () =>
    cli("managed-scan", "-state", state, "-server", relay.url, "-ca", ca, "-asset", asset, "-scope", scope, "-revision", "1", "-root", root);
  const check = () => cli("check", "-state", state, "-server", relay.url, "-ca", ca, "-policy", join(work, "policy.json"));
  // The scans waiting in the spool: one folder each, named by scan ID.
  const scanID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const spooled = () => (existsSync(join(state, "spool")) ? readdirSync(join(state, "spool")).filter((n) => scanID.test(n)) : []);

  // spoolOne scans while the listener is down and stops the collector
  // once the scan is saved, rather than wait out its retries.
  const spoolOne = async () => {
    const before = spooled().length;
    const child = spawn(
      collector,
      ["managed-scan", "-state", state, "-server", relay.url, "-ca", ca, "-asset", asset, "-scope", scope, "-revision", "1", "-root", root],
      { stdio: "ignore" },
    );
    await expect.poll(() => spooled().length, { timeout: 60_000 }).toBe(before + 1);
    child.kill("SIGTERM");
    await new Promise((resolve) => child.once("exit", resolve));
  };

  // openCollector shows the collector's row and opens its drawer.
  const openCollector = async (chip: string) => {
    await page.goto("/#/collectors");
    const row = page.getByRole("row").filter({ hasText: handle });
    await expect(row.locator(".chip")).toHaveText(chip, { timeout: 30_000 });
    await row.getByRole("button", { name: /^Details of collector/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.locator(".chip")).toHaveText(chip);
    return drawer;
  };
  const closeDrawer = async () => {
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
  };

  try {
    await page.goto("/#/home");
    await api(page, "PUT", `/v1/assets/${asset}`, {
      kind: "host",
      namespace: "e2e",
      externalIdentity: asset,
      displayHandle: handle,
    });
    await api(page, "PUT", `/v1/assets/${asset}/scopes/${scope}`, {
      revision: 1,
      selectorHandles: [handle],
      detectors,
      freshnessHours: 24,
    });
    const grant = await api<{ authorization: string }>(page, "POST", `/v1/assets/${asset}/enrollments`);
    const authorization = join(work, "authorization");
    writeFileSync(authorization, grant.authorization, { mode: 0o600 });
    await run(collector, ["enroll", "-state", state, "-server", enrollURL, "-ca", ca, "-authorization-file", authorization]);
    rmSync(authorization);

    // Enrolled, never reported: the next step is to start its timer.
    let drawer = await openCollector("Never connected");
    await expect(drawer.getByText("This collector enrolled but has never reported.")).toBeVisible();
    await expect(drawer.getByRole("button", { name: /^Copy the command sudo systemctl enable --now/ })).toBeVisible();
    await page.screenshot({ path: `${shots}/1-never-connected.png` });
    await closeDrawer();

    // The listener is down: the scan waits on the host. With it back, the
    // collector's check tells the server, and the console shows Behind.
    await spoolOne();
    await relay.start();
    await check();
    drawer = await openCollector("Behind");
    await expect(drawer.getByText(/^1 scan is waiting to send, the oldest from (just now|\d+ minutes? ago)\.$/)).toBeVisible();
    await expect(drawer.getByText("It resends them on every run.")).toBeVisible();
    await expectAccessible(page, ".drawer");
    await page.screenshot({ path: `${shots}/2-behind.png` });
    await closeDrawer();

    // The next run delivers it: Healthy, the chip alone.
    await scan();
    drawer = await openCollector("Healthy");
    await expect(drawer.getByText("Nothing needs doing.")).toBeVisible();
    await page.screenshot({ path: `${shots}/3-healthy.png` });
    await closeDrawer();

    // Suspended: Refused, and Reactivate after a confirmation restores it.
    const row = page.getByRole("row").filter({ hasText: handle });
    await row.getByRole("button", { name: /^Change status of/ }).click();
    await page.getByLabel("New status").selectOption("suspended");
    await page.getByLabel("Reason code").fill("e2e_pause");
    await page.getByRole("button", { name: "Change status", exact: true }).click();
    await expect(page.getByText("Saved.", { exact: true }).first()).toBeVisible();
    await closeDrawer();
    drawer = await openCollector("Refused");
    await expect(drawer.getByText("This collector is suspended, so the server refuses its scans.")).toBeVisible();
    await page.screenshot({ path: `${shots}/4-refused.png` });
    await drawer.getByRole("button", { name: /^Reactivate collector/ }).click();
    const confirm = drawer.getByRole("group", { name: /send scans again\?$/ });
    await expect(confirm.getByRole("button", { name: "Cancel" })).toBeFocused();
    await confirm.getByRole("button", { name: "Reactivate" }).click();
    await expect(drawer.locator(".chip")).toHaveText("Healthy", { timeout: 30_000 });
    await closeDrawer();

    // A scan that waits longer than the spool keeps it expires: the next
    // run drops it, and the console and System health say so.
    await relay.stop();
    await spoolOne();
    const [waiting] = spooled();
    const metaFile = join(state, "spool", waiting!, "meta.json");
    const meta = JSON.parse(readFileSync(metaFile, "utf8")) as { spooledAt: string };
    meta.spooledAt = new Date(Date.parse(meta.spooledAt) - 8 * 24 * 3600_000).toISOString();
    writeFileSync(metaFile, JSON.stringify(meta), { mode: 0o600 });
    await relay.start();
    await scan();
    drawer = await openCollector("Scans dropped");
    await expect(drawer.getByText("1 scan from this host was dropped, so its findings may be out of date.")).toBeVisible();
    await expect(drawer.getByText(/1 too old to send/)).toBeVisible();
    await expect(drawer.getByRole("button", { name: "Copy the command sudo sh collector-install.sh --check" })).toBeVisible();
    await expectAccessible(page, ".drawer");
    await page.screenshot({ path: `${shots}/5-scans-dropped.png` });
    await closeDrawer();

    await page.goto("/#/health");
    const warning = page.getByRole("row").filter({ hasText: "were dropped in the last 7 days" });
    await expect(warning).toContainText(handle);
    await expect(warning.getByRole("link", { name: "Open Collectors" })).toHaveAttribute("href", "#/collectors?state=dropping");
    await page.screenshot({ path: `${shots}/6-system-health.png` });
    await warning.getByRole("link", { name: "Open Collectors" }).click();
    await expect(page.getByLabel("Show")).toHaveValue("dropping");
    await expect(page.getByRole("row").filter({ hasText: handle })).toBeVisible();

    // This is the collector's real input, not an API-seeded finding. A
    // regression in detection, projection or ranking must fail the journey.
    await expect(async () => {
      await page.goto(`/#/findings?assetId=${asset}&algorithm=TLSv1`);
      await page.reload();
      await expect(page.locator("td .priority")).toHaveText("High", { timeout: 2_000 });
    }).toPass({ timeout: 45_000, intervals: [2_000] });
    await page.getByRole("button", { name: /^Details: / }).click();
    const decision = page.getByRole("dialog");
    await expect(decision.getByText(/^Ranked by rule tlsv1 in rules /)).toBeVisible();
    await expect(decision.getByText("Move to TLSv1.3 or TLSv1.2.")).toBeVisible();
    await closeDrawer();

    // Home counts it among the collectors that need attention.
    await page.goto("/#/home");
    await expect(page.locator(".attention")).toContainText(/collectors? needs? attention/);
  } finally {
    await relay.stop();
    rmSync(work, { recursive: true, force: true });
  }
});
