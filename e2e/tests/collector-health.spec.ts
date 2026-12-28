// A real collector, run on this machine against the quickstart, through a
// relay in front of the server's collector listener that the test stops and
// starts. It walks one collector through the states the console shows:
// never connected, behind (its scan waits while the listener is down),
// healthy once it is delivered, refused while suspended, and dropping once
// a waiting scan expires, which System health also warns about. The scans
// that wait are of a small repository the collector is also assigned:
// source-upload scans it from a report and keeps the scan while the
// listener is down, which managed-run cannot do, because it needs the
// server's plans before it scans. Late and
// Offline need 30 minutes or a day of silence, so the console's unit tests
// and the server's integration tests cover them instead.
//
// QR_E2E_COLLECTOR names the collector binary (CI copies it from the
// server image), QR_E2E_SCANNER_IMAGE the offline scanner's image, and QR_E2E_SHOTS the folder for the screenshot of each
// state. The screenshots show only the Collectors and System health pages,
// never an enrollment authorization.
import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, connect, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { api, expect, expectAccessible, opener, technical, test } from "./helpers";
import { stateDir } from "../state";

const run = promisify(execFile);

const collector = process.env.QR_E2E_COLLECTOR ?? "";
const scannerImage = process.env.QR_E2E_SCANNER_IMAGE ?? "";
const ca = process.env.QR_E2E_CA ?? "";
const shots = process.env.QR_E2E_SHOTS ?? `${stateDir}/shots`;
const enrollURL = process.env.QR_E2E_ENROLL_URL ?? "https://localhost:8443";
const listener = new URL(process.env.QR_E2E_COLLECTOR_URL ?? "https://localhost:9443");

// The detectors a host scope runs, as the server names them.
const detectors = ["x509-certificate", "public-key", "crypto-config", "dpkg-installed", "elf-needed"];
// And those a repository scope runs.
const sourceDetectors = ["go-stdlib", "python-api", "java-api", "dependency-manifest", "source-config"];

const git = (cwd: string, ...args: string[]) =>
  run("git", ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", ...args], { timeout: 60_000 });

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

test.describe.configure({ mode: "serial" });

test("a collector's stuck and dropped scans show in the console with a next step", async ({ page }) => {
  test.setTimeout(6 * 60_000);
  if (!collector || !existsSync(collector)) throw new Error("set QR_E2E_COLLECTOR to the collector binary (see e2e/README.md)");
  if (!scannerImage) throw new Error("set QR_E2E_SCANNER_IMAGE to the scanner image (see e2e/README.md)");
  mkdirSync(shots, { recursive: true, mode: 0o700 });

  const asset = randomUUID();
  const scope = randomUUID();
  const repoAsset = randomUUID();
  const repoScope = randomUUID();
  const handle = `e2e-${asset.slice(0, 8)}`;
  const work = mkdtempSync(join(tmpdir(), "qr-e2e-collector-"));
  const state = join(work, "state");
  const root = join(work, "root");
  const repo = join(work, "repo");
  const keys = join(work, "keys");
  const policy = join(work, "policy.json");
  mkdirSync(state, { mode: 0o700 });
  mkdirSync(keys, { mode: 0o700 });
  mkdirSync(root);
  mkdirSync(repo);
  writeFileSync(join(root, "nginx.conf"), "ssl_protocols TLSv1;\n");
  writeFileSync(join(repo, "README.md"), "A repository for the collector health test.\n");
  writeFileSync(policy, JSON.stringify({ selectors: { [handle]: { root, exclude: [] } } }), { mode: 0o600 });
  const relay = new Relay(19443 + Math.floor(Math.random() * 500));

  const cli = (...args: string[]) => run(collector, args, { timeout: 120_000 }).catch((e: { stdout?: string; stderr?: string }) => e);
  // scan is the collector's timer run: it delivers what waits, then scans
  // the host's due plans.
  const scan = () => cli("managed-run", "-state", state, "-server", relay.url, "-ca", ca, "-policy", policy);
  const check = () => cli("check", "-state", state, "-server", relay.url, "-ca", ca, "-policy", policy);

  // report scans the repository with the offline scanner, holding only the
  // scope's source key, read-only, with no network. Each report is a new
  // scan, because its times differ.
  const report = async (n: number) => {
    const key = join(keys, "source.key");
    if (!existsSync(key)) await run(collector, ["source-key", "-state", state, "-asset", repoAsset, "-scope", repoScope, "-out", key]);
    chmodSync(keys, 0o700);
    const commit = (await git(repo, "rev-parse", "HEAD")).stdout.trim();
    const scanned = await run(
      "docker",
      [
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "512m",
        "--pids-limit",
        "128",
        "--tmpfs",
        "/tmp:size=64m,mode=1777",
        "--user",
        `${process.getuid!()}:${process.getgid!()}`,
        "-v",
        `${repo}:/repo:ro`,
        "-v",
        `${keys}:/keys:ro`,
        scannerImage,
        "-repo",
        "/repo",
        "-commit",
        commit,
        "-locator-key",
        "/keys/source.key",
      ],
      { timeout: 180_000, maxBuffer: 16 << 20 },
    );
    const file = join(work, `report-${n}.json`);
    writeFileSync(file, scanned.stdout, { mode: 0o600 });
    return file;
  };
  // The scans waiting in the spool: one folder each, named by scan ID.
  const scanID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const spooled = () => (existsSync(join(state, "spool")) ? readdirSync(join(state, "spool")).filter((n) => scanID.test(n)) : []);

  // spoolOne uploads a new repository scan while the listener is down and
  // stops the collector once the scan is saved, rather than wait out its
  // retries.
  let reports = 0;
  const spoolOne = async () => {
    const file = await report(++reports);
    const before = spooled().length;
    const child = spawn(
      collector,
      [
        "source-upload",
        "-state",
        state,
        "-server",
        relay.url,
        "-ca",
        ca,
        "-asset",
        repoAsset,
        "-scope",
        repoScope,
        "-revision",
        "1",
        "-report",
        file,
      ],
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
    await expect(row.locator("[data-state]")).toHaveText(chip, { timeout: 30_000 });
    await opener(row).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.locator("[data-state]")).toHaveText(chip);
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
    const enrolled = await run(collector, ["enroll", "-state", state, "-server", enrollURL, "-ca", ca, "-authorization-file", authorization]);
    rmSync(authorization);

    // The same collector also scans a small repository.
    const { collectorId } = JSON.parse(enrolled.stdout.trim().split("\n").at(-1)!) as { collectorId: string };
    await git(repo, "init", "-q");
    await git(repo, "add", ".");
    await git(repo, "-c", "user.name=E2E", "-c", "user.email=e2e@example.invalid", "commit", "-qm", "repository for the health test");
    await api(page, "PUT", `/v1/assets/${repoAsset}`, {
      kind: "repository",
      namespace: "e2e",
      externalIdentity: repoAsset,
      displayHandle: `repo-${asset.slice(0, 8)}`,
    });
    await api(page, "PUT", `/v1/assets/${repoAsset}/scopes/${repoScope}`, {
      revision: 1,
      selectorHandles: ["repo"],
      detectors: sourceDetectors,
      freshnessHours: 24,
    });
    await api(page, "PUT", `/v1/collectors/${collectorId}/assignments/${repoAsset}`, { expiresAt: null });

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
    await expectAccessible(page, "[role=dialog]");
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
    await row.getByRole("button", { name: /^More for / }).click();
    await row.getByRole("button", { name: "Change status" }).click();
    await page.getByLabel("New status").selectOption("suspended");
    await page.getByLabel("Reason code").fill("e2e_pause");
    await page.getByRole("button", { name: "Change status", exact: true }).click();
    await expect(page.getByText("Saved.", { exact: true }).first()).toBeVisible();
    await closeDrawer();
    drawer = await openCollector("Refused");
    await expect(drawer.getByText("This collector is suspended, so the server refuses its scans.")).toBeVisible();
    await page.screenshot({ path: `${shots}/4-refused.png` });
    await drawer.getByRole("button", { name: /^Reactivate: Collector on / }).click();
    const confirm = drawer.getByRole("group", { name: /send scans again\?/ });
    await expect(confirm.getByRole("button", { name: "Cancel" })).toBeFocused();
    await confirm.getByRole("button", { name: "Reactivate" }).click();
    await expect(drawer.locator("[data-state]")).toHaveText("Healthy", { timeout: 30_000 });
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
    await expectAccessible(page, "[role=dialog]");
    await page.screenshot({ path: `${shots}/5-scans-dropped.png` });
    await closeDrawer();

    await page.goto("/#/health");
    const warning = page.getByRole("row").filter({ hasText: "were dropped in the last 7 days" });
    await expect(warning).toContainText(handle);
    await expect(warning.getByRole("link", { name: "Open Collectors" })).toHaveAttribute("href", "#/collectors?state=dropping");
    await page.screenshot({ path: `${shots}/6-system-health.png` });
    await warning.getByRole("link", { name: "Open Collectors" }).click();
    await expect(page.getByRole("combobox", { name: "Show", exact: true })).toHaveValue("dropping");
    await expect(page.getByRole("row").filter({ hasText: handle })).toBeVisible();

    // This is the collector's real input, not an API-seeded finding. A
    // regression in detection, projection or ranking must fail the journey.
    await expect(async () => {
      await page.goto(`/#/findings?assetId=${asset}&algorithm=TLSv1`);
      await page.reload();
      await expect(page.locator("td [data-priority]")).toHaveText("High", { timeout: 2_000 });
    }).toPass({ timeout: 45_000, intervals: [2_000] });
    // The headline names the source that set it; NIST wins the tie with IETF.
    await expect(page.locator('td[data-label="Rating"]')).toHaveText("Disallowed · NIST");
    await opener(page).click();
    const decision = page.getByRole("dialog");
    const badges = decision.getByRole("list", { name: "Rating by source" }).locator("[data-rating]");
    await expect(badges).toHaveText(["NIST: Disallowed · sets the headline", "IETF: Disallowed", "BSI: Not covered", "UK NCSC: Disallowed"]);
    await expect(decision.getByRole("link", { name: "Read the source" }).first()).toHaveAttribute("rel", "noopener noreferrer");
    await expect((await technical(decision)).getByText(/^Ranked by rule tlsv1 in rules /)).toBeVisible();
    await expect(decision.getByText("Move to TLS 1.3 or TLS 1.2.")).toBeVisible();
    await closeDrawer();

    // Home counts it among the collectors that need attention.
    await page.goto("/#/home");
    await expect(page.getByRole("status").filter({ hasText: /collectors? needs? attention/ })).toBeVisible();
  } finally {
    await relay.stop();
    rmSync(work, { recursive: true, force: true });
  }
});
