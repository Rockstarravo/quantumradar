// The reviewed golden answers (internal/golden/manifest.json), checked in
// the browser against the real path: a Git commit of
// internal/golden/testdata/repo is scanned by the offline scanner image,
// uploaded by the collector, projected and ranked by the worker, and read
// through the console's own API and its finding drawer. The engine, the
// detector and the server pipeline check the same answers in Go tests;
// this one proves nothing between the scanner and the screen changes them.
//
// QR_E2E_SCANNER_IMAGE names the scanner image (CI builds it with
// `docker compose --profile source build scanner`) and QR_E2E_COLLECTOR
// the collector binary. Missing either fails the test: it never skips.
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { api, expect, opener, technical, test } from "./helpers";

const run = promisify(execFile);

const collector = process.env.QR_E2E_COLLECTOR ?? "";
const scannerImage = process.env.QR_E2E_SCANNER_IMAGE ?? "";
const ca = process.env.QR_E2E_CA ?? "";
const enrollURL = process.env.QR_E2E_ENROLL_URL ?? "https://localhost:8443";
const collectorURL = process.env.QR_E2E_COLLECTOR_URL ?? "https://localhost:9443";

const golden = resolve(dirname(fileURLToPath(import.meta.url)), "../../internal/golden");

// The source scanner's detectors, as a repository scope names them
// (internal/discovery/source.Detectors without versions).
const detectors = ["go-stdlib", "python-api", "java-api", "dependency-manifest", "source-config"];

type Advice = { code: string; purpose?: string; algorithms: string[]; keyBits?: number };
type Expect = {
  ruleId: string;
  exposure: string;
  classical: string;
  tier: string;
  purposes: string[];
  keyBits: number | null;
  keyBitsFromName: boolean;
  advice: Advice[];
  missingFacts: string[];
  assumedFacts: string[];
  headline: string;
  ratings: { authority: string; classical: string }[];
  reasonsInclude: string[];
};
type Case = {
  id: string;
  context: string;
  evidence: { kind: string; algorithm?: string; library?: string; purpose?: string; keyBits?: number };
  fixture?: { file: string; line: number };
  expect: Expect;
};
type Manifest = { contexts: Record<string, Record<string, unknown>>; cases: Case[] };
type Assessment = Omit<Expect, "tier" | "advice" | "keyBits" | "headline" | "reasonsInclude"> & {
  priority: string;
  headlineAuthority: string;
  reasonCodes: string[];
  keyBits?: number;
  recommendations: Advice[];
  contextRevision: number;
};
type Finding = {
  artifactKind: string;
  evidence: { line: number | null; algorithm: string | null; library: string | null; purpose: string | null; keyBits: number | null } | null;
  assessment: Assessment | null;
};

const sorted = (list: string[]) => `[${[...list].sort().join(" ")}]`;
const advice = (list: Advice[]) =>
  sorted(list.map((a) => `${a.code}(${a.purpose ?? ""})=${a.algorithms.join(",")}${a.keyBits !== undefined ? `@${a.keyBits}` : ""}`));

// differences lists how an assessment read through the API differs from
// the reviewed answer, field by field, as internal/golden.Compare does.
function differences(x: Expect, a: Assessment): string[] {
  const out: string[] = [];
  const field = (name: string, want: unknown, got: unknown) => {
    if (JSON.stringify(want) !== JSON.stringify(got)) out.push(`${name}: want ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
  };
  field("ruleId", x.ruleId, a.ruleId);
  field("exposure", x.exposure, a.exposure);
  field("classical", x.classical, a.classical);
  field("tier", x.tier, a.priority);
  field("purposes", x.purposes, a.purposes);
  field("keyBits", x.keyBits, a.keyBits ?? null);
  field("keyBitsFromName", x.keyBitsFromName, a.keyBitsFromName);
  field("advice", advice(x.advice), advice(a.recommendations ?? []));
  field("missingFacts", sorted(x.missingFacts), sorted(a.missingFacts));
  field("assumedFacts", sorted(x.assumedFacts), sorted(a.assumedFacts));
  field("headline", x.headline, a.headlineAuthority || "none");
  const ratings = (list: { authority: string; classical: string }[]) => sorted(list.map((r) => `${r.authority}:${r.classical}`));
  field("ratings", ratings(x.ratings), ratings(a.ratings ?? []));
  if (!x.reasonsInclude.every((code) => a.reasonCodes.includes(code))) field("reasonsInclude", sorted(x.reasonsInclude), sorted(a.reasonCodes));
  return out;
}

// holds reports whether a finding carries exactly the case's evidence, at
// the fixture's line.
function holds(c: Case, f: Finding): boolean {
  const e = f.evidence;
  return (
    !!e &&
    f.artifactKind === c.evidence.kind &&
    e.line === c.fixture!.line &&
    (e.algorithm ?? undefined) === c.evidence.algorithm &&
    (e.library ?? undefined) === c.evidence.library &&
    (e.purpose ?? undefined) === c.evidence.purpose &&
    (e.keyBits ?? undefined) === c.evidence.keyBits
  );
}

const git = (cwd: string, ...args: string[]) =>
  run("git", ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", ...args], { timeout: 60_000 });

test("the reviewed golden answers survive the scanner, collector, worker, API and console", async ({ page }) => {
  test.setTimeout(8 * 60_000);
  if (!collector || !existsSync(collector)) throw new Error("set QR_E2E_COLLECTOR to the collector binary (see e2e/README.md)");
  if (!scannerImage) throw new Error("set QR_E2E_SCANNER_IMAGE to the scanner image (see e2e/README.md)");

  const manifest = JSON.parse(readFileSync(join(golden, "manifest.json"), "utf8")) as Manifest;
  const cases = manifest.cases.filter((c) => c.fixture);
  expect(cases.length).toBeGreaterThan(0);
  const contexts = new Set(cases.map((c) => c.context));
  expect([...contexts]).toHaveLength(1);
  const [contextName] = [...contexts];

  const asset = randomUUID();
  const scope = randomUUID();
  const handle = `golden-${asset.slice(0, 8)}`;
  const work = mkdtempSync(join(tmpdir(), "qr-e2e-golden-"));
  const repo = join(work, "repo");
  const state = join(work, "state");
  const keys = join(work, "keys");
  mkdirSync(state, { mode: 0o700 });
  mkdirSync(keys, { mode: 0o700 });

  try {
    // One commit of the fixture repository, as the scanner reads it.
    cpSync(join(golden, "testdata", "repo"), repo, { recursive: true });
    await git(repo, "init", "-q");
    await git(repo, "add", ".");
    await git(repo, "-c", "user.name=Golden", "-c", "user.email=golden@example.invalid", "commit", "-qm", "golden fixture");
    const commit = (await git(repo, "rev-parse", "HEAD")).stdout.trim();

    await page.goto("/#/home");
    await api(page, "PUT", `/v1/assets/${asset}`, { kind: "repository", namespace: "e2e", externalIdentity: asset, displayHandle: handle });
    await api(page, "PUT", `/v1/assets/${asset}/scopes/${scope}`, { revision: 1, selectorHandles: ["repo"], detectors, freshnessHours: 24 });
    const grant = await api<{ authorization: string }>(page, "POST", `/v1/assets/${asset}/enrollments`);
    const authorization = join(work, "authorization");
    writeFileSync(authorization, grant.authorization, { mode: 0o600 });
    await run(collector, ["enroll", "-state", state, "-server", enrollURL, "-ca", ca, "-authorization-file", authorization]);
    rmSync(authorization);

    // The scanner holds only the scope's source key, read-only, with no
    // network, as the documented offline run does.
    const key = join(keys, "source.key");
    await run(collector, ["source-key", "-state", state, "-asset", asset, "-scope", scope, "-out", key]);
    chmodSync(keys, 0o700);
    const uid = process.getuid!();
    const gid = process.getgid!();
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
        `${uid}:${gid}`,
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
    const report = join(work, "report.json");
    writeFileSync(report, scanned.stdout, { mode: 0o600 });
    await run(collector, [
      "source-upload",
      "-state",
      state,
      "-server",
      collectorURL,
      "-ca",
      ca,
      "-asset",
      asset,
      "-scope",
      scope,
      "-revision",
      "1",
      "-report",
      report,
    ]);

    // Describe the repository as the fixture cases were reviewed.
    await api(page, "PUT", `/v1/assets/${asset}/context`, { revision: 1, ...manifest.contexts[contextName!] });

    // Wait until every finding is ranked with that description, then
    // compare each fixture case with what the console's API returns.
    let findings: Finding[] = [];
    await expect
      .poll(
        async () => {
          findings = (await api<{ items: Finding[] }>(page, "GET", `/v1/findings?assetId=${asset}&limit=100`)).items;
          return cases.every((c) => findings.some((f) => holds(c, f) && f.assessment?.contextRevision === 1));
        },
        { timeout: 90_000, intervals: [2_000] },
      )
      .toBe(true);
    const failures: string[] = [];
    for (const c of cases) {
      for (const f of findings.filter((f) => holds(c, f))) {
        for (const d of differences(c.expect, f.assessment!)) failures.push(`${c.id}: ${d}`);
      }
    }
    expect(failures).toEqual([]);

    // The drawer shows the same rule, priority and key size for every
    // fixture case. The row is the one for the case's algorithm at its
    // line: a Go file's import of the same package is a separate finding.
    for (const c of cases) {
      // A full load, so no request of the previous page is cut off.
      await page.goto("about:blank");
      await page.goto(`/#/findings?assetId=${asset}&algorithm=${encodeURIComponent(c.evidence.algorithm!)}`);
      const row = page.getByRole("row").filter({ has: page.getByRole("rowheader").filter({ hasText: new RegExp(`, line ${c.fixture!.line}$`) }) });
      await expect(row, c.id).toHaveCount(1);
      await expect(row.locator("[data-priority]"), c.id).toHaveText(c.expect.tier.replace(/^./, (l) => l.toUpperCase()));
      await opener(row).click();
      const drawer = page.getByRole("dialog");
      await expect((await technical(drawer)).getByText(new RegExp(`^Ranked by rule ${c.expect.ruleId} in rules `)), c.id).toBeVisible();
      if (c.expect.keyBits !== null) {
        const size = `${c.expect.keyBits} bits${c.expect.keyBitsFromName ? ", as the algorithm's name states" : ""}`;
        await expect(drawer.locator("dt", { hasText: "Key size assessed" }).locator("+ dd"), c.id).toHaveText(size);
      } else {
        await expect(drawer.getByText("Key size assessed"), c.id).toHaveCount(0);
      }
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
