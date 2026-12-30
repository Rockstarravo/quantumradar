// Browser tests against a running quickstart (docker compose up). See
// e2e/README.md for the environment they read.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { connect } from "node:tls";
import { defineConfig, devices } from "@playwright/test";
import { stateDir } from "./state";

const ca = process.env.QR_E2E_CA;
if (!ca) throw new Error("set QR_E2E_CA to the quickstart's ca.pem (docker compose cp server:/config/public/ca.pem ...)");

// Chromium accepts the quickstart's servers only after Node has verified
// each one's certificate against the development root: the verified keys,
// and no others, are then pinned for the browser. Certificates are never
// skipped, and nothing is added to a system trust store.
const root = readFileSync(ca);
const consoleURL = new URL(process.env.QR_E2E_URL ?? "https://localhost:10443");
const keycloakURL = new URL(process.env.QR_E2E_KEYCLOAK_URL ?? "https://localhost:8843");
const pins = await Promise.all([consoleURL, keycloakURL].map((u) => verifiedKey(u.hostname, Number(u.port || 443))));

function verifiedKey(host: string, port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port, servername: host, ca: root, rejectUnauthorized: true }, () => {
      const der = socket.getPeerX509Certificate()!.publicKey.export({ type: "spki", format: "der" });
      socket.end();
      resolve(createHash("sha256").update(der).digest("base64"));
    });
    socket.on("error", (e) => reject(new Error(`${host}:${port} is not served with a certificate from ${ca}: ${e.message}`)));
  });
}

const afterStop = "after a stop";

export default defineConfig({
  testDir: "tests",
  // The tests share one quickstart and change it, so they run in order.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  // Failure snapshots can hold an enrollment authorization: they are
  // written to the private state folder and never uploaded.
  outputDir: `${stateDir}/results`,
  reporter: process.env.CI ? [["list"], ["github"]] : "list",
  use: {
    baseURL: consoleURL.origin,
    launchOptions: { args: [`--ignore-certificate-errors-spki-list=${pins.join(",")}`] },
    // Pages show enrollment authorizations; keep them out of any file.
    trace: "off",
    screenshot: "off",
    video: "off",
  },
  projects: [
    { name: "sign-in", testMatch: /sign-in\.setup\.ts/ },
    {
      name: "desktop",
      dependencies: ["sign-in"],
      use: { ...devices["Desktop Chrome"], colorScheme: "light", storageState: `${stateDir}/admin.json` },
    },
    // The same flows in dark mode with reduced motion: axe checks contrast
    // in the dark palette, and nothing may depend on an animation ending.
    // The collector's walk through its states and the golden answers run
    // once, in light mode: each makes its own asset and scan.
    {
      name: "desktop dark",
      dependencies: ["desktop"],
      testIgnore: /(collector-health|golden)\.spec\.ts/,
      use: { ...devices["Desktop Chrome"], colorScheme: "dark", reducedMotion: "reduce", storageState: `${stateDir}/admin.json` },
    },
    // A run of its own, once the quickstart was stopped and started again.
    { name: afterStop, testMatch: /after-stop\.check\.ts/, use: { ...devices["Desktop Chrome"] } },
  ].filter((p) => (p.name === afterStop) === !!process.env.QR_E2E_AFTER_STOP),
});
