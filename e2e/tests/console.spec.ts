// The console against the real server, worker, Keycloak and demo collector.
// Each test also fails on a CSP violation or a page error (see helpers.ts).
import { randomBytes } from "node:crypto";
import { expect, expectAccessible, signInAtKeycloak, test } from "./helpers";

const pages = [
  { hash: "#/home", title: "Home" },
  { hash: "#/coverage", title: "Coverage" },
  { hash: "#/findings", title: "Findings" },
  { hash: "#/scan", title: "Scans" },
  { hash: "#/fleet", title: "Fleet" },
  { hash: "#/collectors", title: "Collectors" },
  { hash: "#/health", title: "System health" },
];

test("the demo collector's findings arrive and open in a drawer", async ({ page }) => {
  test.setTimeout(270_000);
  // The demo collector's first scan may still be on its way.
  await expect(async () => {
    await page.goto("/#/findings");
    await expect(page.getByRole("button", { name: /^Details: / }).first()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 180_000, intervals: [5_000] });

  // The worker ranks each finding moments after it arrives; the list opens
  // with the highest priority first.
  await expect(async () => {
    await page.reload();
    await expect(page.locator("td .priority").first()).toHaveText(/^(High|Medium|Low|Unknown)$/, { timeout: 2_000 });
  }).toPass({ timeout: 60_000, intervals: [2_000] });

  const details = page.getByRole("button", { name: /^Details: / }).first();
  const name = (await details.getAttribute("aria-label"))!.replace(/^Details: /, "");
  await details.click();
  const drawer = page.getByRole("dialog", { name });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("heading", { name })).toBeFocused();
  await expect(drawer.getByRole("heading", { name: "Priority" })).toBeVisible();
  const tier = await page.locator("td .priority").first().innerText();
  await expect(drawer.locator(".priority").first()).toHaveText(tier);
  await expect(drawer.getByText(/^Ranked by rule /)).toBeVisible();
  await expectAccessible(page, ".drawer");

  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(details).toBeFocused();
});

for (const { hash, title } of pages) {
  test(`${title} meets WCAG 2.2 AA as axe checks it`, async ({ page }) => {
    await page.goto(`/${hash}`);
    await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
    // Wait for the page's first load to finish, so axe sees the content.
    await expect(page.locator("[aria-busy=true]")).toHaveCount(0);
    await expectAccessible(page);
  });
}

test("System health shows the server's own checks", async ({ page }) => {
  await page.goto("/#/health");
  const table = page.getByRole("table");
  for (const area of ["Collector issuer", "TLS certificate", "Database", "Worker", "Collectors"]) {
    await expect(table.getByRole("rowheader", { name: area })).toBeVisible();
  }
  // Match the row by its header and check its text, not its whole
  // accessible name, which the stacked layout under 768 px extends.
  const database = table.getByRole("row").filter({ has: page.getByRole("rowheader", { name: "Database" }) });
  await expect(database).toContainText("OK");
  await expect(database).toContainText(/connected, schema version \d+/);
});

test("a host added with the wizard gets an enrollment to install with", async ({ page }) => {
  const host = `e2e-${randomBytes(3).toString("hex")}`;
  await page.goto("/#/fleet");
  await page.getByRole("button", { name: "Add a host" }).first().click();
  const wizard = page.getByRole("region", { name: "Add a host" });

  await wizard.getByLabel("Host name").fill(host);
  await wizard.getByLabel("Display name (optional)").fill(`End to end ${host}`);
  // Detectors, then folders: the defaults the wizard offers.
  for (let step = 0; step < 3; step++) await wizard.getByRole("button", { name: "Next" }).click();
  await expect(wizard.getByRole("heading", { level: 3, name: "Review" })).toBeVisible();
  await expectAccessible(page, ".wizard");
  await wizard.getByRole("button", { name: "Add the host" }).click();

  await expect(wizard.getByRole("status").filter({ hasText: "is added" })).toContainText(`End to end ${host}`);
  await wizard.getByRole("button", { name: "Issue an enrollment" }).click();
  const enrollment = wizard.getByRole("region", { name: "Enrollment" });
  await expect(enrollment.getByRole("status")).toHaveText(/Waiting for the collector/);
  // The command appears once the release to install is named.
  await wizard.getByLabel("Collector release").fill("v0.1.0");
  await expect(wizard.getByLabel("Install command")).toContainText("install.sh");
  await expectAccessible(page, ".wizard");

  // The authorization is not left behind: end the enrollment.
  await enrollment.getByRole("button", { name: "Revoke it" }).click();
  const confirm = wizard.getByRole("group", { name: /^Revoke this enrollment\?/ });
  await expect(confirm.getByRole("button", { name: "Cancel" })).toBeFocused();
  await confirm.getByRole("button").first().click();
  await expect(wizard.getByText("The enrollment is revoked.")).toBeVisible();

  await wizard.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("cell", { name: new RegExp(`End to end ${host}`) }).first()).toBeVisible();
});

test("signing in from a deep link returns to the same page", async ({ browser }) => {
  // A browser with no session at all, so this sign-in is its own.
  const context = await browser.newContext({ storageState: undefined });
  const page = await context.newPage();
  await page.goto("/#/collectors");
  await page.getByRole("link", { name: "Sign in" }).click();
  await signInAtKeycloak(page);
  await expect(page).toHaveURL(/#\/collectors$/);
  await expect(page.getByRole("heading", { level: 1, name: "Collectors" })).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
  await context.close();
});

test("a narrow screen keeps finding filters reachable and restores focus", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/#/findings");
  const details = page.getByRole("button", { name: /^Details: / }).first();
  await expect(details).toBeVisible();
  await expect(page.getByRole("searchbox")).toBeVisible();
  await details.focus();
  await page.keyboard.press("Enter");
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Close" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(details).toBeFocused();
});
