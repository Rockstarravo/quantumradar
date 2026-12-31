// The console against the real server, worker and Keycloak, with the test
// host the preflight check adds (docker compose --profile preflight-check).
// Each test also fails on a CSP violation or a page error (see helpers.ts).
import { randomBytes } from "node:crypto";
import { expect, expectAccessible, opener, signInAtKeycloak, technical, test } from "./helpers";

const pages = [
  { hash: "#/home", title: "Home" },
  { hash: "#/coverage", title: "Coverage" },
  { hash: "#/findings", title: "Findings" },
  { hash: "#/scan", title: "Scans" },
  { hash: "#/fleet", title: "Fleet" },
  { hash: "#/collectors", title: "Collectors" },
  { hash: "#/health", title: "System health" },
  { hash: "#/licences", title: "Licences" },
];

test("the preflight test host's findings arrive and open in a drawer", async ({ page }) => {
  test.setTimeout(270_000);
  // The test host's first scan may still be on its way.
  await expect(async () => {
    await page.goto("/#/findings");
    await expect(opener(page).first()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 180_000, intervals: [5_000] });

  // The worker ranks each finding moments after it arrives; the list opens
  // with the highest priority first.
  await expect(async () => {
    await page.reload();
    await expect(page.locator("td [data-priority]").first()).toHaveText(/^(High|Medium|Low|Unknown)$/, { timeout: 2_000 });
  }).toPass({ timeout: 60_000, intervals: [2_000] });

  const details = opener(page).first();
  const named = await details.innerText();
  const host = await page.locator('td[data-label="Host"]').first().innerText();
  await details.click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  // The drawer is named by the row's finding and host, and focus starts there.
  const title = drawer.getByRole("heading", { level: 2 });
  await expect(title).toBeFocused();
  const name = await title.innerText();
  expect(name.endsWith(` on ${host}`)).toBe(true);
  expect(named.startsWith(name.slice(0, -` on ${host}`.length))).toBe(true);
  await expect(page.getByRole("dialog", { name, exact: true })).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "What to do" })).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "Why this priority", exact: true })).toBeVisible();
  const tier = await page.locator("td [data-priority]").first().innerText();
  await expect(drawer.locator("[data-priority]").first()).toHaveText(tier);
  await expect((await technical(drawer)).getByText(/^Ranked by rule /)).toBeVisible();
  await expectAccessible(page, "[role=dialog]");

  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(details).toBeFocused();

  // Its scan is listed by the host's name; a partial one says why.
  await page.goto("/#/scan");
  const row = page
    .getByRole("row")
    .filter({ has: page.getByRole("rowheader", { name: "preflight-test-host" }) })
    .first();
  await expect(row).toBeVisible();
  if (await row.getByText("Partial", { exact: true }).isVisible()) {
    await expect(row.locator('td[data-label="Result"]')).toHaveText(/^Partial.+\.$/);
  }

  // Its page says what it covered and what it skipped, folder by folder.
  await opener(row).click();
  const covered = page.getByRole("region", { name: "What this scan covered" });
  await expect(covered.getByRole("table", { name: "Folders" }).getByRole("rowheader")).toHaveText(["etc"]);
  await expect(covered.getByRole("table", { name: "What it looked for" }).getByRole("row", { name: /^Crypto settings/ })).toContainText(
    "nginx.conf (ssl_protocols)",
  );
  await expect(covered.getByRole("table", { name: "What it skipped" }).getByRole("row", { name: /^Symbolic links/ })).toBeVisible();
  await expect(covered.getByText(/^Not looked for: .*Running programs\.$/)).toBeVisible();
  await expectAccessible(page);
});

test("rating and priority narrow the findings together, clear one by one, and survive a reload", async ({ page }) => {
  test.setTimeout(270_000);
  await expect(async () => {
    await page.goto("about:blank");
    await page.goto("/#/findings");
    await expect(page.locator('td[data-label="Rating"] [data-rating]').first()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 240_000, intervals: [5_000] });
  // A rating and a priority that the first finding has, so both together match.
  const priority = (await page.locator("td [data-priority]").first().getAttribute("data-priority"))!;
  const rating = (await page.locator("td [data-rating]").first().getAttribute("data-rating"))!;
  const filters = page.getByRole("search", { name: "Filter findings" });
  await filters.getByRole("combobox", { name: "Priority", exact: true }).selectOption(priority);
  await filters.getByRole("combobox", { name: "Rating", exact: true }).selectOption(rating);

  const shown = async (link: RegExp, active: number) => {
    await expect(page).toHaveURL(link);
    await expect(filters.getByRole("button", { name: /^Remove filter / })).toHaveCount(active);
    await expect(page.locator("[data-skeleton]")).toHaveCount(0);
    await expect(opener(page).first()).toBeVisible();
  };
  const both = new RegExp(`(?=.*priority=${priority})(?=.*rating=${rating})`);
  await shown(both, 2);
  await page.reload();
  await shown(both, 2);
  await expect(filters.getByRole("combobox", { name: "Priority", exact: true })).toHaveValue(priority);
  await expect(filters.getByRole("combobox", { name: "Rating", exact: true })).toHaveValue(rating);
  await expect(page.locator(`td [data-priority]:not([data-priority=${priority}])`)).toHaveCount(0);
  await expect(page.locator(`td [data-rating]:not([data-rating=${rating}])`)).toHaveCount(0);

  await filters.getByRole("button", { name: /^Remove filter Priority: / }).click();
  await shown(new RegExp(`^(?!.*priority=${priority}).*rating=${rating}`), 1);
  await filters.getByRole("button", { name: /^Remove filter Rating: / }).click();
  await shown(/^(?!.*rating=).*#\/findings/, 0);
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

// The wizard's panel, for axe, which takes a CSS selector.
const wizardSection = "section[aria-labelledby=add-host-title]";

test("a host added with the wizard gets an enrollment to install with", async ({ page }) => {
  const host = `e2e-${randomBytes(3).toString("hex")}`;
  await page.goto("/#/fleet");
  await page.getByRole("button", { name: "Add a host" }).first().click();
  const wizard = page.getByRole("region", { name: "Add a host" });

  await wizard.getByLabel("Host name").fill(host);
  await wizard.getByLabel("Display name (optional)").fill(`End to end ${host}`);
  // Detectors, then folders: the defaults the wizard offers.
  for (let step = 0; step < 2; step++) await wizard.getByRole("button", { name: "Next" }).click();
  await expect(wizard.getByLabel("Folders to read")).toHaveValue("usual");
  await expect(wizard.getByLabel("policy.json")).toContainText("/var/lib/dpkg");
  await expectAccessible(page, wizardSection);
  await wizard.getByRole("button", { name: "Next" }).click();
  await expect(wizard.getByRole("heading", { level: 3, name: "Review" })).toBeVisible();
  await expectAccessible(page, wizardSection);
  await wizard.getByRole("button", { name: "Add the host" }).click();

  await expect(wizard.getByRole("status").filter({ hasText: "is added" })).toContainText(`End to end ${host}`);
  await wizard.getByRole("button", { name: "Issue an enrollment" }).click();
  const enrollment = wizard.getByRole("region", { name: "Enrollment" });
  await expect(enrollment.getByRole("status")).toHaveText(/Waiting for the collector/);
  // The command appears once the release to install is named.
  await wizard.getByLabel("Collector release").fill("v0.1.0");
  await expect(wizard.getByLabel("Install command")).toContainText("install.sh");
  await expectAccessible(page, wizardSection);

  // The authorization is not left behind: end the enrollment.
  await enrollment.getByRole("button", { name: "Revoke it" }).click();
  const confirm = wizard.getByRole("group", { name: /^Revoke this enrollment\?/ });
  await expect(confirm.getByRole("button", { name: "Cancel" })).toBeFocused();
  await confirm.getByRole("button").first().click();
  await expect(wizard.getByText("The enrollment is revoked.")).toBeVisible();

  await wizard.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("rowheader", { name: `End to end ${host}` })).toBeVisible();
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

  await page.getByRole("banner").getByRole("button").click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
  await context.close();
});
