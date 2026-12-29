import { readFileSync, writeFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, test as base, type Locator, type Page } from "@playwright/test";
import { stateDir } from "../state";

export const passwordFile = () => `${stateDir}/admin-password`;

export function savePassword(password: string) {
  writeFileSync(passwordFile(), password, { mode: 0o600 });
}

// Signs in on Keycloak's page with the password the setup chose.
export async function signInAtKeycloak(page: Page) {
  await expect(page).toHaveURL(/^https:\/\/localhost:8843\//);
  await page.getByLabel(/username/i).fill("admin");
  await page.getByLabel("Password", { exact: true }).fill(readFileSync(passwordFile(), "utf8"));
  await page.getByRole("button", { name: /sign in/i }).click();
}

// Every test fails on a Content-Security-Policy violation or an uncaught
// error in the page. Failed requests the test expects (a 401 after the
// session ends) are not errors here.
export const test = base.extend<{ problems: string[] }>({
  problems: [
    async ({ page }, use) => {
      const problems: string[] = [];
      page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
      page.on("console", (m) => {
        if (m.type() === "error" && /Content.Security.Policy|Refused to/i.test(m.text())) problems.push(`CSP: ${m.text()}`);
      });
      await use(problems);
      expect(problems).toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };

// WCAG 2.2 A and AA, the rules axe can check automatically.
export async function expectAccessible(page: Page, include?: string) {
  // Colors are measured once transitions (a drawer fading in) have ended or
  // been cancelled. Endless ones, such as a waiting indicator, are left be.
  await page.evaluate(() =>
    Promise.allSettled(
      document
        .getAnimations()
        .filter((a) => a.effect?.getComputedTiming().endTime !== Infinity)
        .map((a) => a.finished),
    ),
  );
  let axe = new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]);
  if (include) axe = axe.include(include);
  const { violations } = await axe.analyze();
  const summary = violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
  expect(summary).toEqual([]);
}

// opener is the button that names a table's row and opens it.
export const opener = (row: Page | Locator) => row.getByRole("rowheader").getByRole("button");

// technical opens a drawer's technical details, which are closed at first.
export async function technical(drawer: Locator): Promise<Locator> {
  const details = drawer.locator("details", { hasText: "Technical details" });
  await expect(details).not.toHaveAttribute("open");
  await details.locator("summary").click();
  return details;
}

// api calls the console's API from the signed-in page, as the console
// itself does: same origin, session cookie and CSRF token.
export async function api<T>(page: Page, method: string, path: string, body?: unknown): Promise<T> {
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
