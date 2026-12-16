// Two operators edit the same host's description in two browsers. The
// second save is refused, shows both versions, and is never retried until
// that operator reloads (fix-first F7).
import { randomInt } from "node:crypto";
import type { Page, Request } from "@playwright/test";
import { expect, expectAccessible, test } from "./helpers";
import { stateDir } from "../state";

const conflictName = "Someone else saved this host's description";

async function openHost(page: Page, name?: string): Promise<string> {
  await page.goto("/#/fleet");
  const button = name ? page.getByRole("button", { name, exact: true }) : page.getByRole("button", { name: /^Manage / }).first();
  const label = (await button.getAttribute("aria-label")) ?? (await button.innerText());
  await button.click();
  await expect(page.getByRole("dialog").getByRole("heading", { name: "Describe for ranking" })).toBeVisible();
  return label;
}

const years = (page: Page) => page.getByRole("dialog").getByLabel("Years the data must stay secret");
const save = (page: Page) => page.getByRole("dialog").getByRole("button", { name: "Save description" });

test("a second operator's stale save is refused, shown beside the saved one, and sent again only after a reload", async ({ browser, page }) => {
  // Operator A is this test's page; operator B is a second browser with its own session cookies and CSRF token.
  const other = await browser.newContext({ storageState: `${stateDir}/admin.json` });
  const b = await other.newPage();
  const puts: Request[] = [];
  b.on("request", (r) => {
    if (r.method() === "PUT" && r.url().endsWith("/context")) puts.push(r);
  });

  // Both open the same host, at the same revision.
  const host = await openHost(page);
  await openHost(b, host);
  const current = Number((await years(page).inputValue()) || "0");
  const mine = String(((current + 1) % 90) + 10); // 10 to 99, never the saved value
  const theirs = String(randomInt(100, 201)); // 100 to 200

  // A saves first.
  await years(page).fill(mine);
  await save(page).click();
  await expect(page.getByRole("dialog").getByRole("status").filter({ hasText: "Saved." })).toBeVisible();

  // B's draft began at the older revision: the server refuses it.
  await years(b).fill(theirs);
  await save(b).click();
  const dialog = b.getByRole("dialog");
  await expect(dialog.getByRole("alert")).toContainText("changed since the page loaded");
  const conflict = dialog.getByRole("region", { name: conflictName });
  const row = conflict.getByRole("row").filter({ has: b.getByRole("rowheader", { name: "Years the data must stay secret" }) });
  await expect(row.getByRole("cell")).toHaveText([mine, theirs]);
  await expect(conflict.getByRole("columnheader").nth(1)).toHaveText(/^Saved \(revision \d+\)$/);
  await expectAccessible(b, ".drawer");

  // Nothing more is sent: the button is disabled, and B's draft is kept as typed.
  await expect(save(b)).toBeDisabled();
  await expect(years(b)).toHaveValue(theirs);
  expect(puts).toHaveLength(1);

  // Reloading shows A's values; B makes the change again on top of them.
  await conflict.getByRole("button", { name: "Reload the saved description" }).click();
  await expect(conflict).toBeHidden();
  await expect(years(b)).toHaveValue(mine);
  await years(b).fill(theirs);
  await save(b).click();
  await expect(dialog.getByRole("status").filter({ hasText: "Saved." })).toBeVisible();
  expect(puts).toHaveLength(2);
  const [refused, accepted] = puts.map((r) => (r.postDataJSON() as { revision: number }).revision);
  expect(accepted).toBe(refused + 1);

  // A sees B's save after reading the list again.
  await openHost(page, host);
  await expect(years(page)).toHaveValue(theirs);
  await other.close();
});
