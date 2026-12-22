// The first administrator's first sign-in, through the real Keycloak: the
// generated password, then the new one Keycloak requires. The new password
// and the signed-in browser state are kept, private, for the other tests.
// Run again against the same quickstart, it signs in with the kept password.
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { test as setup } from "@playwright/test";
import { stateDir } from "../state";
import { expect, passwordFile, savePassword, signInAtKeycloak } from "./helpers";

setup("the first administrator signs in and sets a new password", async ({ page }) => {
  const file = process.env.QR_E2E_ADMIN_PASSWORD_FILE;
  if (!file) throw new Error("set QR_E2E_ADMIN_PASSWORD_FILE to the admin's initial password file");
  // Playwright may have made the folder already, for its results.
  mkdirSync(stateDir, { recursive: true });
  chmodSync(stateDir, 0o700);
  const again = existsSync(passwordFile());

  await page.goto("/");
  await page.getByRole("link", { name: "Sign in" }).click();
  if (again) {
    await signInAtKeycloak(page);
  } else {
    await expect(page).toHaveURL(/^https:\/\/localhost:8843\//);
    await page.getByLabel(/username/i).fill("admin");
    await page.getByLabel("Password", { exact: true }).fill(readFileSync(file, "ascii").trim());
    await page.getByRole("button", { name: /sign in/i }).click();

    const fresh = randomBytes(18).toString("base64url");
    await page.getByLabel("New Password").fill(fresh);
    await page.getByLabel("Confirm password").fill(fresh);
    savePassword(fresh);
    await page.getByRole("button", { name: /submit/i }).click();
  }

  await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  // Asked from the page, so the session cookie never reaches a log.
  const role = await page.evaluate(async () => (await (await fetch("/auth/session")).json()).role);
  expect(role).toBe("administrator");
  // The header names the person from the token's claims, not by their ID.
  await expect(page.locator("header .who")).toHaveText("QuantumRadar Administrator · administrator");
  await page.context().storageState({ path: `${stateDir}/admin.json` });
  chmodSync(`${stateDir}/admin.json`, 0o600);
});
