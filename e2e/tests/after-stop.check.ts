// After the quickstart was stopped without -v and started again: the password
// the first sign-in set still works, and the generated one is still refused.
import { readFileSync } from "node:fs";
import { expect, signInAtKeycloak, test } from "./helpers";

test("the administrator's own password still works after a stop, and the first one does not", async ({ page }) => {
  const file = process.env.QR_E2E_ADMIN_PASSWORD_FILE;
  if (!file) throw new Error("set QR_E2E_ADMIN_PASSWORD_FILE to the admin's initial password file");
  await page.goto("/");
  await page.getByRole("link", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/^https:\/\/localhost:8843\//);
  await page.getByLabel(/username/i).fill("admin");
  await page.getByLabel("Password", { exact: true }).fill(readFileSync(file, "ascii").trim());
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.getByText("Invalid username or password.")).toBeVisible();

  await signInAtKeycloak(page);
  await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
});
