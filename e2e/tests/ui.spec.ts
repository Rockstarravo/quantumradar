// The design system in a real browser: the component gallery, the menus,
// the keyboard's way through the page, and a screenshot of every page for
// review. The screenshots gate nothing; the checks do.
//
// QR_E2E_GALLERY names the built gallery (npm run gallery:build in web/),
// QR_E2E_SCREENS the folder for the screenshots. The artifact can be
// downloaded, so a page that shows an enrollment authorization or an install
// command is never captured: capture() refuses one.
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { extname, join, normalize } from "node:path";
import type { Page, TestInfo } from "@playwright/test";
import { stateDir } from "../state";
import { expect, expectAccessible, opener, test } from "./helpers";

const gallery = process.env.QR_E2E_GALLERY ?? "../web/dist-gallery";
const screens = process.env.QR_E2E_SCREENS ?? `${stateDir}/screens`;

test.use({ viewport: { width: 1440, height: 900 } });

const pages = [
  { name: "home", hash: "#/home", title: "Home" },
  { name: "coverage", hash: "#/coverage", title: "Coverage" },
  { name: "findings", hash: "#/findings", title: "Findings" },
  { name: "fleet", hash: "#/fleet", title: "Fleet" },
  { name: "collectors", hash: "#/collectors", title: "Collectors" },
  { name: "scans", hash: "#/scan", title: "Scans" },
  { name: "health", hash: "#/health", title: "System health" },
  { name: "licences", hash: "#/licences", title: "Licences" },
];

async function open(page: Page, hash: string, title: string) {
  await page.goto(`/${hash}`);
  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
  await expect(page.locator("[data-skeleton]")).toHaveCount(0);
}

async function capture(page: Page, info: TestInfo, name: string, fullPage = false) {
  await expect(page.getByText(/install\.sh|--authorization/)).toHaveCount(0);
  await expect(page.getByLabel("Install command")).toHaveCount(0);
  mkdirSync(screens, { recursive: true });
  await page.screenshot({ path: join(screens, `${name}-${info.project.use.colorScheme}.png`), fullPage, animations: "disabled" });
}

// walk presses Tab from the top of the page to its end and names each stop.
// A stop whose focus cannot be seen fails (WCAG 2.4.7).
async function walk(page: Page, limit: number): Promise<string[]> {
  const stops: string[] = [];
  while (stops.length < limit) {
    await page.keyboard.press("Tab");
    const stop = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body || el.hasAttribute("data-walked")) return null;
      el.setAttribute("data-walked", "");
      const style = getComputedStyle(el);
      const box = el.getBoundingClientRect();
      return {
        name: el.getAttribute("aria-label") ?? el.textContent?.trim() ?? el.tagName,
        seen: style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2 && box.width > 0 && box.bottom > 0,
      };
    });
    if (!stop) break;
    expect(stop.seen, `the focus on "${stop.name}" can be seen`).toBe(true);
    stops.push(stop.name);
  }
  return stops;
}

for (const { name, hash, title } of pages) {
  test(`${title} is captured for review`, async ({ page }, info) => {
    await open(page, hash, title);
    await capture(page, info, name);
  });
}

test("the keyboard reaches the skip button, every section and the user menu, with visible focus", async ({ page }) => {
  await open(page, "#/home", "Home");
  const stops = await walk(page, 60);
  expect(stops.slice(0, 8)).toEqual(["Skip to the page", "Home", "Coverage", "Findings", "Fleet", "Collectors", "Scans", "System health"]);
  expect(stops[8]).toMatch(/Administrator/);

  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();
});

for (const { hash, title } of pages) {
  test(`the keyboard reaches everything on ${title}, with visible focus`, async ({ page }) => {
    await open(page, hash, title);
    // Every link and control on the page is a stop, but for those in a
    // closed disclosure. New rows may arrive while it walks, so "at least".
    const controls = await page
      .getByRole("main")
      .locator('a[href], button:enabled, input:enabled, select:enabled, summary, [tabindex="0"]')
      .evaluateAll((all) => all.filter((el) => el.tagName === "SUMMARY" || !el.closest("details:not([open])")).length);
    const stops = await walk(page, 600);
    expect(stops[0]).toBe("Skip to the page");
    expect(stops.length).toBeGreaterThanOrEqual(controls + 9);
  });
}

test("the drawers and the wizard are captured for review, and meet WCAG 2.2 AA", async ({ page }, info) => {
  test.setTimeout(270_000);
  const drawer = page.getByRole("dialog");
  await expect(async () => {
    await page.goto("about:blank");
    await open(page, "#/findings", "Findings");
    await expect(page.locator("td [data-rating]").first()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 240_000, intervals: [5_000] });
  await opener(page).first().click();
  await expect(drawer.getByRole("heading", { name: "Why this rating" })).toBeVisible();
  await expectAccessible(page, "[role=dialog]");
  await capture(page, info, "finding-drawer");

  for (const [name, hash, title] of [
    ["host-drawer", "#/fleet", "Fleet"],
    ["collector-drawer", "#/collectors", "Collectors"],
  ] as const) {
    await page.keyboard.press("Escape");
    await open(page, hash, title);
    await opener(page).first().click();
    await expect(drawer).toBeVisible();
    await expectAccessible(page, "[role=dialog]");
    // A collector's next step can be a command of the installer's, which no
    // picture shows; the collector health test has pictures of its drawer.
    if (name === "host-drawer") await capture(page, info, name);
  }

  await page.keyboard.press("Escape");
  await open(page, "#/scan", "Scans");
  // A host's scan: it has a note of what it covered and skipped.
  const scan = page.getByRole("row").filter({ has: page.getByRole("rowheader", { name: "preflight-test-host" }) });
  await opener(scan.first()).click();
  await expect(page.getByRole("heading", { level: 1, name: "Scan", exact: true })).toBeVisible();
  await expect(page.locator("[data-skeleton]")).toHaveCount(0);
  await expectAccessible(page);
  await capture(page, info, "scan-detail", true);

  await open(page, "#/fleet/add", "Fleet");
  await expect(page.getByRole("region", { name: "Add a host" })).toBeVisible();
  await expectAccessible(page);
  await capture(page, info, "add-host");
  await page.getByLabel("Host name").fill("web-1");
  for (const step of ["What to look for", "Where to look"]) {
    await page.getByRole("region", { name: "Add a host" }).getByRole("button", { name: "Next" }).click();
    await expect(page.getByRole("heading", { level: 3, name: step })).toBeVisible();
  }
  await expectAccessible(page);
  await capture(page, info, "add-host-folders");
});

test("the user menu opens, meets WCAG 2.2 AA, and Escape gives focus back", async ({ page }, info) => {
  await open(page, "#/home", "Home");
  const menu = page.getByRole("banner").getByRole("button").first();
  await menu.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name: "Licences" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  await expectAccessible(page);
  await capture(page, info, "user-menu");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Sign out" })).toBeHidden();
  await expect(menu).toBeFocused();
  await page.keyboard.press("Enter");
  await page.getByRole("link", { name: "Licences" }).click();
  await expect(page.getByRole("region", { name: "Third-party notices" })).toContainText("Lucide");
});

test.describe("the component gallery", () => {
  let server: Server;
  let origin: string;
  let policy = "";

  // Served here under the console's own policy: it is not part of the
  // console, so the quickstart does not have it.
  test.beforeAll(async () => {
    if (!existsSync(join(gallery, "gallery.html"))) throw new Error("build the gallery first: npm run gallery:build --prefix web");
    const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" };
    server = createServer((req, res) => {
      const path = join(gallery, normalize(new URL(req.url ?? "/", "http://gallery").pathname));
      if (!types[extname(path)] || !existsSync(path)) return res.writeHead(404).end();
      res.writeHead(200, { "Content-Type": types[extname(path)], "Content-Security-Policy": policy }).end(readFileSync(path));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  test.afterAll(() => new Promise((resolve) => server.close(resolve)));

  test("shows every component in both themes, meets WCAG 2.2 AA and keeps focus visible", async ({ page }, info) => {
    test.setTimeout(120_000);
    policy = (await page.goto("/"))?.headers()["content-security-policy"] ?? "";
    expect(policy).toContain("style-src 'self'");
    await page.goto(`${origin}/gallery.html`);
    await expect(page.getByRole("article")).not.toHaveCount(0);
    await expectAccessible(page);
    await capture(page, info, "gallery", true);
    expect((await walk(page, 300)).length).toBeGreaterThan(50);
  });
});
