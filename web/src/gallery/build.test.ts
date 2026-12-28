// @vitest-environment node
// What the production build of the console holds, and what it must not.
import { expect, it } from "vitest";
import { build } from "vite";

it("ships no gallery file, test tool or lint tool, and inlines no asset", async () => {
  const built = await build({ root: new URL("../..", import.meta.url).pathname, logLevel: "silent", build: { write: false } });
  if (Array.isArray(built) || !("output" in built)) throw new Error("expected one build");
  const modules = built.output.flatMap((f) => (f.type === "chunk" ? Object.keys(f.modules) : []));
  expect(modules.some((m) => m.endsWith("/src/ui/AppShell/AppShell.tsx"))).toBe(true);
  expect(modules.filter((m) => /gallery|axe-core|stylelint|\.test\./.test(m))).toEqual([]);
  expect(built.output.map((f) => f.fileName).filter((f) => f.includes("gallery"))).toEqual([]);
  const css = built.output.filter((f) => f.fileName.endsWith(".css")).map((f) => (f.type === "asset" ? String(f.source) : ""));
  expect(css.join("")).toContain("woff2");
  expect(css.join("")).not.toMatch(/data:|https?:|data-theme/);
}, 60_000);
