import { describe, expect, it } from "vitest";
import { buildCSS, cssName, flatten, resolve, type Theme } from "../../../../scripts/ui/build-tokens.mjs";
import pairs from "./contrast.json";
import source from "./tokens.json";

const tokens = flatten(source);
const themes: Theme[] = ["light", "dark"];
const styles = import.meta.glob<string>(["../../**/*.css", "!../../gallery/themes.css"], { query: "?raw", import: "default", eager: true });

// WCAG 2.2 relative luminance and contrast ratio of two #rrggbb colours.
function luminance(hex: string): number {
  const [r = 0, g = 0, b = 0] = [1, 3, 5].map((i) => {
    const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string): number {
  const [x, y] = [luminance(a), luminance(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

describe("design tokens", () => {
  it("resolve to a raw value in both themes, each tier pointing at the one below", () => {
    const unresolved = themes.flatMap((theme) => [...tokens.keys()].filter((path) => String(resolve(tokens, path, theme)).includes("{")));
    expect(unresolved).toEqual([]);
  });

  it("refuse a raw value, a skipped tier and a missing token", () => {
    const broken = flatten({
      primitive: { a: { $value: "#000000" } },
      semantic: { raw: { $value: "#000000" }, gone: { $value: "{primitive.b}" }, loop: { $value: "{semantic.loop}" } },
      component: { skips: { $value: "{primitive.a}" } },
    });
    expect(() => resolve(broken, "semantic.raw", "light")).toThrow("only primitives may");
    expect(() => resolve(broken, "semantic.gone", "light")).toThrow("does not exist");
    expect(() => resolve(broken, "semantic.loop", "light")).toThrow("tier below");
    expect(() => resolve(broken, "component.skips", "light")).toThrow("tier below");
  });

  it.each(themes)("meet WCAG 2.2 AA in the %s theme", (theme) => {
    const low = pairs.flatMap(({ on, text, edge }) => {
      const front = text ?? edge ?? "";
      const ratio = contrast(String(resolve(tokens, `semantic.${front}`, theme)), String(resolve(tokens, `semantic.${on}`, theme)));
      return ratio >= (text ? 4.5 : 3) ? [] : [`${front} on ${on}: ${ratio.toFixed(2)}`];
    });
    expect(low).toEqual([]);
  });

  it("have a contrast pair for every status, priority and rating colour", () => {
    const listed = new Set(pairs.flatMap((p) => [p.on, p.text, p.edge]));
    const colours = [...tokens.keys()].filter((p) => /^semantic\.color\.(status|priority|rating)\./.test(p)).map((p) => p.replace("semantic.", ""));
    expect(colours.filter((c) => !listed.has(c))).toEqual([]);
  });

  it("are the only custom properties a stylesheet uses, and no primitive is emitted", () => {
    const css = buildCSS(source);
    expect(css).not.toContain("--qr-color-neutral-");
    const known = new Set([...tokens.keys()].filter((p) => !p.startsWith("primitive.")).map(cssName));
    const unknown = Object.entries(styles).flatMap(([file, text]) =>
      [...text.matchAll(/var\((--qr-[a-z0-9-]+)/g)].filter((m) => !known.has(m[1] ?? "")).map((m) => `${file}: ${m[1]}`),
    );
    expect(unknown).toEqual([]);
  });
});
