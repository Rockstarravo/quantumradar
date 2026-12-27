// Turns the vendored Lucide SVGs into data the Icon component draws, so no
// string ever becomes HTML and nothing is fetched at run time.
// usage: node scripts/ui/build-icons.mjs [--check]   (npm run icons in web/)
import { readFileSync, readdirSync, writeFileSync } from "node:fs";

const folder = new URL("../../web/src/ui/icons/", import.meta.url);
const target = new URL("icons.ts", folder);
const shapes = new Set(["path", "circle", "rect", "line", "polyline", "polygon", "ellipse"]);

const names = readdirSync(new URL("svg/", folder))
  .filter((f) => f.endsWith(".svg"))
  .map((f) => f.slice(0, -4))
  .toSorted();

const entries = names.map((name) => {
  const svg = readFileSync(new URL(`svg/${name}.svg`, folder), "utf8");
  const body = /<svg[^>]*>([\s\S]*)<\/svg>/.exec(svg)?.[1];
  if (!body || !svg.includes('viewBox="0 0 24 24"')) throw new Error(`${name}.svg is not a Lucide icon`);
  const parts = [...body.matchAll(/<([a-z]+)\s([^>]*?)\s*\/>/g)].map(([, tag, attributes]) => {
    if (!shapes.has(tag)) throw new Error(`${name}.svg uses <${tag}>`);
    return [tag, Object.fromEntries([...attributes.matchAll(/([a-z0-9-]+)="([^"]*)"/g)].map(([, k, v]) => [k, v]))];
  });
  if (parts.length === 0 || body.split(/<[a-z]+\s[^>]*?\/>/).some((rest) => rest.trim() !== "")) throw new Error(`${name}.svg has markup this script does not read`);
  return `  ${JSON.stringify(name)}: ${JSON.stringify(parts)},\n`;
});

const text = `// Generated from svg/ by scripts/ui/build-icons.mjs. Do not edit: run npm run icons.
// Lucide icons; see LICENSE.

export type Shape = [tag: "path" | "circle" | "rect" | "line" | "polyline" | "polygon" | "ellipse", attributes: Record<string, string>];

const icons = {
${entries.join("")}} satisfies Record<string, Shape[]>;

export type IconName = keyof typeof icons;
export const shapes: Record<IconName, Shape[]> = icons;
export const iconNames = Object.keys(icons) as IconName[];
`;

if (!process.argv.includes("--check")) writeFileSync(target, text);
else if (readFileSync(target, "utf8") !== text) {
  console.error("web/src/ui/icons/icons.ts: generated file is stale: run npm run icons");
  process.exitCode = 1;
}
