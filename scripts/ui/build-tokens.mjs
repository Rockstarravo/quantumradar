// Generates the console's CSS custom properties from its design tokens.
//   web/src/ui/tokens/tokens.css   light under :root, dark under the media query
//   web/src/gallery/themes.css     both themes side by side, for the gallery only
// usage: node scripts/ui/build-tokens.mjs [--check]   (npm run tokens in web/)
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const darkKey = "org.quantumradar.dark";
const tiers = ["primitive", "semantic", "component"];

// flatten lists every token by its path, such as semantic.color.focus.
export function flatten(node, path = [], out = new Map()) {
  for (const [key, value] of Object.entries(node)) {
    if (key.startsWith("$")) continue;
    if (value !== null && typeof value === "object") {
      if ("$value" in value) out.set([...path, key].join("."), value);
      flatten(value, [...path, key], out);
    }
  }
  return out;
}

const reference = (value) => (typeof value === "string" ? (/^\{(.+)\}$/.exec(value)?.[1] ?? null) : null);

// valueOf is a token's own value in a theme: a raw value or a reference.
const valueOf = (token, theme) => (theme === "dark" ? (token.$extensions?.[darkKey] ?? token.$value) : token.$value);

// resolve follows a token down to its raw value. A reference may only point
// at the tier directly below, so there can be no cycle.
export function resolve(tokens, path, theme) {
  const token = tokens.get(path);
  if (!token) throw new Error(`${path} does not exist`);
  const value = valueOf(token, theme);
  const next = reference(value);
  const tier = tiers.indexOf(path.split(".")[0]);
  if (next === null) {
    if (tier !== 0) throw new Error(`${path} holds a raw value; only primitives may`);
    return value;
  }
  if (tiers.indexOf(next.split(".")[0]) !== tier - 1) throw new Error(`${path} must point at the tier below it, not at ${next}`);
  return resolve(tokens, next, theme);
}

export const cssName = (path) => `--qr-${path.split(".").slice(1).join("-")}`;

function declarations(tokens, theme, only = () => true) {
  return [...tokens.keys()]
    .filter((path) => !path.startsWith("primitive.") && only(path))
    .map((path) => {
      const value = resolve(tokens, path, theme);
      const next = reference(valueOf(tokens.get(path), theme));
      return `${cssName(path)}: ${path.startsWith("component.") ? `var(${cssName(next)})` : value};`;
    });
}

const block = (selector, lines, indent = "") => `${indent}${selector} {\n${lines.map((l) => `${indent}  ${l}\n`).join("")}${indent}}\n`;
const banner = "/* Generated from web/src/ui/tokens/tokens.json. Do not edit: run npm run tokens. */\n\n";

// Primitives are resolved here and not emitted, so no stylesheet can use one.
export function buildCSS(source) {
  const tokens = flatten(source);
  const themed = (path) => resolve(tokens, path, "light") !== resolve(tokens, path, "dark") && path.startsWith("semantic.");
  return (
    banner +
    block(":root", ["color-scheme: light dark;", ...declarations(tokens, "light")]) +
    "\n@media (prefers-color-scheme: dark) {\n" +
    block(":root", declarations(tokens, "dark", themed), "  ") +
    "}\n"
  );
}

export function buildGalleryCSS(source) {
  const tokens = flatten(source);
  return (
    banner +
    ["light", "dark"].map((theme) => block(`[data-theme="${theme}"]`, [`color-scheme: ${theme};`, ...declarations(tokens, theme)])).join("\n")
  );
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const at = (path) => new URL(`../../web/src/${path}`, import.meta.url);
  const source = JSON.parse(readFileSync(at("ui/tokens/tokens.json"), "utf8"));
  const files = { "ui/tokens/tokens.css": buildCSS(source), "gallery/themes.css": buildGalleryCSS(source) };
  for (const [path, css] of Object.entries(files)) {
    if (!process.argv.includes("--check")) writeFileSync(at(path), css);
    else if (readFileSync(at(path), "utf8") !== css) {
      console.error(`web/src/${path}: generated file is stale: run npm run tokens`);
      process.exitCode = 1;
    }
  }
}
