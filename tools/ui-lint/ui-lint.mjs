// Checks the console's stylesheets, then that both UI baselines only shrink:
// each file listed in stylelint.config.mjs or in web/.oxlintrc.json must still
// break the rule it is listed for. Run it after npm ci here and in web/.
import { spawnSync } from "node:child_process";
import { globSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import stylelint from "stylelint";
import { cssName, flatten } from "../../scripts/ui/build-tokens.mjs";
import { baseline, config } from "./stylelint.config.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const web = join(root, "web");
const problems = [];

async function styles(withBaseline) {
  const { results } = await stylelint.lint({ files: "web/src/**/*.css", cwd: root, configBasedir: root, config: config({ withBaseline }) });
  if (results.length === 0) throw new Error("Stylelint found no stylesheet to check");
  return results.flatMap((r) =>
    r.warnings.map((w) => ({
      file: relative(root, r.source),
      line: w.line,
      text: w.text,
    })),
  );
}

for (const w of await styles(true)) problems.push(`${w.file}:${w.line}: ${w.text}`);

const unlisted = await styles(false);
for (const file of baseline)
  if (!unlisted.some((w) => w.file === file))
    problems.push(`${file}: no longer breaks a CSS rule; remove it from the baseline in tools/ui-lint/stylelint.config.mjs`);

// The markup rules. An override that names files one by one, not by a
// pattern, is a baseline entry. Every comment in the file is a whole line.
const markup = JSON.parse(readFileSync(join(web, ".oxlintrc.json"), "utf8").replace(/^\s*\/\/.*$/gm, ""));
const isBaseline = (o) => o.files.every((f) => !f.includes("*"));
const entries = markup.overrides.filter(isBaseline).flatMap((o) => o.files.flatMap((file) => Object.keys(o.rules).map((rule) => ({ file, rule }))));
if (entries.length > 0) {
  const scratch = mkdtempSync(join(web, ".ui-lint-"));
  try {
    const path = join(scratch, "oxlintrc.json");
    writeFileSync(
      path,
      JSON.stringify({
        ...markup,
        overrides: markup.overrides
          .filter((o) => !isBaseline(o))
          .map((o) => ({
            ...o,
            files: o.files.map((f) => (f.startsWith("**") ? f : `**/${f}`)),
          })),
      }),
    );
    const run = spawnSync(join(web, "node_modules/.bin/oxlint"), ["-c", path, "-f", "json", "src"], {
      cwd: web,
      encoding: "utf8",
      maxBuffer: 1 << 28,
    });
    const { diagnostics } = JSON.parse(run.stdout);
    for (const { file, rule } of entries) {
      const code = rule.replace(/^(.+)\/(.+)$/, "$1($2)");
      if (!diagnostics.some((d) => d.filename === file && d.code === code))
        problems.push(`web/${file}: no longer breaks ${rule}; remove it from the baseline in web/.oxlintrc.json`);
    }
  } finally {
    rmSync(scratch, { recursive: true });
  }
}

// A deprecated token still works, so its use is a warning, not a failure.
const tokens = JSON.parse(readFileSync(join(web, "src/ui/tokens/tokens.json"), "utf8"));
const deprecated = [...flatten(tokens)].filter(([, token]) => token.$deprecated);
for (const file of globSync("src/**/*.css", { cwd: web })) {
  const css = readFileSync(join(web, file), "utf8");
  if (file.endsWith("tokens.css") || file.endsWith("themes.css")) continue;
  for (const [path, token] of deprecated)
    if (css.includes(`var(${cssName(path)})`)) console.warn(`warning: web/${file}: ${path} is deprecated: ${token.$deprecated}`);
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`UI lint: clean, with ${baseline.length + entries.length} baseline entries left`);
