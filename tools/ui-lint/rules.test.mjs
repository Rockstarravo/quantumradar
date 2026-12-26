// Each CSS rule refuses what it is there for, and lets tokens through.
import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import stylelint from "stylelint";
import { config } from "./stylelint.config.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));

async function broken(css, file = "web/src/ui/X/X.module.css") {
  const codeFilename = root + file;
  const { results } = await stylelint.lint({
    code: `.x { ${css} }`,
    codeFilename,
    cwd: root,
    configBasedir: root,
    config: config({ withBaseline: true }),
  });
  return results.flatMap((r) => r.warnings.map((w) => w.rule));
}

const strict = "scale-unlimited/declaration-strict-value";
for (const [css, rule] of [
  ["color: #fff", "color-no-hex"],
  ["color: red", "color-named"],
  ["border: 1px solid rgb(0 0 0)", "function-disallowed-list"],
  ["display: none !important", "declaration-no-important"],
  ["font-size: 13px", strict],
  ["font-weight: 700", strict],
  ["line-height: 1.4", strict],
  ["margin-top: 3px", strict],
  ["padding: 0 7px", strict],
  ["gap: 0.5rem", strict],
  ["border-radius: 3px", strict],
  ["box-shadow: 0 1px 2px black", strict],
  ["z-index: 99", strict],
])
  test(`refuses ${css}`, async () => assert.ok((await broken(css)).includes(rule)));

test("lets tokens and zero through", async () =>
  assert.deepEqual(await broken("color: var(--qr-color-focus); margin: 0; padding: 0 var(--qr-space-step-2); gap: var(--qr-space-step-1)"), []));

test("lets a page set no space, even from a token", async () => {
  const css = "padding: var(--qr-space-step-2)";
  assert.deepEqual(await broken(css, "web/src/views/X.module.css"), ["property-disallowed-list"]);
  assert.deepEqual(await broken(css), []);
});
