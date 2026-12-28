// The console's CSS rules (docs/design/ui-engineering.md, section 2): every
// colour, size and space comes from a token, and a page sets no space itself.
//
// Primitive tokens need no rule here: the generator never writes them to CSS,
// and tokens.test.ts fails on a design token that does not exist.
import strictValue from "stylelint-declaration-strict-value";

// BASELINE: files from before the design system that still break these rules.
// It may only shrink: ui-lint.mjs fails when a file no longer needs its entry.
export const baseline = ["web/src/styles.css"];

const space = ["/^margin/", "/^padding/", "gap", "row-gap", "column-gap"];

export const rules = {
  "scale-unlimited/declaration-strict-value": [
    [...space, "/color$/", "fill", "stroke", "font-size", "font-weight", "line-height", "border-radius", "box-shadow", "z-index"],
    {
      expandShorthand: true,
      ignoreFunctions: false,
      // 1px and -2px are hairlines, not steps of the spacing scale; z-index 1
      // orders two parts of one component.
      ignoreValues: {
        "": ["0", "100%", "auto", "none", "inherit", "transparent", "currentColor", "1px"],
        "z-index": ["1"],
        "outline-offset": ["-2px"],
      },
      message: "Expected a design token, var(--qr-...); see web/src/ui/tokens/tokens.json",
    },
  ],
  "color-no-hex": true,
  "color-named": "never",
  "function-disallowed-list": ["rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch", "color", "color-mix"],
  "declaration-no-important": true,
  "at-rule-disallowed-list": ["import"],
};

// config is the whole configuration, with or without the baseline. Its
// patterns start at the repository's root: pass that as configBasedir.
export function config({ withBaseline }) {
  return {
    plugins: [strictValue],
    // Generated from tokens.json, where the raw values live, and the font
    // files' own weights, which the tokens name.
    ignoreFiles: ["web/src/ui/tokens/tokens.css", "web/src/gallery/themes.css", "web/src/ui/fonts/fonts.css"],
    rules,
    overrides: [
      {
        files: ["web/src/views/**/*.css"],
        rules: { "property-disallowed-list": [space, { message: "Pages set no space; use the layout primitives in web/src/ui/layout" }] },
      },
      ...(withBaseline && baseline.length > 0
        ? [{ files: baseline, rules: Object.fromEntries(Object.keys(rules).map((name) => [name, null])) }]
        : []),
    ],
  };
}

export default config({ withBaseline: true });
