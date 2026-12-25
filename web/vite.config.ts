import { defineConfig } from "vitest/config";

// The console is served by the operator listener under a policy that runs
// no inline script or style, so the build must emit only external files.
// esbuild compiles the TSX directly; no React plugin is needed.
export default defineConfig({
  esbuild: { jsx: "automatic" },
  // The Licences page reads one file from outside this folder; the
  // development server and the tests may read that one and no other. Vite
  // checks its name with and without the query.
  server: { fs: { allow: [".", "../THIRD_PARTY_NOTICES.txt", "../THIRD_PARTY_NOTICES.txt?raw"] } },
  build: {
    outDir: "dist",
    assetsDir: "assets",
    // Inlined assets would become data: URLs, which the policy refuses.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  test: {
    environment: "happy-dom",
    // Stylesheets are read as they are, for the token tests.
    css: true,
    // npm run coverage: every source file counts, tested or not, and the
    // run fails below 90% on any of the four measures. Reports stay local
    // or in the workflow's artifacts.
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/**/*.gallery.tsx", "src/gallery/**"],
      reporter: ["text-summary", "json-summary"],
      reportsDirectory: "coverage",
      thresholds: { statements: 90, branches: 90, functions: 90, lines: 90 },
    },
  },
});
