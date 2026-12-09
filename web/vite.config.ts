import { defineConfig } from "vitest/config";

// The console is served by the operator listener under a policy that runs
// no inline script or style, so the build must emit only external files.
// esbuild compiles the TSX directly; no React plugin is needed.
export default defineConfig({
  esbuild: { jsx: "automatic" },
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
  },
});
