import { defineConfig } from "vite";

// The component gallery, built apart from the console: npm run gallery.
export default defineConfig({
  esbuild: { jsx: "automatic" },
  build: { outDir: "dist-gallery", assetsInlineLimit: 0, modulePreload: { polyfill: false }, rollupOptions: { input: "gallery.html" } },
});
