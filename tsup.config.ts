import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: ["src/index.ts", "src/browser.ts", "src/server.ts", "src/edge.ts", "src/challenge.ts"],
    format: ["esm", "cjs"],
    dts: true,
    sourcemap: true,
    clean: true,
    splitting: false,
    treeshake: true,
  },
  {
    // Script-tag / CDN build of the browser API (unpkg, jsdelivr) — emits dist/browser.global.js
    entry: { browser: "src/browser.ts" },
    format: ["iife"],
    globalName: "BotSignal",
    minify: true,
    sourcemap: true,
    treeshake: true,
  },
]);
