import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Extensions load files from disk; inlining the wasm would bloat the JS.
    assetsInlineLimit: 0,
    rollupOptions: { input: { popup: "popup.html" } },
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
