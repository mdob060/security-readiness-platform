import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The production build is written into the Python package so every gateway node serves it.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../aegis/web", emptyOutDir: true, chunkSizeWarningLimit: 1200 },
  server: {
    proxy: { "/api": "http://127.0.0.1:8000", "/p": "http://127.0.0.1:8000", "/cdn": "http://127.0.0.1:8000" },
  },
});
