import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The mobile app is a separate product: it is bundled into the Android APK (Capacitor) and
// talks to any AEGIS gateway over the device-signed /api/mobile API.
export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss()],
  build: { outDir: "dist", emptyOutDir: true, chunkSizeWarningLimit: 900 },
  server: { port: 5175 },
});
