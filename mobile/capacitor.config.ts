import type { CapacitorConfig } from "@capacitor/cli";

const config: CapacitorConfig = {
  appId: "com.aegis.responder",
  appName: "AEGIS Responder",
  webDir: "dist",
  // https://localhost is a secure context (WebCrypto) and is on the gateways' CORS allow-list.
  server: { androidScheme: "https" },
  android: {
    // gateways on a LAN are usually plain http://IP:8080 - allow it from the https app shell.
    allowMixedContent: true,
    backgroundColor: "#05070d",
  },
  plugins: {
    LocalNotifications: { iconColor: "#22d3ee" },
  },
};

export default config;
