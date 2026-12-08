// Installable app (PWA) + device notifications for high-severity security events.
type InstallPrompt = Event & { prompt: () => Promise<void>; userChoice: Promise<{ outcome: string }> };

let deferred: InstallPrompt | null = null;
const listeners = new Set<() => void>();

export function initDevice() {
  if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferred = e as InstallPrompt;
    listeners.forEach((f) => f());
  });
  window.addEventListener("appinstalled", () => { deferred = null; listeners.forEach((f) => f()); });
}

export const canInstall = () => deferred !== null;
export const isStandalone = () => window.matchMedia("(display-mode: standalone)").matches
  || (navigator as any).standalone === true;
export const onInstallChange = (f: () => void) => { listeners.add(f); return () => { listeners.delete(f); }; };

export async function install(): Promise<boolean> {
  if (!deferred) return false;
  await deferred.prompt();
  const r = await deferred.userChoice;
  deferred = null;
  listeners.forEach((f) => f());
  return r.outcome === "accepted";
}

export const notifySupported = () => "Notification" in window;
export const notifyEnabled = () => notifySupported() && Notification.permission === "granted"
  && localStorage.getItem("aegis.notify") !== "off";

export async function enableNotify(): Promise<boolean> {
  if (!notifySupported()) return false;
  const p = await Notification.requestPermission();
  if (p === "granted") localStorage.setItem("aegis.notify", "on");
  return p === "granted";
}
export const disableNotify = () => localStorage.setItem("aegis.notify", "off");

const recent = new Map<string, number>();

/** Show a system notification (phone / desktop) for a live security event. */
export async function alertDevice(ev: { id?: number; severity: string; message: string; kind?: string }) {
  if (!notifyEnabled() || !["high", "critical"].includes(ev.severity)) return;
  if (document.visibilityState === "visible" && document.hasFocus()) return; // the in-app toast is enough
  const key = ev.message.slice(0, 80);
  if (Date.now() - (recent.get(key) || 0) < 60_000) return; // de-duplicate bursts
  recent.set(key, Date.now());
  const title = `AEGIS · ${ev.severity.toUpperCase()}`;
  const opts: NotificationOptions = { body: ev.message, icon: "/icons/icon-192.png", badge: "/icons/icon-192.png",
    tag: key, data: { url: "/incidents" } };
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    if (reg) await reg.showNotification(title, opts);
    else new Notification(title, opts);
  } catch { /* notifications are best-effort */ }
  if ("vibrate" in navigator) navigator.vibrate?.([120, 60, 120]);
}
