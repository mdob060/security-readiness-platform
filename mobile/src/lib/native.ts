// Native capabilities with graceful web fallbacks (so the same build runs in a browser for testing).
import { Capacitor } from "@capacitor/core";
import { Haptics, ImpactStyle, NotificationType } from "@capacitor/haptics";
import { LocalNotifications } from "@capacitor/local-notifications";
import { Preferences } from "@capacitor/preferences";
import { Device } from "@capacitor/device";
import { NativeBiometric } from "@capgo/capacitor-native-biometric";
import { CapacitorBarcodeScanner, CapacitorBarcodeScannerTypeHint } from "@capacitor/barcode-scanner";

export const isNative = Capacitor.isNativePlatform();
export const platform = Capacitor.getPlatform(); // android | ios | web

export const store = {
  async get<T>(k: string, d: T): Promise<T> {
    const { value } = await Preferences.get({ key: k });
    if (value == null) return d;
    try {
      return JSON.parse(value) as T;
    } catch {
      return d;
    }
  },
  set: (k: string, v: unknown) => Preferences.set({ key: k, value: JSON.stringify(v) }),
  del: (k: string) => Preferences.remove({ key: k }),
};

export async function tap(kind: "light" | "heavy" | "warn" | "ok" = "light") {
  try {
    if (kind === "warn") await Haptics.notification({ type: NotificationType.Warning });
    else if (kind === "ok") await Haptics.notification({ type: NotificationType.Success });
    else await Haptics.impact({ style: kind === "heavy" ? ImpactStyle.Heavy : ImpactStyle.Light });
  } catch {
    navigator.vibrate?.(kind === "heavy" || kind === "warn" ? [60, 40, 60] : 15);
  }
}

export async function enableNotifications(): Promise<boolean> {
  if (isNative) {
    const p = await LocalNotifications.requestPermissions();
    if (p.display === "granted" && platform === "android") {
      await LocalNotifications.createChannel({
        id: "aegis-critical", name: "AEGIS critical alerts", importance: 5, visibility: 1, vibration: true, lights: true, lightColor: "#ef4444",
      }).catch(() => undefined);
    }
    return p.display === "granted";
  }
  if (!("Notification" in window)) return false;
  return (await Notification.requestPermission()) === "granted";
}

let nid = 1;
export async function notify(title: string, body: string) {
  if (isNative) {
    await LocalNotifications.schedule({
      notifications: [{ id: nid++, title, body, channelId: "aegis-critical", smallIcon: "ic_stat_aegis" }],
    }).catch(() => undefined);
  } else if ("Notification" in window && Notification.permission === "granted") {
    new Notification(title, { body, icon: "./icon.svg" });
  }
}

export async function biometricAvailable(): Promise<boolean> {
  if (!isNative) return false;
  try {
    return (await NativeBiometric.isAvailable({ useFallback: true })).isAvailable;
  } catch {
    return false;
  }
}

export async function biometricVerify(reason: string): Promise<boolean> {
  try {
    await NativeBiometric.verifyIdentity({ reason, title: "AEGIS Responder", useFallback: true, maxAttempts: 3 });
    return true;
  } catch {
    return false;
  }
}

export async function scanQr(): Promise<string | null> {
  try {
    const r = await CapacitorBarcodeScanner.scanBarcode({ hint: CapacitorBarcodeScannerTypeHint.QR_CODE });
    return r.ScanResult || null;
  } catch {
    return null;
  }
}

export async function deviceName(): Promise<string> {
  try {
    const i = await Device.getInfo();
    return [i.manufacturer, i.model].filter(Boolean).join(" ").slice(0, 60) || "Phone";
  } catch {
    return "Phone";
  }
}
