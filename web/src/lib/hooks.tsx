import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api, getScope } from "./api";

// ------------------------------------------------------------------ i18n (Arabic RTL default, English LTR)
type Lang = "ar" | "en";
const LangCtx = createContext<{ lang: Lang; setLang: (l: Lang) => void; tr: (ar: string, en: string) => string }>({
  lang: "ar",
  setLang: () => {},
  tr: (ar) => ar,
});

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>((localStorage.getItem("aegis.lang") as Lang) || "ar");
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    localStorage.setItem("aegis.lang", lang);
  }, [lang]);
  const tr = useCallback((ar: string, en: string) => (lang === "ar" ? ar : en), [lang]);
  return <LangCtx.Provider value={{ lang, setLang: setLangState, tr }}>{children}</LangCtx.Provider>;
}
export const useI18n = () => useContext(LangCtx);

// ------------------------------------------------------------------ data polling
export function usePoll<T>(path: string | null, intervalMs = 5000, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scopeTick, setScopeTick] = useState(0);
  const alive = useRef(true);
  const load = useCallback(async () => {
    if (!path) return;
    try {
      const d = await api<T>(path);
      if (alive.current) {
        setData(d);
        setError(null);
      }
    } catch (e: any) {
      if (alive.current) setError(e.message || String(e));
    }
  }, [path]);
  useEffect(() => {
    const on = () => setScopeTick((x) => x + 1);
    window.addEventListener("aegis:scope", on);
    return () => window.removeEventListener("aegis:scope", on);
  }, []);
  useEffect(() => {
    alive.current = true;
    load();
    if (!intervalMs) return () => { alive.current = false; };
    const id = setInterval(() => document.visibilityState === "visible" && load(), intervalMs);
    return () => {
      alive.current = false;
      clearInterval(id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load, intervalMs, scopeTick, ...deps]);
  return { data, error, reload: load, setData };
}

// ------------------------------------------------------------------ real-time live stream (WebSocket)
export type LiveEvent = {
  type: "event";
  ts: number;
  org_id: number | null;
  kind: string;
  severity: "info" | "low" | "medium" | "high" | "critical" | string;
  gateway: string;
  source_ip: string;
  app: string;
  path: string;
  rule: string;
  attack: string;
  message: string;
};
type LiveStatus = "connecting" | "live" | "offline";

// Subscribe to the gateway's real-time security-event feed. Keeps the most
// recent `keep` events, reconnects automatically, and re-scopes when the
// active tenant changes.
export function useLiveStream(keep = 60) {
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [status, setStatus] = useState<LiveStatus>("connecting");
  const [scopeTick, setScopeTick] = useState(0);
  const total = useRef(0);
  const [count, setCount] = useState(0);

  useEffect(() => {
    const on = () => setScopeTick((x) => x + 1);
    window.addEventListener("aegis:scope", on);
    return () => window.removeEventListener("aegis:scope", on);
  }, []);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | null = null;
    let closed = false;
    let backoff = 1000;

    const connect = () => {
      if (closed) return;
      setStatus((s) => (s === "live" ? s : "connecting"));
      const scope = getScope();
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const q = scope && scope !== "all" ? `?org=${encodeURIComponent(scope)}` : "";
      ws = new WebSocket(`${proto}://${location.host}/api/stream${q}`);
      ws.onopen = () => {
        backoff = 1000;
        setStatus("live");
      };
      ws.onmessage = (m) => {
        let msg: any;
        try {
          msg = JSON.parse(m.data);
        } catch {
          return;
        }
        if (msg.type !== "event") return;
        total.current += 1;
        setCount(total.current);
        setEvents((prev) => [msg as LiveEvent, ...prev].slice(0, keep));
      };
      ws.onclose = () => {
        if (closed) return;
        setStatus("offline");
        retry = setTimeout(connect, backoff);
        backoff = Math.min(backoff * 2, 15000);
      };
      ws.onerror = () => ws && ws.close();
    };
    connect();
    return () => {
      closed = true;
      if (retry) clearTimeout(retry);
      if (ws) ws.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [keep, scopeTick]);

  return { events, status, count };
}

// ------------------------------------------------------------------ toasts
type Toast = { id: number; text: string; kind: "ok" | "err" | "info" };
const ToastCtx = createContext<(text: string, kind?: Toast["kind"]) => void>(() => {});
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, kind: Toast["kind"] = "ok") => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, text, kind }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), 4500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="fixed bottom-5 start-5 z-[100] flex flex-col gap-2 no-print">
        {items.map((t) => (
          <div
            key={t.id}
            className={`glass max-w-sm px-4 py-3 text-sm border-s-4 ${
              t.kind === "err" ? "border-s-rose-500" : t.kind === "info" ? "border-s-sky-400" : "border-s-emerald-400"
            }`}
          >
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}
export const useToast = () => useContext(ToastCtx);

// ------------------------------------------------------------------ session
export type Me = {
  username: string;
  display_name: string;
  role: "viewer" | "analyst" | "org_admin" | "superadmin";
  rank: number;
  home_org: number | null;
  scope_org: number | null;
  mfa: boolean;
  orgs: { id: number; slug: string; name: string; color: string; waf_mode: string; sector: string }[];
  node: string;
  lab_mode: boolean;
};
export const MeCtx = createContext<{ me: Me | null; reload: () => void }>({ me: null, reload: () => {} });
export const useMe = () => useContext(MeCtx);
export const can = (me: Me | null, role: Me["role"]) =>
  !!me && me.rank >= { viewer: 0, analyst: 1, org_admin: 2, superadmin: 3 }[role];
