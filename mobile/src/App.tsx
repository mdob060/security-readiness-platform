import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { App as CapApp } from "@capacitor/app";
import { Activity, Bell, Gavel, Server, Settings as Cog, ShieldAlert, Fingerprint } from "lucide-react";
import { ApiError, call, type Alert, type Session, type Summary } from "./lib/api";
import { tr, type Lang } from "./lib/i18n";
import { biometricVerify, notify, store, tap } from "./lib/native";
import { resetKey } from "./lib/keys";
import { AppCtx } from "./ctx";
import Pair from "./screens/Pair";
import Home from "./screens/Home";
import Alerts from "./screens/Alerts";
import Decisions from "./screens/Decisions";
import Gateways from "./screens/Gateways";
import Settings from "./screens/Settings";

type Tab = "home" | "alerts" | "actions" | "gateways" | "settings";
const LOCK_AFTER_MS = 60_000;

export default function App() {
  const [ready, setReady] = useState(false);
  const [lang, setLangState] = useState<Lang>("ar");
  const [s, setS] = useState<Session | null>(null);
  const [locked, setLocked] = useState(false);
  const [tab, setTab] = useState<Tab>("home");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [feed, setFeed] = useState<Alert[]>([]);
  const [online, setOnline] = useState(true);
  const [msg, setMsg] = useState<{ text: string; bad: boolean } | null>(null);
  const last = useRef(0);
  const hiddenAt = useRef(0);
  const t = useMemo(() => tr(lang), [lang]);

  useEffect(() => {
    (async () => {
      const l = await store.get<Lang>("lang", "ar");
      const sess = await store.get<Session | null>("session", null);
      setLangState(l);
      setS(sess);
      if (sess && (await store.get("bioLock", false))) setLocked(true);
      setReady(true);
    })();
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  }, [lang]);

  // re-lock after the app was in the background for a while
  useEffect(() => {
    const h = CapApp.addListener("appStateChange", async ({ isActive }) => {
      if (!isActive) hiddenAt.current = Date.now();
      else if (hiddenAt.current && Date.now() - hiddenAt.current > LOCK_AFTER_MS && (await store.get("bioLock", false))) setLocked(true);
    });
    return () => void h.then((x) => x.remove());
  }, []);

  const toast = useCallback((text: string, bad = false) => {
    setMsg({ text, bad });
    setTimeout(() => setMsg(null), 2800);
  }, []);

  const unpair = useCallback(async () => {
    await store.del("session");
    await resetKey();
    last.current = 0;
    setFeed([]);
    setSummary(null);
    setS(null);
  }, []);

  const api = useCallback(async <T,>(method: string, path: string, data?: unknown): Promise<T> => {
    if (!s) throw new ApiError(401, "not paired");
    try {
      const r = await call<T>(s, method, path, data);
      setOnline(true);
      return r;
    } catch (e) {
      if (e instanceof ApiError && e.status === 0) setOnline(false);
      if (e instanceof ApiError && e.status === 401 && /revoked|not paired/.test(e.message)) {
        toast(t("revoked"), true);
        await unpair();
      }
      throw e;
    }
  }, [s, toast, t, unpair]);

  const refresh = useCallback(async () => {
    try {
      setSummary(await api<Summary>("GET", "/api/mobile/summary"));
    } catch {
      /* offline indicator handles it */
    }
  }, [api]);

  // live feed: incremental polling (robust on mobile networks and through any proxy)
  useEffect(() => {
    if (!s || locked) return;
    let stop = false;
    const notifyOn = store.get("notify", true);
    const tick = async () => {
      try {
        const first = last.current === 0;
        const d = await api<{ events: Alert[]; last: number }>("GET", `/api/mobile/feed?after=${last.current}`);
        last.current = d.last;
        if (d.events.length) {
          setFeed((f) => [...d.events.slice().reverse(), ...f].slice(0, 200));
          if (!first) {
            const hot = d.events.filter((e) => e.severity === "critical" || e.severity === "high");
            if (hot.length) {
              tap(hot.some((e) => e.severity === "critical") ? "warn" : "light");
              if (await notifyOn) notify(`${t("newAlert")} · ${hot[0].severity.toUpperCase()}`, hot[0].message + (hot.length > 1 ? ` (+${hot.length - 1})` : ""));
              refresh();
            }
          }
        }
      } catch {
        /* retry next tick */
      }
    };
    refresh();
    tick();
    const a = setInterval(() => !stop && tick(), 4000);
    const b = setInterval(() => !stop && refresh(), 15000);
    return () => {
      stop = true;
      clearInterval(a);
      clearInterval(b);
    };
  }, [s, locked, api, refresh, t]);

  const setLang = (l: Lang) => {
    setLangState(l);
    store.set("lang", l);
  };

  if (!ready) return null;
  if (!s) return <Pair lang={lang} setLang={setLang} onPaired={async (x) => { await store.set("session", x); setS(x); setTab("home"); }} />;

  if (locked) {
    const unlock = async () => {
      if (await biometricVerify(t("unlock"))) setLocked(false);
      else tap("warn");
    };
    return (
      <div className="grid-bg min-h-dvh flex flex-col items-center justify-center gap-6 p-8 text-center">
        <ShieldAlert className="size-16 text-cyan-300" />
        <div className="text-xl font-bold">{t("locked")}</div>
        <button className="btn bg-cyan-500 text-slate-950 flex items-center gap-2" onClick={unlock}>
          <Fingerprint className="size-5" /> {t("unlock")}
        </button>
      </div>
    );
  }

  const tabs: { id: Tab; icon: typeof Activity; label: string; badge?: number }[] = [
    { id: "home", icon: Activity, label: t("home") },
    { id: "alerts", icon: Bell, label: t("alerts") },
    { id: "actions", icon: Gavel, label: t("actions"), badge: (summary?.pending.length ?? 0) + (summary?.incidents.length ?? 0) },
    { id: "gateways", icon: Server, label: t("gateways") },
    { id: "settings", icon: Cog, label: t("settings") },
  ];

  return (
    <AppCtx.Provider value={{ s, lang, t, summary, online, refresh, api, toast, setLang, unpair }}>
      <div className="grid-bg min-h-dvh flex flex-col">
        <header className="safe-top px-4 pb-3 flex items-center justify-between sticky top-0 z-10 bg-[#05070d]/85 backdrop-blur border-b border-slate-800/70">
          <div className="flex items-center gap-2">
            <img src="./icon.svg" className="size-8" alt="" />
            <div>
              <div className="font-bold tracking-wide text-cyan-200 leading-tight">AEGIS Responder</div>
              <div className="text-[11px] text-slate-400 leading-tight">{s.username} · {summary?.node ?? s.node}</div>
            </div>
          </div>
          <span className={`text-xs px-2 py-1 rounded-full border ${online ? "border-emerald-500/40 text-emerald-300" : "border-red-500/40 text-red-300"}`}>
            ● {online ? t("live") : t("offline")}
          </span>
        </header>
        {summary?.lockdown.on && (
          <div className="bg-red-600/90 text-white text-center text-sm py-1.5 font-semibold">{t("lockdownOn")}</div>
        )}
        <main className="flex-1 p-4 pb-28 space-y-4">
          {tab === "home" && <Home />}
          {tab === "alerts" && <Alerts feed={feed} />}
          {tab === "actions" && <Decisions />}
          {tab === "gateways" && <Gateways />}
          {tab === "settings" && <Settings />}
        </main>
        <nav className="safe-bottom fixed bottom-0 inset-x-0 z-10 bg-[#070b14]/95 backdrop-blur border-t border-slate-800 grid grid-cols-5">
          {tabs.map(({ id, icon: Icon, label, badge }) => (
            <button key={id} onClick={() => { tap(); setTab(id); }} aria-label={label}
              className={`relative flex flex-col items-center gap-1 pt-2 pb-1 text-[11px] ${tab === id ? "text-cyan-300" : "text-slate-400"}`}>
              <Icon className="size-5" />
              {label}
              {!!badge && <span className="absolute top-1 start-1/2 ms-2 min-w-4 h-4 px-1 rounded-full bg-red-500 text-white text-[10px] leading-4">{badge}</span>}
            </button>
          ))}
        </nav>
        {msg && (
          <div className={`fixed bottom-24 inset-x-6 z-20 rounded-xl px-4 py-3 text-sm text-center shadow-lg ${msg.bad ? "bg-red-600" : "bg-emerald-600"}`}>{msg.text}</div>
        )}
      </div>
    </AppCtx.Provider>
  );
}
