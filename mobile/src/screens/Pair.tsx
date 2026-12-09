import { useEffect, useState } from "react";
import { App as CapApp } from "@capacitor/app";
import { KeyRound, QrCode, ShieldCheck } from "lucide-react";
import { ApiError, pairDevice, parsePairing, type Session } from "../lib/api";
import { tr, type Lang } from "../lib/i18n";
import { deviceName, isNative, platform, scanQr, tap } from "../lib/native";

export default function Pair({ lang, setLang, onPaired }: { lang: Lang; setLang: (l: Lang) => void; onPaired: (s: Session) => void }) {
  const t = tr(lang);
  const [url, setUrl] = useState("");
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const fill = (text: string) => {
    const p = parsePairing(text);
    if (p) {
      setUrl(p.url);
      setCode(p.code);
      return p;
    }
    return null;
  };

  useEffect(() => {
    deviceName().then(setName);
    // the QR is also a deep link: scanning it with the phone camera opens this app pre-filled
    const h = CapApp.addListener("appUrlOpen", ({ url }) => fill(url));
    const q = new URLSearchParams(location.search).get("pair");
    if (q) fill(q);
    return () => void h.then((x) => x.remove());
  }, []);

  const go = async (u = url, c = code) => {
    setBusy(true);
    setErr("");
    try {
      const s = await pairDevice(u, c, name || "Phone", platform === "web" ? "web" : platform);
      tap("ok");
      onPaired(s);
    } catch (e) {
      tap("warn");
      setErr(e instanceof ApiError && e.status === 0 ? t("netErr") : (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const scan = async () => {
    const r = await scanQr();
    const p = r && fill(r);
    if (p) go(p.url, p.code);
  };

  return (
    <div className="grid-bg min-h-dvh safe-top px-5 pb-10 flex flex-col">
      <div className="flex justify-end">
        <button className="text-xs text-slate-400 border border-slate-700 rounded-full px-3 py-1" onClick={() => setLang(lang === "ar" ? "en" : "ar")}>
          {lang === "ar" ? "English" : "العربية"}
        </button>
      </div>
      <div className="flex flex-col items-center text-center mt-6 mb-8">
        <img src="./icon.svg" className="size-20 drop-shadow-[0_0_25px_rgba(34,211,238,.5)]" alt="" />
        <h1 className="text-2xl font-bold mt-4 text-cyan-200">AEGIS Responder</h1>
        <p className="text-slate-400 text-sm">{t("appSub")}</p>
      </div>
      <div className="card p-5 space-y-4">
        <div className="font-semibold flex items-center gap-2"><ShieldCheck className="size-5 text-cyan-300" />{t("pairTitle")}</div>
        <p className="text-sm text-slate-400">{t("pairHint")}</p>
        {isNative && (
          <>
            <button className="btn w-full bg-cyan-500 text-slate-950 flex items-center justify-center gap-2" onClick={scan} disabled={busy}>
              <QrCode className="size-5" /> {t("scan")}
            </button>
            <div className="text-center text-xs text-slate-500">— {t("orManual")} —</div>
          </>
        )}
        <label className="block text-xs text-slate-400">{t("serverUrl")}
          <input className="input mt-1" dir="ltr" inputMode="url" placeholder="http://192.168.1.10:8080" value={url}
            onChange={(e) => { if (!fill(e.target.value)) setUrl(e.target.value); }} />
        </label>
        <label className="block text-xs text-slate-400">{t("pairCode")}
          <input className="input mt-1 font-mono tracking-widest uppercase" dir="ltr" placeholder="XXXX-XXXX-XXXX" value={code}
            onChange={(e) => setCode(e.target.value)} />
        </label>
        <label className="block text-xs text-slate-400">{t("devName")}
          <input className="input mt-1" value={name} onChange={(e) => setName(e.target.value)} maxLength={60} />
        </label>
        {err && <div className="text-sm text-red-300 bg-red-500/10 border border-red-500/30 rounded-lg p-2">{err}</div>}
        <button className="btn w-full bg-slate-100 text-slate-900" disabled={busy || !url || !code} onClick={() => go()}>
          {busy ? t("pairing") : t("pair")}
        </button>
        <p className="text-[11px] text-slate-500 flex gap-1.5"><KeyRound className="size-3.5 shrink-0 mt-0.5" />{t("keyNote")}</p>
      </div>
    </div>
  );
}
