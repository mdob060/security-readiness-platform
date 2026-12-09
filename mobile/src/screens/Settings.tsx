import { useEffect, useState } from "react";
import { Ban, Bell, Fingerprint, Globe, LogOut, Smartphone, Trash2 } from "lucide-react";
import { useApp } from "../ctx";
import type { Device } from "../lib/api";
import { ago } from "../lib/i18n";
import { fingerprint } from "../lib/keys";
import { biometricAvailable, biometricVerify, enableNotifications, store, tap } from "../lib/native";
import { blockIp } from "./Alerts";

function Toggle({ on, set }: { on: boolean; set: (v: boolean) => void }) {
  return (
    <button role="switch" aria-checked={on} onClick={() => set(!on)}
      className={`w-11 h-6 rounded-full relative transition-colors ${on ? "bg-cyan-500" : "bg-slate-700"}`}>
      <span className={`absolute top-0.5 size-5 rounded-full bg-white transition-all ${on ? "end-0.5" : "start-0.5"}`} />
    </button>
  );
}

export default function Settings() {
  const { s, t, lang, setLang, api, toast, unpair } = useApp();
  const [bio, setBio] = useState(false);
  const [notif, setNotif] = useState(true);
  const [fp, setFp] = useState("");
  const [devices, setDevices] = useState<Device[]>([]);
  const [ip, setIp] = useState("");
  const [mins, setMins] = useState(60);

  const loadDevices = () => api<{ devices: Device[] }>("GET", "/api/mobile/devices").then((d) => setDevices(d.devices)).catch(() => undefined);
  useEffect(() => {
    store.get("bioLock", false).then(setBio);
    store.get("notify", true).then(setNotif);
    fingerprint().then(setFp);
    loadDevices();
  }, []);

  const setBioLock = async (v: boolean) => {
    if (v && !(await biometricAvailable())) return toast(t("noBio"), true);
    if (v && !(await biometricVerify(t("bioLock")))) return;
    setBio(v);
    store.set("bioLock", v);
  };
  const setNotify = async (v: boolean) => {
    if (v && !(await enableNotifications())) return toast("permission denied", true);
    setNotif(v);
    store.set("notify", v);
  };
  const revoke = async (id: number) => {
    tap("heavy");
    try {
      await api("DELETE", `/api/mobile/devices/${id}`);
      loadDevices();
    } catch (e) {
      toast((e as Error).message, true);
    }
  };
  const doBlock = async () => {
    try {
      await blockIp(api, ip.trim(), mins, "blocked from AEGIS Responder");
      tap("ok");
      toast(`${t("block")} ${ip} ✓`);
      setIp("");
    } catch (e) {
      toast((e as Error).message, true);
    }
  };

  const row = "flex items-center justify-between gap-3 py-3 border-b border-slate-800 last:border-0";
  return (
    <>
      <section className="card px-4">
        <div className={row}><span className="text-sm text-slate-400">{t("account")}</span><span className="text-sm">{s.username} · <b>{s.role}</b></span></div>
        <div className={row}><span className="text-sm text-slate-400">URL</span><code className="text-xs truncate" dir="ltr">{s.url}</code></div>
        <div className={row}><span className="text-sm text-slate-400">{t("fingerprint")}</span><code className="text-[10px]" dir="ltr">{fp}</code></div>
      </section>
      <section className="card px-4">
        <div className={row}><span className="flex items-center gap-2 text-sm"><Globe className="size-4" />{t("language")}</span>
          <button className="text-sm border border-slate-700 rounded-lg px-3 py-1" onClick={() => setLang(lang === "ar" ? "en" : "ar")}>{lang === "ar" ? "English" : "العربية"}</button></div>
        <div className={row}><span className="flex items-center gap-2 text-sm"><Fingerprint className="size-4" />{t("bioLock")}</span><Toggle on={bio} set={setBioLock} /></div>
        <div className={row}><span className="flex items-center gap-2 text-sm"><Bell className="size-4" />{t("notif")}</span><Toggle on={notif} set={setNotify} /></div>
      </section>
      <section className="card p-4 space-y-3">
        <div className="font-semibold flex items-center gap-2"><Ban className="size-4 text-red-300" />{t("blockIp")}</div>
        <input className="input" dir="ltr" placeholder="203.0.113.7 / 198.51.100.0/24" value={ip} onChange={(e) => setIp(e.target.value)} />
        <div className="flex gap-2">
          <select className="input !w-auto" value={mins} onChange={(e) => setMins(+e.target.value)}>
            {[15, 60, 360, 1440, 10080].map((m) => <option key={m} value={m}>{m} {t("minutes")}</option>)}
          </select>
          <button className="btn flex-1 bg-red-600 text-white" disabled={!ip.trim()} onClick={doBlock}>{t("block")}</button>
        </div>
      </section>
      <section className="card p-4">
        <div className="font-semibold mb-2 flex items-center gap-2"><Smartphone className="size-4" />{t("devices")}</div>
        <ul>
          {devices.filter((d) => !d.revoked).map((d) => (
            <li key={d.id} className={row}>
              <div className="min-w-0">
                <div className="text-sm truncate">{d.name} {d.current && <span className="text-[10px] text-cyan-300">({t("thisDevice")})</span>}</div>
                <div className="text-[11px] text-slate-500">{d.platform} · {t("lastSeen")}: {d.last_seen ? ago(d.last_seen, lang) : "-"} {d.last_ip ? `· ${d.last_ip}` : ""}</div>
              </div>
              {!d.current && <button aria-label={t("revoke")} className="text-red-300 p-2" onClick={() => revoke(d.id)}><Trash2 className="size-4" /></button>}
            </li>
          ))}
        </ul>
      </section>
      <button className="btn w-full border border-red-500/50 text-red-300 flex items-center justify-center gap-2"
        onClick={async () => { if (confirm(t("confirmUnpair"))) { await api("DELETE", `/api/mobile/devices/${s.deviceId}`).catch(() => undefined); await unpair(); } }}>
        <LogOut className="size-4" />{t("unpair")}
      </button>
      <p className="text-center text-[11px] text-slate-600">AEGIS Responder v4.0.0</p>
    </>
  );
}
