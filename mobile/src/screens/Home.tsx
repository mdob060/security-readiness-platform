import { useRef, useState } from "react";
import { Lock, LockOpen } from "lucide-react";
import { sevColor, useApp } from "../ctx";
import { ago } from "../lib/i18n";
import { tap } from "../lib/native";

function Ring({ v }: { v: number }) {
  const c = 2 * Math.PI * 42;
  const col = v >= 80 ? "#34d399" : v >= 55 ? "#fbbf24" : "#f87171";
  return (
    <svg viewBox="0 0 100 100" className="size-28 -rotate-90">
      <circle cx="50" cy="50" r="42" stroke="#1e293b" strokeWidth="9" fill="none" />
      <circle cx="50" cy="50" r="42" stroke={col} strokeWidth="9" fill="none" strokeLinecap="round"
        strokeDasharray={c} strokeDashoffset={c * (1 - v / 100)} style={{ transition: "stroke-dashoffset .8s" }} />
      <text x="50" y="50" transform="rotate(90 50 50)" textAnchor="middle" dominantBaseline="central" fill="#e2e8f0" fontSize="24" fontWeight="700">{v}</text>
    </svg>
  );
}

export default function Home() {
  const { summary: d, t, lang, api, toast, refresh, s } = useApp();
  const [holding, setHolding] = useState(false);
  const timer = useRef<number>(0);
  if (!d) return <div className="text-center text-slate-500 pt-20 animate-pulse">AEGIS…</div>;
  const k = d.kpis;
  const canLock = ["superadmin", "org_admin"].includes(s.role);

  const start = () => {
    if (!canLock) return;
    tap();
    setHolding(true);
    timer.current = window.setTimeout(async () => {
      setHolding(false);
      tap("heavy");
      try {
        await api("POST", "/api/mobile/lockdown", { on: !d.lockdown.on });
        toast(t("done"));
        refresh();
      } catch (e) {
        toast((e as Error).message, true);
      }
    }, 2000);
  };
  const cancel = () => {
    clearTimeout(timer.current);
    setHolding(false);
  };

  const tiles: [string, number | string][] = [
    [t("requests"), k.requests_24h ?? 0], [t("blocked"), k.blocked_24h ?? 0],
    [t("openInc"), k.open_incidents ?? 0], [t("gwHealthy"), `${k.gateways_healthy ?? 0}/${k.gateways_total ?? 0}`],
  ];

  return (
    <>
      <section className="card p-4 flex items-center gap-4">
        <Ring v={d.score ?? 0} />
        <div className="flex-1 min-w-0">
          <div className="text-slate-400 text-sm">{t("posture")}</div>
          <div className="text-xs text-slate-500 mt-1">{t("findings")}: <b className="text-slate-200">{k.open_findings ?? 0}</b></div>
          <div className="text-xs text-slate-500">{t("autonomy")}: <b className="text-slate-200">{d.autonomy}</b></div>
          <div className="text-xs text-slate-500">{t("serving")}: <b className="text-emerald-300">{d.cluster?.serving ?? "-"}</b></div>
        </div>
      </section>
      <section className="grid grid-cols-2 gap-3">
        {tiles.map(([l, v]) => (
          <div key={l} className="card p-3">
            <div className="text-[11px] text-slate-400">{l}</div>
            <div className="text-2xl font-bold mt-1 tabular-nums">{typeof v === "number" ? v.toLocaleString() : v}</div>
          </div>
        ))}
      </section>
      <button
        disabled={!canLock}
        onPointerDown={start} onPointerUp={cancel} onPointerLeave={cancel} onContextMenu={(e) => e.preventDefault()}
        className={`relative overflow-hidden btn w-full py-4 flex items-center justify-center gap-2 text-white select-none ${d.lockdown.on ? "bg-emerald-700" : "bg-red-600 pulse-red"} ${holding ? "holding" : ""}`}>
        {d.lockdown.on ? <LockOpen className="size-5" /> : <Lock className="size-5" />}
        <span>{t("lockdown")}</span>
        <span className="text-xs opacity-80">· {d.lockdown.on ? t("holdToLift") : t("holdToLock")}</span>
      </button>
      <section className="card p-4">
        <div className="font-semibold mb-3">{t("recentInc")}</div>
        {d.incidents.length === 0 && <div className="text-sm text-slate-500">{t("none")}</div>}
        <ul className="space-y-2">
          {d.incidents.slice(0, 5).map((i) => (
            <li key={i.id} className="flex items-start gap-2">
              <span className={`text-[10px] px-1.5 py-0.5 rounded border shrink-0 ${sevColor[i.severity] ?? sevColor.info}`}>{i.severity}</span>
              <div className="min-w-0">
                <div className="text-sm truncate">{i.title}</div>
                <div className="text-[11px] text-slate-500">{ago(i.updated_at, lang)} · {i.status}</div>
              </div>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
