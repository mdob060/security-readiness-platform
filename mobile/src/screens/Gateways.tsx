import { Crown, Radio, Server } from "lucide-react";
import { useApp } from "../ctx";

export default function Gateways() {
  const { summary: d, t } = useApp();
  const c = d?.cluster;
  if (!c) return null;
  return (
    <>
      <section className="card p-4 grid grid-cols-3 text-center">
        <div><div className="text-2xl font-bold text-emerald-300">{c.healthy}</div><div className="text-[11px] text-slate-400">{t("healthy")}</div></div>
        <div><div className="text-2xl font-bold">{c.total}</div><div className="text-[11px] text-slate-400">{t("gateways")}</div></div>
        <div><div className="text-2xl font-bold text-cyan-300">{c.redundancy}</div><div className="text-[11px] text-slate-400">{t("redundancy")}</div></div>
      </section>
      <p className="text-xs text-slate-400">{t("failover")}</p>
      <ul className="space-y-2">
        {c.nodes.map((n) => {
          const up = n.status === "healthy";
          return (
            <li key={n.name} className={`card p-4 border-s-4 ${up ? (n.serving ? "border-s-emerald-400" : "border-s-slate-500") : "border-s-red-500"}`}>
              <div className="flex items-center gap-2">
                <Server className={`size-5 ${up ? "text-emerald-300" : "text-red-400"}`} />
                <b>{n.name}</b>
                <span className="text-xs text-slate-500">{n.zone}</span>
                {n.leader && <span className="ms-auto flex items-center gap-1 text-xs text-amber-300"><Crown className="size-3.5" />{t("leader")}</span>}
              </div>
              <div className="flex flex-wrap gap-2 mt-2 text-[11px]">
                <span className={`px-2 py-0.5 rounded-full ${up ? "bg-emerald-500/15 text-emerald-300" : "bg-red-500/15 text-red-300"}`}>{up ? t("healthy") : t("down")}</span>
                {n.serving && <span className="px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 flex items-center gap-1"><Radio className="size-3" />{t("serving")}</span>}
                {!n.serving && up && <span className="px-2 py-0.5 rounded-full bg-slate-500/15 text-slate-300">{t("standby")}</span>}
                <span className="text-slate-500">♥ {n.heartbeat_age_s}s · v{n.version}</span>
              </div>
            </li>
          );
        })}
      </ul>
    </>
  );
}
