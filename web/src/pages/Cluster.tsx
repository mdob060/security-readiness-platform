import { useState } from "react";
import { Crown, Globe, HeartPulse, Power, PowerOff, Server, Shield, Timer, Zap } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, fmtTime, num, post } from "../lib/api";
import { Badge, Card, Dot, Empty, PageHeader, Stat } from "../components/ui";

type Node = {
  name: string; url: string; zone: string; priority: number; role: string; version: string; status: string; drill: boolean;
  heartbeat_age_s: number; started_at: number; leader: boolean; serving: boolean; stats: Record<string, any>;
};
export type ClusterState = { nodes: Node[]; healthy: number; total: number; leader: string | null; term: number; served_by: string; serving: string | null; redundancy: number; entry_point?: any };

/** Animated HAProxy -> gateways topology rail (used on dashboard and cluster page). */
export function GatewayRail({ cluster }: { cluster: ClusterState }) {
  const { tr } = useI18n();
  return (
    <div className="relative grid items-center gap-6 md:grid-cols-[180px_1fr]" dir="ltr">
      <div className="relative z-10 rounded-2xl border border-cyan-400/30 bg-cyan-400/5 p-4 text-center shadow-[0_0_40px_-12px_rgba(34,211,238,0.8)]">
        <Globe className="mx-auto text-cyan-300" size={26} />
        <div className="mt-2 text-sm font-semibold text-white">HAProxy</div>
        <div className="text-[11px] text-slate-400">{tr("موزّع الحمل · فحص /healthz كل 1ث", "load balancer · /healthz every 1s")}</div>
        <div className="mt-2 font-mono text-[11px] text-cyan-200">→ {cluster.serving || "∅"}</div>
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        {cluster.nodes.map((n) => {
          const ok = n.status === "healthy";
          return (
            <div key={n.name} className={`relative overflow-hidden rounded-2xl border p-4 transition ${n.serving ? "border-emerald-400/50 bg-emerald-400/[0.06] shadow-[0_0_50px_-15px_rgba(52,211,153,0.9)]" : ok ? "border-white/10 bg-white/[0.02]" : "border-rose-500/50 bg-rose-500/[0.07]"}`}>
              {n.serving && <div className="pointer-events-none absolute inset-x-0 top-0 h-0.5 animate-scan bg-gradient-to-r from-transparent via-emerald-300 to-transparent" />}
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 font-semibold text-white"><Server size={16} className={ok ? "text-emerald-300" : "text-rose-400"} />{n.name}</div>
                <Dot ok={ok} />
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                <Badge tone={n.priority === 1 ? "cyan" : "violet"}>{n.priority === 1 ? tr("أساسية", "primary") : `${tr("احتياطية", "standby")} #${n.priority - 1}`}</Badge>
                {n.serving && <Badge tone="ok"><Zap size={10} />{tr("تخدم الآن", "serving")}</Badge>}
                {n.leader && <Badge tone="warn"><Crown size={10} />{tr("القائد", "leader")}</Badge>}
                {!ok && <Badge tone="bad">{n.drill ? tr("تمرين تعطيل", "chaos drill") : tr("متعطلة", "down")}</Badge>}
              </div>
              <div className="mt-3 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-slate-400">
                <span>heartbeat</span><span className={`text-end tabular-nums ${ok ? "text-slate-200" : "text-rose-300"}`}>{n.heartbeat_age_s}s</span>
                <span>requests</span><span className="text-end tabular-nums text-slate-200">{num(n.stats?.requests)}</span>
                <span>blocked</span><span className="text-end tabular-nums text-slate-200">{num(n.stats?.blocked)}</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default function Cluster() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<ClusterState>("/api/cluster", 1000);
  const ev = usePoll<{ events: any[] }>("/api/events?kind=failover&limit=15", 2000);
  const [busy, setBusy] = useState("");
  const admin = can(me, "superadmin") && me?.lab_mode;

  async function drill(name: string, fail: boolean) {
    setBusy(name);
    try {
      await post(`/api/cluster/${name}/chaos`, { fail });
      toast(fail ? tr(`تم إيقاف ${name} — راقب التحويل التلقائي`, `${name} stopped — watch the automatic failover`) : tr(`${name} عادت للعمل`, `${name} restored`), fail ? "info" : "ok");
      reload();
    } catch (e: any) {
      toast(e.message, "err");
    } finally {
      setBusy("");
    }
  }

  return (
    <div>
      <PageHeader icon={<HeartPulse size={24} />} title={tr("مجموعة البوابات عالية التوفر", "High-availability gateway cluster")}
        subtitle={tr(
          "ثلاث بوابات على الأقل: Gateway 1 نشطة، Gateway 2 احتياطية أولى، Gateway 3 احتياطية ثانية. كشف الأعطال بنبضات القلب، انتخاب قائد بعقد إيجار (Lease) ورمز تسييج (Fencing term) لمنع انقسام الدماغ.",
          "At least three gateways: Gateway 1 active, Gateway 2 first standby, Gateway 3 second standby. Heartbeat failure detection, lease-based leader election and a fencing term to prevent split-brain.",
        )} />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label={tr("البوابات السليمة", "Healthy")} value={`${data?.healthy ?? "—"}/${data?.total ?? "—"}`} icon={<Server size={18} />} tone={data && data.healthy === data.total ? "emerald" : "rose"} />
        <Stat label={tr("تخدم الحركة الآن", "Serving traffic")} value={data?.serving || "—"} icon={<Zap size={18} />} tone="cyan" sub={tr("أول بوابة سليمة حسب الأولوية", "first healthy by priority")} />
        <Stat label={tr("القائد / رقم الدورة", "Leader / term")} value={<span>{data?.leader || "—"} <span className="text-base text-slate-400">#{data?.term ?? 0}</span></span>} icon={<Crown size={18} />} tone="amber" sub={tr("رمز التسييج يمنع الكتابة من قائد قديم", "fencing token rejects stale leaders")} />
        <Stat label={tr("الاحتياط المتبقي", "Spare capacity")} value={data?.redundancy ?? "—"} icon={<Shield size={18} />} tone="violet" sub={tr("عدد الأعطال المتحمَّلة", "failures tolerated")} />
      </div>

      <Card className="mt-4" title={tr("الطوبولوجيا الحية", "Live topology")} icon={<Globe size={16} />}>
        {data ? <GatewayRail cluster={data} /> : <Empty>…</Empty>}
      </Card>

      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Card title={tr("تمارين الفوضى (Chaos drills)", "Chaos drills")} icon={<Power size={16} />}>
          <p className="mb-4 text-sm text-slate-400">
            {tr("أوقف بوابة لترى التحويل التلقائي: تتوقف نبضات القلب، يُرجع /healthz رمز 503، يزيلها HAProxy خلال ~2 ثانية، وتنتقل القيادة للبوابة التالية.",
              "Stop a gateway to watch automatic failover: heartbeats stop, /healthz returns 503, HAProxy drops it within ~2s and leadership moves to the next node.")}
          </p>
          <div className="space-y-2">
            {data?.nodes.map((n) => (
              <div key={n.name} className="flex items-center justify-between rounded-xl border border-white/5 bg-white/[0.02] px-4 py-2.5">
                <div className="flex items-center gap-3">
                  <Dot ok={n.status === "healthy"} />
                  <span className="font-mono text-sm text-white">{n.name}</span>
                  <span className="text-xs text-slate-500">P{n.priority} · {n.zone} · v{n.version}</span>
                </div>
                {admin ? (
                  n.drill ? (
                    <button disabled={busy === n.name} className="btn-ghost text-emerald-300" onClick={() => drill(n.name, false)}><Power size={14} />{tr("تشغيل", "Restore")}</button>
                  ) : (
                    <button disabled={busy === n.name} className="btn-danger" onClick={() => drill(n.name, true)}><PowerOff size={14} />{tr("إيقاف", "Fail")}</button>
                  )
                ) : <span className="text-xs text-slate-500">{tr("للمدير العام في وضع المختبر", "superadmin, lab mode")}</span>}
              </div>
            ))}
          </div>
          <div className="mt-4 rounded-xl border border-white/5 bg-black/30 p-3 text-xs leading-6 text-slate-400">
            <div><Timer size={12} className="me-1 inline" />{tr("كشف العطل: 3 نبضات مفقودة (نبضة كل 1ث)", "Detection: 3 missed heartbeats (1s each)")}</div>
            <div><Timer size={12} className="me-1 inline" />{tr("HAProxy: inter 1s fall 2 rise 2 + retry-on 503 + redispatch", "HAProxy: inter 1s fall 2 rise 2 + retry-on 503 + redispatch")}</div>
            <div><Timer size={12} className="me-1 inline" />{tr("عقد القيادة: 4ث، الاسترجاع للأولوية بعد 3 نبضات سليمة", "Leader lease: 4s, priority preemption after 3 healthy ticks")}</div>
          </div>
        </Card>

        <Card title={tr("سجل التحويل التلقائي", "Failover timeline")} icon={<HeartPulse size={16} />} bodyClass="p-0">
          <div className="max-h-[420px] divide-y divide-white/5 overflow-auto scrollbar-thin">
            {ev.data?.events?.length ? ev.data.events.map((e) => (
              <div key={e.id} className="flex items-start gap-3 px-5 py-3 text-sm">
                <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${e.severity === "info" ? "bg-emerald-400" : "bg-rose-500"}`} />
                <div className="flex-1">
                  <div className="text-slate-200" dir="ltr">{e.message}</div>
                  <div className="text-xs text-slate-500">{fmtTime(e.ts, true)} · {ago(e.ts)} · {tr("رصدها", "observed by")} {e.gateway}</div>
                </div>
              </div>
            )) : <div className="p-5"><Empty>{tr("لم يحدث أي تحويل بعد — جرّب إيقاف gw-1", "No failover yet — try failing gw-1")}</Empty></div>}
          </div>
        </Card>
      </div>
    </div>
  );
}
