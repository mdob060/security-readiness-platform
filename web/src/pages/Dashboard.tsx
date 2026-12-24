import { Link } from "react-router-dom";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Activity, AlertTriangle, Bug, Building2, Gauge, Network, Radar, Server, ShieldCheck, ShieldOff, Zap } from "lucide-react";
import { usePoll, useI18n, useLiveStream } from "../lib/hooks";
import { ago, fmtTime, num } from "../lib/api";
import { Badge, Card, Dot, Empty, PageHeader, ScoreRing, SevBadge, Stat } from "../components/ui";
import { GatewayRail } from "./Cluster";

export type Overview = {
  kpis: Record<string, any>;
  top_attacks: { rule: string; attack: string; count: number }[];
  top_sources: { ip: string; count: number }[];
  cluster: any;
  traffic: { t: number; requests: number; blocked: number; latency_ms: number }[];
  cdn: { enabled: boolean; edges: { name: string; state: string; bft: any }[] };
};

const SEV_COLORS: Record<string, string> = { critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#38bdf8", info: "#94a3b8" };

export const chartTip = {
  contentStyle: { background: "rgba(8,12,24,0.95)", border: "1px solid rgba(34,211,238,0.25)", borderRadius: 12, fontSize: 12, direction: "ltr" as const },
  labelStyle: { color: "#94a3b8" },
};

export default function Dashboard() {
  const { tr } = useI18n();
  const { data } = usePoll<Overview>("/api/overview", 4000);
  const ev = usePoll<{ events: any[] }>("/api/events?limit=12", 8000);
  const live = useLiveStream(40);
  // Prefer the real-time WebSocket feed; fall back to the polled list until the first event streams in.
  const feed = live.events.length
    ? live.events
    : (ev.data?.events || []).map((e: any) => ({ ...e, _k: e.id }));
  const k = data?.kpis || {};
  const sev = Object.entries(k.findings_by_severity || {}).map(([name, value]) => ({ name, value: value as number }));
  const traffic = (data?.traffic || []).map((p) => ({ ...p, time: new Date(p.t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) }));

  return (
    <div>
      <PageHeader
        icon={<Radar size={24} />}
        title={tr("مركز القيادة الأمني", "Security Command Center")}
        subtitle={tr(
          "رؤية موحّدة لكل المؤسسات وشبكاتها: البوابات الثلاث، جدار الحماية، الثغرات، والحوادث — لحظياً.",
          "One view across every tenant and its networks: the 3-gateway cluster, WAF, vulnerabilities and incidents — live.",
        )}
        actions={<Link to="/scanner" className="btn-primary"><Bug size={16} />{tr("فحص جديد", "New scan")}</Link>}
      />

      <div className="grid gap-4 lg:grid-cols-[320px_1fr]">
        <Card className="flex flex-col items-center justify-center" bodyClass="flex flex-col items-center gap-3 py-8">
          <div className="text-xs uppercase tracking-[0.3em] text-slate-400">{tr("مؤشر الجاهزية الأمنية", "Security posture")}</div>
          <ScoreRing score={k.posture_score} size={180} />
          <div className="flex gap-2 text-xs">
            <Badge tone="bad">{num(k.open_findings)} {tr("مفتوحة", "open")}</Badge>
            <Badge tone="cyan">{num(k.shielded_findings)} {tr("محمية افتراضياً", "shielded")}</Badge>
          </div>
          <p className="px-4 text-center text-[11px] leading-5 text-slate-500">
            {tr("يُحسب من الثغرات المفتوحة مرجّحة بدرجة CVSS. الترقيع الافتراضي يرفع المؤشر فوراً.", "Computed from open findings weighted by CVSS. Virtual patches raise it instantly.")}
          </p>
        </Card>

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Stat label={tr("طلبات 24 ساعة", "Requests 24h")} value={num(k.requests_24h)} icon={<Activity size={18} />} sub={tr("عبر كل البوابات", "across all gateways")} />
          <Stat label={tr("هجمات محجوبة", "Attacks blocked")} value={num(k.blocked_24h)} icon={<ShieldOff size={18} />} tone="rose" sub={tr("WAF + ترقيع افتراضي", "WAF + virtual patches")} />
          <Stat label={tr("حوادث مفتوحة", "Open incidents")} value={num(k.open_incidents)} icon={<AlertTriangle size={18} />} tone="amber" sub={<Link className="text-cyan-300 hover:underline" to="/incidents">{tr("عرض", "view")}</Link>} />
          <Stat label={tr("البوابات السليمة", "Healthy gateways")} value={`${k.gateways_healthy ?? "—"}/${k.gateways_total ?? "—"}`} icon={<Server size={18} />} tone="emerald" sub={`${tr("القائد", "leader")}: ${data?.cluster?.leader || "—"} · term ${data?.cluster?.term ?? 0}`} />
          <Stat label={tr("المؤسسات", "Organizations")} value={num(k.organizations)} icon={<Building2 size={18} />} tone="violet" />
          <Stat label={tr("الشبكات", "Networks")} value={num(k.networks)} icon={<Network size={18} />} tone="violet" />
          <Stat label={tr("الأصول", "Assets")} value={num(k.assets)} icon={<Server size={18} />} tone="cyan" />
          <Stat label={tr("تطبيقات محمية", "Protected apps")} value={num(k.apps)} icon={<ShieldCheck size={18} />} tone="emerald" />
        </div>
      </div>

      <Card className="mt-4" title={tr("مسار حركة المرور: HAProxy ← 3 بوابات (نشطة + احتياطيتان)", "Traffic path: HAProxy → 3 gateways (active + 2 standby)")} icon={<Zap size={16} />}
        actions={<Link to="/cluster" className="text-xs text-cyan-300 hover:underline">{tr("إدارة المجموعة", "Manage cluster")}</Link>}>
        {data?.cluster ? <GatewayRail cluster={data.cluster} /> : <Empty>…</Empty>}
      </Card>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title={tr("حركة المرور والهجمات (آخر ساعة)", "Traffic & attacks (last hour)")} icon={<Activity size={16} />}>
          <div className="h-64" dir="ltr">
            <ResponsiveContainer>
              <AreaChart data={traffic}>
                <defs>
                  <linearGradient id="gReq" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gBlk" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.6} />
                    <stop offset="100%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(255,255,255,0.04)" />
                <XAxis dataKey="time" stroke="#475569" fontSize={11} minTickGap={30} />
                <YAxis stroke="#475569" fontSize={11} allowDecimals={false} width={32} />
                <Tooltip {...chartTip} />
                <Area type="monotone" dataKey="requests" name={tr("طلبات", "requests")} stroke="#22d3ee" fill="url(#gReq)" strokeWidth={2} />
                <Area type="monotone" dataKey="blocked" name={tr("محجوب", "blocked")} stroke="#f43f5e" fill="url(#gBlk)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card title={tr("الثغرات حسب الخطورة", "Findings by severity")} icon={<Gauge size={16} />}>
          {sev.length ? (
            <div className="flex items-center gap-4">
              <div className="h-48 w-48" dir="ltr">
                <ResponsiveContainer>
                  <PieChart>
                    <Pie data={sev} dataKey="value" innerRadius={48} outerRadius={78} paddingAngle={3} stroke="none">
                      {sev.map((s) => <Cell key={s.name} fill={SEV_COLORS[s.name] || "#64748b"} />)}
                    </Pie>
                    <Tooltip {...chartTip} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-2">
                {sev.map((s) => (
                  <div key={s.name} className="flex items-center gap-2 text-sm"><SevBadge sev={s.name} /><span className="tabular-nums text-white">{s.value}</span></div>
                ))}
              </div>
            </div>
          ) : <Empty>{tr("لا توجد ثغرات مفتوحة 🎉", "No open findings 🎉")}</Empty>}
        </Card>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card title={tr("أكثر قواعد WAF تفعيلاً (MITRE ATT&CK)", "Top WAF rules (MITRE ATT&CK)")} icon={<ShieldOff size={16} />}>
          {data?.top_attacks?.length ? (
            <div className="h-56" dir="ltr">
              <ResponsiveContainer>
                <BarChart data={data.top_attacks} layout="vertical" margin={{ left: 10 }}>
                  <XAxis type="number" hide />
                  <YAxis type="category" dataKey="rule" stroke="#64748b" fontSize={11} width={80} />
                  <Tooltip {...chartTip} formatter={(v: any, _n: any, p: any) => [v, p.payload.attack]} />
                  <Bar dataKey="count" radius={[0, 6, 6, 0]} fill="#a78bfa" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : <Empty>{tr("لا هجمات بعد", "No attacks yet")}</Empty>}
        </Card>

        <Card title={tr("أعلى مصادر الهجوم", "Top attack sources")} icon={<Radar size={16} />}>
          {data?.top_sources?.length ? (
            <table className="tbl"><tbody>
              {data.top_sources.map((s) => (
                <tr key={s.ip}><td className="font-mono" dir="ltr">{s.ip}</td><td className="text-end tabular-nums">{s.count}</td></tr>
              ))}
            </tbody></table>
          ) : <Empty>—</Empty>}
          <div className="mt-4 border-t border-white/5 pt-3">
            <div className="mb-2 text-xs text-slate-400">{tr("حواف CDN (ثقة صفرية)", "CDN edges (zero-trust)")}</div>
            <div className="flex flex-wrap gap-2">
              {data?.cdn?.edges?.map((e) => (
                <Badge key={e.name} tone={e.state === "closed" ? "ok" : e.state === "open" || e.state === "isolated" ? "bad" : "warn"}>
                  <Dot ok={e.state === "closed"} /> {e.name} · {e.state}
                </Badge>
              ))}
            </div>
          </div>
        </Card>

        <Card
          title={tr("الأحداث المباشرة", "Live events")}
          icon={<Activity size={16} />}
          bodyClass="p-0"
          actions={
            <span className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider" dir="ltr">
              <span className={`inline-block h-2 w-2 rounded-full ${
                live.status === "live" ? "bg-emerald-400 animate-pulse shadow-[0_0_8px_2px_rgba(52,211,153,0.7)]"
                : live.status === "connecting" ? "bg-amber-400 animate-pulse" : "bg-slate-500"}`} />
              <span className={live.status === "live" ? "text-emerald-300" : live.status === "connecting" ? "text-amber-300" : "text-slate-400"}>
                {live.status === "live" ? tr("مباشر", "LIVE") : live.status === "connecting" ? tr("جارٍ الاتصال", "CONNECTING") : tr("غير متصل", "OFFLINE")}
              </span>
              {live.count > 0 && <span className="text-slate-500">· {num(live.count)}</span>}
            </span>
          }
        >
          <div className="max-h-72 divide-y divide-white/5 overflow-auto scrollbar-thin">
            {feed.length ? feed.map((e: any, i: number) => (
              <div key={e._k ?? `${e.ts}-${i}`} className={`flex gap-3 px-4 py-2.5 text-xs ${i === 0 && live.events.length ? "animate-[fadein_0.5s_ease]" : ""}`}>
                <SevBadge sev={e.severity} />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-slate-200" title={e.message}>{e.message}</div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-slate-500" dir="ltr">
                    <span>{e.kind}</span>
                    {e.attack && <span className="text-violet-300">· {e.attack}</span>}
                    {e.source_ip && <span className="font-mono">· {e.source_ip}</span>}
                    <span>· {e.gateway}</span>
                    <span>· {fmtTime(e.ts)} ({ago(e.ts)})</span>
                  </div>
                </div>
              </div>
            )) : <div className="p-4"><Empty>{tr("بانتظار الأحداث…", "Waiting for events…")}</Empty></div>}
          </div>
        </Card>
      </div>
    </div>
  );
}
