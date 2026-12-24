import { CartesianGrid, Cell, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";
import { BrainCircuit, Cpu, Radar, ShieldAlert, Sparkles, Activity } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { ago, num } from "../lib/api";
import { Badge, Card, Empty, PageHeader, Stat } from "../components/ui";
import { chartTip } from "./Dashboard";

type Anomaly = {
  source_ip: string; score: number; events: number; distinct_attacks: number; distinct_paths: number;
  severity_mean: number; blocked_ratio: number; burst_rate: number; attacks: string[]; last_seen: number; reason: string;
};
type MlReport = {
  advisory_only: boolean; authority: string; generated_at: number; model: string | null;
  features: string[]; sources_analysed: number; events_analysed: number;
  anomalies: Anomaly[]; scatter: { source_ip: string; events: number; burst_rate: number; distinct_attacks: number; score: number }[];
  summary: string;
};

const scoreColor = (s: number) => (s >= 0.8 ? "#f43f5e" : s >= 0.6 ? "#fb923c" : s >= 0.4 ? "#fbbf24" : "#38bdf8");

export default function Intel() {
  const { tr } = useI18n();
  const { data } = usePoll<MlReport>("/api/intel/ml?window_h=24", 8000);
  const pts = (data?.scatter || []).map((p) => ({ ...p, z: Math.round(p.score * 100) + 20 }));

  return (
    <div>
      <PageHeader
        icon={<BrainCircuit size={24} />}
        title={tr("تحليلات التهديد بالذكاء الاصطناعي", "AI Threat Analytics")}
        subtitle={tr(
          "نموذج تعلّم آلي غير خاضع للإشراف (Isolation Forest) يحلّل سلوك مصادر الهجوم ويرتّبها حسب درجة الشذوذ — إرشادي فقط، القرار النهائي للجدار الناري.",
          "An unsupervised machine-learning model (Isolation Forest) profiles attacker behaviour and ranks sources by anomaly score — advisory only; blocking stays with the WAF.",
        )}
        actions={<Badge tone="violet"><Sparkles size={13} /> {data?.model || tr("يُحمّل النموذج…", "loading model…")}</Badge>}
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label={tr("مصادر مُحلَّلة", "Sources profiled")} value={num(data?.sources_analysed)} icon={<Radar size={18} />} tone="cyan" />
        <Stat label={tr("أحداث مُحلَّلة", "Events analysed")} value={num(data?.events_analysed)} icon={<Activity size={18} />} tone="violet" />
        <Stat label={tr("مصادر شاذة", "Flagged anomalies")} value={num(data?.anomalies?.length)} icon={<ShieldAlert size={18} />} tone="rose" sub={tr("درجة ≥ 0.6", "score ≥ 0.6")} />
        <Stat label={tr("المحرّك", "Engine")} value={data?.model?.includes("Forest") ? "Isolation Forest" : tr("احتياطي", "fallback")} icon={<Cpu size={18} />} tone="emerald" sub={tr("scikit-learn", "scikit-learn")} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-3" title={tr("خريطة الشذوذ: الأحداث مقابل تنوّع الهجمات", "Anomaly map: events vs attack diversity")} icon={<BrainCircuit size={16} />}>
          {pts.length ? (
            <div className="h-80" dir="ltr">
              <ResponsiveContainer>
                <ScatterChart margin={{ top: 10, right: 20, bottom: 20, left: 0 }}>
                  <CartesianGrid stroke="rgba(255,255,255,0.05)" />
                  <XAxis type="number" dataKey="events" name="events" stroke="#64748b" fontSize={11}
                    label={{ value: tr("الأحداث", "events"), position: "insideBottom", offset: -8, fill: "#64748b", fontSize: 11 }} />
                  <YAxis type="number" dataKey="distinct_attacks" name="attacks" stroke="#64748b" fontSize={11} allowDecimals={false}
                    label={{ value: tr("تقنيات الهجوم", "attack types"), angle: -90, position: "insideLeft", fill: "#64748b", fontSize: 11 }} />
                  <ZAxis type="number" dataKey="z" range={[40, 400]} />
                  <Tooltip {...chartTip} cursor={{ strokeDasharray: "3 3" }}
                    formatter={(v: any, n: any) => [v, n]}
                    labelFormatter={() => ""} />
                  <Scatter data={pts}>
                    {pts.map((p, i) => <Cell key={i} fill={scoreColor(p.score)} fillOpacity={0.75} />)}
                  </Scatter>
                </ScatterChart>
              </ResponsiveContainer>
            </div>
          ) : <Empty>{tr("لا توجد بيانات كافية بعد — شغّل فحصاً أو العرض الأحمر لتوليد حركة.", "Not enough telemetry yet — run a scan or the red-team demo to generate traffic.")}</Empty>}
          <div className="mt-2 flex items-center justify-center gap-4 text-[11px] text-slate-400">
            {[["#f43f5e", "≥ 0.8"], ["#fb923c", "≥ 0.6"], ["#fbbf24", "≥ 0.4"], ["#38bdf8", "< 0.4"]].map(([c, l]) => (
              <span key={l} className="flex items-center gap-1.5"><span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: c }} />{l}</span>
            ))}
          </div>
        </Card>

        <Card className="xl:col-span-2" title={tr("ملخّص النموذج", "Model summary")} icon={<Sparkles size={16} />}>
          <p className="text-sm leading-6 text-slate-300">{data?.summary || "…"}</p>
          <div className="mt-3 rounded-xl border border-white/5 bg-white/[0.02] p-3 text-[11px] leading-5 text-slate-400">
            <div className="mb-1 font-semibold text-slate-300">{tr("خصائص النموذج", "Model features")}</div>
            <div className="flex flex-wrap gap-1.5" dir="ltr">
              {(data?.features || []).map((f) => <Badge key={f} tone="info">{f}</Badge>)}
            </div>
            <p className="mt-3 text-amber-300/80">{tr("إرشادي فقط — لا يتّخذ النموذج أي إجراء تلقائي.", "Advisory only — the model takes no automatic action.")}</p>
          </div>
        </Card>
      </div>

      <Card className="mt-4" title={tr("أكثر مصادر الهجوم شذوذاً (مرتّبة بالذكاء الاصطناعي)", "Most anomalous attack sources (AI-ranked)")} icon={<ShieldAlert size={16} />} bodyClass="p-0">
        {data?.anomalies?.length ? (
          <div className="divide-y divide-white/5">
            {data.anomalies.map((a) => (
              <div key={a.source_ip} className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center">
                <div className="flex items-center gap-3 sm:w-64">
                  <div className="font-mono text-sm text-white" dir="ltr">{a.source_ip}</div>
                  <Badge tone={a.score >= 0.8 ? "bad" : a.score >= 0.6 ? "warn" : "info"}>{tr("درجة", "score")} {a.score.toFixed(2)}</Badge>
                </div>
                <div className="min-w-0 flex-1">
                  <div className="mb-1 h-1.5 w-full overflow-hidden rounded-full bg-white/5">
                    <div className="h-full rounded-full" style={{ width: `${Math.round(a.score * 100)}%`, background: scoreColor(a.score) }} />
                  </div>
                  <div className="text-xs text-slate-400">{a.reason}</div>
                  <div className="mt-1 flex flex-wrap gap-1.5" dir="ltr">
                    {a.attacks.slice(0, 6).map((t) => <Badge key={t} tone="violet">{t}</Badge>)}
                  </div>
                </div>
                <div className="grid grid-cols-3 gap-3 text-center text-[11px] text-slate-400 sm:w-56">
                  <div><div className="text-sm font-semibold text-white tabular-nums">{a.events}</div>{tr("حدث", "events")}</div>
                  <div><div className="text-sm font-semibold text-white tabular-nums">{a.distinct_paths}</div>{tr("مسارات", "paths")}</div>
                  <div><div className="text-sm font-semibold text-white tabular-nums">{Math.round(a.blocked_ratio * 100)}%</div>{tr("محجوب", "blocked")}</div>
                </div>
                <div className="text-end text-[11px] text-slate-500 sm:w-16">{ago(a.last_seen)}</div>
              </div>
            ))}
          </div>
        ) : <div className="p-6"><Empty>{tr("لا مصادر شاذة حالياً.", "No anomalous sources right now.")}</Empty></div>}
      </Card>
    </div>
  );
}
