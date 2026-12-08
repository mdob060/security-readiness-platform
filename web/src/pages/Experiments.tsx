import { FlaskConical, Play, Timer } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { fmtTime, post } from "../lib/api";
import { Badge, Card, Empty, PageHeader, Terminal } from "../components/ui";

type Result = { id: string; title_en: string; title_ar: string; passed: boolean; metrics: Record<string, any>; detail: string };

export const METRICS: { key: string; ar: string; en: string; unit: string; pct?: boolean }[] = [
  { key: "gateway_failure_detection_ms", ar: "زمن كشف عطل البوابة", en: "Gateway failure detection time", unit: "ms" },
  { key: "gateway_failover_ms", ar: "زمن التحويل بين البوابات", en: "Gateway failover time", unit: "ms" },
  { key: "cdn_failover_ms_median", ar: "زمن التحويل بين حواف CDN (وسيط)", en: "CDN edge failover (median)", unit: "ms" },
  { key: "latency_verified_ms_median", ar: "زمن الاستجابة مع التحقق", en: "Latency with verification", unit: "ms" },
  { key: "latency_unverified_ms_median", ar: "زمن الاستجابة بدون تحقق", en: "Latency without verification", unit: "ms" },
  { key: "verification_overhead_ms", ar: "كلفة التحقق الإضافية", en: "Verification overhead", unit: "ms" },
  { key: "throughput_rps", ar: "الإنتاجية", en: "Throughput", unit: "req/s" },
  { key: "tamper_detection_rate", ar: "نسبة كشف التلاعب", en: "Tamper detection rate", unit: "%", pct: true },
  { key: "invalid_signature_rejection_rate", ar: "نسبة رفض التوقيعات غير الصالحة", en: "Invalid signature rejection rate", unit: "%", pct: true },
  { key: "false_positive_rate", ar: "نسبة الإنذارات الكاذبة", en: "False-positive rate", unit: "%", pct: true },
  { key: "continuity_cdn_failure", ar: "استمرارية الخدمة عند تعطل CDN", en: "Continuity under CDN failure", unit: "%", pct: true },
  { key: "continuity_gateway_failure", ar: "استمرارية الخدمة عند تعطل بوابة", en: "Continuity under gateway failure", unit: "%", pct: true },
  { key: "continuity_multi_failure", ar: "استمرارية الخدمة عند أعطال متعددة", en: "Continuity under multiple failures", unit: "%", pct: true },
  { key: "split_brain_rounds_single_leader", ar: "جولات بقائد واحد (منع انقسام الدماغ)", en: "Rounds with a single leader (split-brain)", unit: "" },
];

export function fmtMetric(v: any, pct?: boolean) {
  if (v === null || v === undefined) return "—";
  if (pct && typeof v === "number") return `${(v * 100).toFixed(v === 1 ? 0 : 2)}%`;
  return typeof v === "number" ? String(Math.round(v * 1000) / 1000) : String(v);
}

export default function Experiments() {
  const { tr, lang } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<{ live: any; last: any }>("/api/experiments", 1500);
  const running = !!data?.live?.running;
  const last = data?.last;
  const results: Result[] = running ? data!.live.results : last?.results || [];

  async function run() {
    try { await post("/api/experiments/run?n=30"); toast(tr("بدأت التجارب العشر", "The 10 experiments started"), "info"); reload(); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<FlaskConical size={24} />} title={tr("التجارب والقياسات (الفصلان 7 و 8)", "Experiments & metrics (chapters 7 & 8)")}
        subtitle={tr("التجارب العشر المطلوبة في وثيقة المناقشة تُنفَّذ آلياً على النظام الحي: تعطل CDN، تعديل المحتوى، توقيع خاطئ، إعادة إرسال، سقوط Gateway 1 ثم 2، انقسام الدماغ، أعطال متعددة، الضغط، وسلامة السجل.",
          "The ten experiments required by the discussion document run automatically against the live system: CDN failure, modified content, bad signature, replay, Gateway 1 then 2 down, split-brain, multi-failure, stress and log integrity.")}
        actions={can(me, "superadmin") && me?.lab_mode && <button className="btn-primary" disabled={running} onClick={run}><Play size={16} />{running ? tr("قيد التشغيل…", "Running…") : tr("تشغيل كل التجارب", "Run all experiments")}</button>} />

      {last && !running && (
        <div className="mb-4 flex flex-wrap gap-2 text-xs">
          <Badge tone={last.passed === last.total ? "ok" : "bad"}>{last.passed}/{last.total} {tr("ناجحة", "passed")}</Badge>
          <Badge><Timer size={10} />{last.duration_s}s</Badge>
          <Badge>n = {last.n}</Badge>
          <Badge>{fmtTime(last.ts, true)}</Badge>
          <Badge>{last.environment?.platform}</Badge>
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card title={tr("نتائج التجارب", "Experiment results")} bodyClass="p-0">
          {results.length ? (
            <table className="tbl">
              <thead><tr><th>ID</th><th>{tr("التجربة", "Experiment")}</th><th>{tr("النتيجة", "Result")}</th><th></th></tr></thead>
              <tbody>
                {results.map((r) => (
                  <tr key={r.id}>
                    <td className="font-mono font-bold text-cyan-300">{r.id}</td>
                    <td><div className="text-white">{lang === "ar" ? r.title_ar : r.title_en}</div><div className="text-[11px] text-slate-500" dir="ltr">{r.detail}</div></td>
                    <td className="max-w-[220px] font-mono text-[10px] text-slate-400" dir="ltr">{Object.entries(r.metrics).slice(0, 4).map(([k, v]) => <div key={k}>{k}: {fmtMetric(v)}</div>)}</td>
                    <td><Badge tone={r.passed ? "ok" : "bad"}>{r.passed ? "PASS" : "FAIL"}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="p-5"><Empty>{tr("لم تُشغَّل التجارب بعد", "Not run yet")}</Empty></div>}
        </Card>

        <Card title={tr("مؤشرات الأداء — جدول الفصل الثامن", "Performance metrics — chapter 8 table")} bodyClass="p-0">
          {last?.summary ? (
            <table className="tbl">
              <thead><tr><th>{tr("المؤشر", "Metric")}</th><th>{tr("القيمة", "Value")}</th><th>{tr("الوحدة", "Unit")}</th></tr></thead>
              <tbody>
                {METRICS.map((m) => (
                  <tr key={m.key}><td>{lang === "ar" ? m.ar : m.en}</td><td className="font-mono font-bold text-white tabular-nums">{fmtMetric(last.summary[m.key], m.pct)}</td><td className="text-xs text-slate-500">{m.pct ? "" : m.unit}</td></tr>
                ))}
              </tbody>
            </table>
          ) : <div className="p-5"><Empty>—</Empty></div>}
        </Card>
      </div>

      {(running || last?.lines?.length) && (
        <div className="mt-4"><Terminal title="aegis-experiments" live={running} lines={running ? data!.live.lines : last.lines} height="h-[360px]" /></div>
      )}
      <p className="mt-4 text-xs text-slate-500">{tr("ملاحظة: الأرقام داخل Docker على جهاز واحد؛ في شبكة حقيقية يُضاف زمن الشبكة. زمن تحويل HAProxy الفعلي ≈ inter × fall = 2 ثانية كحد أقصى.",
        "Note: numbers are measured inside Docker on one host; a real network adds RTT. Real HAProxy failover ≈ inter × fall = 2s worst case.")}</p>
    </div>
  );
}
