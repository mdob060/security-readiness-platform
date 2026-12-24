import { ShieldCheck, CheckCircle2, AlertTriangle, XCircle } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { Card, PageHeader, Stat, ScoreRing, Badge, Empty } from "../components/ui";

type Control = { id: string; title: string; nist: string; owasp: string; status: string; evidence: string };
type Func = { id: string; name: string; score: number; passed: number; total: number; controls: Control[] };
type Report = {
  overall_score: number;
  functions: Func[];
  summary: { pass: number; partial: number; fail: number; controls: number };
  frameworks: string[];
};

const STATUS_TONE: Record<string, string> = { pass: "ok", partial: "warn", fail: "bad" };
const STATUS_ICON: Record<string, typeof CheckCircle2> = { pass: CheckCircle2, partial: AlertTriangle, fail: XCircle };

const FUNC_AR: Record<string, string> = {
  GOVERN: "الحوكمة", IDENTIFY: "التعريف", PROTECT: "الحماية",
  DETECT: "الكشف", RESPOND: "الاستجابة", RECOVER: "التعافي",
};
const STATUS_AR: Record<string, string> = { pass: "مُحقّق", partial: "جزئي", fail: "غير مُفعّل" };

function barColor(score: number) {
  if (score >= 85) return "bg-emerald-400";
  if (score >= 60) return "bg-amber-400";
  return "bg-rose-400";
}

export default function Compliance() {
  const { tr } = useI18n();
  const { data, error } = usePoll<Report>("/api/compliance", 15000);

  return (
    <div className="space-y-6">
      <PageHeader
        icon={<ShieldCheck />}
        title={tr("الامتثال والجاهزية", "Compliance & Readiness")}
        subtitle={tr(
          "ربط حالة المنصة الحيّة بضوابط NIST CSF 2.0 و OWASP",
          "Live platform state mapped to NIST CSF 2.0 and OWASP controls",
        )}
      />

      {error && <Empty>{tr("تعذّر تحميل تقرير الامتثال", "Could not load the compliance report")}</Empty>}
      {!data && !error && <Empty>{tr("جارٍ التقييم…", "Evaluating…")}</Empty>}

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
            <Card className="lg:col-span-1" bodyClass="flex flex-col items-center justify-center gap-2 py-6">
              <ScoreRing score={data.overall_score} label={tr("الدرجة الكلية", "Overall")} />
              <div className="flex flex-wrap justify-center gap-1">
                {data.frameworks.map((f) => <Badge key={f} tone="cyan">{f}</Badge>)}
              </div>
            </Card>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 lg:col-span-3">
              <Stat tone="emerald" icon={<CheckCircle2 />} label={tr("مُحقّقة", "Implemented")} value={data.summary.pass}
                sub={tr("من الضوابط", "controls")} />
              <Stat tone="amber" icon={<AlertTriangle />} label={tr("جزئية", "Partial")} value={data.summary.partial}
                sub={tr("بحاجة إنفاذ", "needs enforcement")} />
              <Stat tone="rose" icon={<XCircle />} label={tr("فجوات", "Gaps")} value={data.summary.fail}
                sub={tr("إجراء مطلوب", "action required")} />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            {data.functions.map((f) => (
              <Card key={f.id} title={`${FUNC_AR[f.id] ? tr(FUNC_AR[f.id], f.name) : f.name}`}
                actions={<Badge tone={f.score >= 85 ? "ok" : f.score >= 60 ? "warn" : "bad"}>{f.score}%</Badge>}>
                <div className="mb-3 h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                  <div className={`h-full ${barColor(f.score)}`} style={{ width: `${f.score}%` }} />
                </div>
                <div className="space-y-2">
                  {f.controls.map((c) => {
                    const Icon = STATUS_ICON[c.status] || AlertTriangle;
                    return (
                      <div key={c.id} className="rounded-lg border border-white/10 bg-white/[0.02] p-3">
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <Icon className={`h-4 w-4 ${c.status === "pass" ? "text-emerald-400" : c.status === "partial" ? "text-amber-400" : "text-rose-400"}`} />
                            <span className="text-sm font-medium text-white/90">{c.title}</span>
                          </div>
                          <Badge tone={STATUS_TONE[c.status]}>{tr(STATUS_AR[c.status], c.status)}</Badge>
                        </div>
                        <p className="mt-1.5 text-xs text-white/60">{c.evidence}</p>
                        <div className="mt-2 flex flex-wrap gap-1">
                          <Badge tone="violet" className="font-mono">{c.nist}</Badge>
                          <Badge tone="info">{c.owasp}</Badge>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </Card>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
