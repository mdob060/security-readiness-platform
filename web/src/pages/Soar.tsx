import { useState, type ReactNode } from "react";
import { Workflow, Zap, ShieldCheck, Clock, Ban, Server, Activity } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, patch } from "../lib/api";
import { Badge, Card, Empty, PageHeader, Stat } from "../components/ui";

type Playbook = {
  id: string; name_en: string; name_ar: string; trigger_en: string; trigger_ar: string;
  action_en: string; action_ar: string; severity: string; enabled: boolean;
  threshold: number; threshold_label: string; window_s: number; minutes: number; tunable: boolean;
};
type Run = { id: number; ts: number; tool: string; args: Record<string, unknown>; status: string; risk: string; reason: string; org_id: number | null };
type State = { playbooks: Playbook[]; runs: Run[] };

const TOOL_ICON: Record<string, ReactNode> = {
  block_ip: <Ban size={14} className="text-rose-300" />,
  isolate_edge: <Server size={14} className="text-amber-300" />,
};

export default function Soar() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<State>("/api/soar", 7000);
  const [busy, setBusy] = useState<string>("");
  const editable = can(me, "superadmin");

  const toggle = async (p: Playbook) => {
    if (!editable) return;
    setBusy(p.id);
    try {
      await patch(`/api/soar/${p.id}`, { enabled: !p.enabled });
      toast?.(tr(p.enabled ? "أُوقف الدليل" : "فُعِّل الدليل", p.enabled ? "Playbook disabled" : "Playbook enabled"), "ok");
      reload?.();
    } catch {
      toast?.(tr("تعذّر التحديث", "Update failed"), "err");
    } finally {
      setBusy("");
    }
  };

  const pbs = data?.playbooks || [];
  const active = pbs.filter((p) => p.enabled).length;
  const runs = data?.runs || [];

  return (
    <div>
      <PageHeader
        icon={<Workflow size={24} />}
        title={tr("الاستجابة الآلية SOAR", "SOAR Automated Response")}
        subtitle={tr(
          "أدلّة استجابة قابلة للضبط: شرط تحفيز + إجراء احتواء تلقائي ينفّذه الوكيل الذكي على مستوى المنصة. فعّل/أوقف كل دليل وراقب تنفيذه الحيّ.",
          "Configurable response playbooks: a trigger condition and an automatic containment action the SOC agent runs platform-wide. Toggle each one and watch it fire.",
        )}
        actions={<Badge tone="cyan"><Zap size={13} /> {tr(`${active} نشط`, `${active} active`)}</Badge>}
      />

      <div className="grid gap-4 sm:grid-cols-3">
        <Stat label={tr("أدلّة الاستجابة", "Playbooks")} value={String(pbs.length)} icon={<Workflow size={18} />} tone="violet" />
        <Stat label={tr("نشطة", "Active")} value={String(active)} icon={<ShieldCheck size={18} />} tone="emerald" />
        <Stat label={tr("تنفيذات تلقائية", "Automated runs")} value={String(runs.length)} icon={<Activity size={18} />} tone="cyan" />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title={tr("أدلّة الاستجابة", "Response playbooks")} icon={<Workflow size={16} />}>
          <div className="space-y-3">
            {pbs.map((p) => (
              <div key={p.id} className="rounded-xl border border-white/10 bg-white/[0.02] p-3">
                <div className="flex items-start gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-100">{tr(p.name_ar, p.name_en)}</span>
                      <Badge tone={p.severity}>{p.severity}</Badge>
                    </div>
                    <p className="mt-1 text-[12px] leading-relaxed text-slate-400">
                      <span className="text-slate-500">{tr("إذا: ", "if: ")}</span>{tr(p.trigger_ar, p.trigger_en)}
                    </p>
                    <p className="text-[12px] leading-relaxed text-cyan-200/80">
                      <span className="text-slate-500">{tr("عندئذٍ: ", "then: ")}</span>{tr(p.action_ar, p.action_en)}
                    </p>
                    <div className="mt-1.5 flex flex-wrap gap-2 text-[11px] text-slate-500">
                      {p.threshold_label && (
                        <span className="rounded-md bg-white/5 px-1.5 py-0.5">{tr("العتبة", "threshold")}: <b className="text-slate-300">{p.threshold}</b> {p.threshold_label}</span>
                      )}
                      {p.minutes > 0 && (
                        <span className="rounded-md bg-white/5 px-1.5 py-0.5"><Clock size={10} className="inline" /> {p.minutes}m</span>
                      )}
                    </div>
                  </div>
                  <button
                    onClick={() => toggle(p)}
                    disabled={!editable || busy === p.id}
                    title={editable ? "" : tr("للمشرف الأعلى فقط", "superadmin only")}
                    className={`relative h-6 w-11 shrink-0 rounded-full transition-colors ${p.enabled ? "bg-emerald-500/70" : "bg-slate-600/60"} ${editable ? "cursor-pointer" : "cursor-not-allowed opacity-60"}`}
                  >
                    <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition-all ${p.enabled ? "start-[22px]" : "start-0.5"}`} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card title={tr("التنفيذات التلقائية الأخيرة", "Recent automated actions")} icon={<Zap size={16} />}>
          {runs.length === 0 ? (
            <Empty>{tr("لم ينفّذ الوكيل أي إجراء بعد.", "The agent has taken no automated action yet.")}</Empty>
          ) : (
            <div className="space-y-2">
              {runs.map((r) => (
                <div key={r.id} className="flex items-start gap-2 rounded-lg border border-white/5 bg-white/[0.02] p-2.5">
                  <span className="mt-0.5">{TOOL_ICON[r.tool] || <Zap size={14} className="text-cyan-300" />}</span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[12px] text-slate-200">{r.tool}</span>
                      {typeof r.args?.ip === "string" && <span className="font-mono text-[11px] text-rose-200">{r.args.ip as string}</span>}
                      <Badge tone={r.status === "done" ? "ok" : r.status === "pending" ? "warn" : "info"}>{r.status}</Badge>
                      <span className="ms-auto text-[11px] text-slate-500">{ago(r.ts)}</span>
                    </div>
                    {r.reason && <p className="mt-0.5 text-[11px] text-slate-500">{r.reason}</p>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {!editable && (
        <p className="mt-3 text-[12px] text-slate-500">
          {tr("ملاحظة: تفعيل/إيقاف الأدلّة متاح للمشرف الأعلى فقط.", "Note: toggling playbooks is restricted to the platform superadmin.")}
        </p>
      )}
    </div>
  );
}
