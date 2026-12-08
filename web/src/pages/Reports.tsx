import { FileText, Printer } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { fmtTime } from "../lib/api";
import { Badge, Empty, PageHeader, SevBadge, StatusBadge } from "../components/ui";
import { METRICS, fmtMetric } from "./Experiments";

export default function Reports() {
  const { tr, lang } = useI18n();
  const { data } = usePoll<any>("/api/report", 0);
  if (!data) return <Empty>…</Empty>;
  const b = data.branding || {};
  const k = data.overview?.kpis || {};
  const ex = data.experiments;

  const H = ({ children }: { children: any }) => <h2 className="mb-3 mt-8 border-b border-cyan-400/20 pb-2 text-lg font-bold text-cyan-200 print:text-black">{children}</h2>;

  return (
    <div>
      <div className="no-print">
        <PageHeader icon={<FileText size={24} />} title={tr("التقرير التنفيذي", "Executive report")}
          subtitle={tr("تقرير قابل للطباعة أو الحفظ PDF يجمع الوضع الأمني، الثغرات، الحوادث، نتائج التجارب ورأس سجل الشفافية الموقّع.", "Printable / save-as-PDF report with posture, findings, incidents, experiment results and the signed log head.")}
          actions={<button className="btn-primary" onClick={() => window.print()}><Printer size={16} />{tr("طباعة / PDF", "Print / PDF")}</button>} />
      </div>
      <article className="glass mx-auto max-w-5xl p-10 print:max-w-none print:border-0 print:bg-white print:p-0 print:text-black print:shadow-none">
        <header className="text-center">
          <div className="text-xs uppercase tracking-[0.4em] text-slate-400">{lang === "ar" ? b.university_ar : b.university_en}</div>
          <h1 className="mt-3 text-2xl font-bold text-white print:text-black">{lang === "ar" ? b.project_title_ar : b.project_title_en}</h1>
          <div className="mt-2 text-sm text-slate-400">{lang === "ar" ? b.student_name_ar : b.student_name_en}{b.student_id && ` · ${b.student_id}`} · {lang === "ar" ? b.supervisor_ar : b.supervisor_en} · {b.year}</div>
          <div className="mt-2 text-xs text-slate-500">{tr("أُنشئ", "Generated")} {fmtTime(data.generated_at, true)} · {data.generated_by} · {data.node} · {tr("النطاق", "scope")}: {data.scope.join("، ")}</div>
        </header>

        <H>{tr("1. الملخص التنفيذي", "1. Executive summary")}</H>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          {[[tr("مؤشر الجاهزية", "Posture score"), `${k.posture_score}/100`], [tr("طلبات 24س", "Requests 24h"), k.requests_24h], [tr("هجمات محجوبة", "Blocked"), k.blocked_24h],
            [tr("ثغرات مفتوحة", "Open findings"), k.open_findings], [tr("محمية افتراضياً", "Shielded"), k.shielded_findings], [tr("حوادث مفتوحة", "Open incidents"), k.open_incidents],
            [tr("البوابات", "Gateways"), `${k.gateways_healthy}/${k.gateways_total}`], [tr("المؤسسات/الشبكات/الأصول", "Orgs/Nets/Assets"), `${k.organizations}/${k.networks}/${k.assets}`]].map(([l, v]) => (
            <div key={l as string} className="rounded-xl border border-white/10 p-3 print:border-slate-300"><div className="text-[11px] text-slate-400">{l}</div><div className="text-xl font-bold text-white print:text-black">{v}</div></div>
          ))}
        </div>

        <H>{tr("2. الثغرات", "2. Findings")} ({data.findings.length})</H>
        <table className="tbl text-xs">
          <thead><tr><th>{tr("الخطورة", "Sev")}</th><th>{tr("الثغرة", "Issue")}</th><th>{tr("الموضع", "Location")}</th><th>CVSS</th><th>CWE</th><th>ATT&CK</th><th>{tr("الحالة", "Status")}</th></tr></thead>
          <tbody>{data.findings.slice(0, 60).map((f: any) => (
            <tr key={f.id}><td><SevBadge sev={f.severity} /></td><td>{lang === "ar" ? f.title_ar : f.title}</td><td className="font-mono" dir="ltr">{f.endpoint}{f.param && `?${f.param}`}</td><td>{f.cvss}</td><td>{f.cwe}</td><td>{f.attack}</td><td><StatusBadge status={f.status} /></td></tr>
          ))}</tbody>
        </table>

        <H>{tr("3. الحوادث", "3. Incidents")} ({data.incidents.length})</H>
        {data.incidents.length ? (
          <table className="tbl text-xs"><tbody>{data.incidents.map((i: any) => (
            <tr key={i.id}><td>#{i.id}</td><td>{i.title}</td><td><SevBadge sev={i.severity} /></td><td><StatusBadge status={i.status} /></td><td>{i.attack}</td><td>{fmtTime(i.opened_at, true)}</td><td>{i.steps} {tr("خطوة", "steps")}</td></tr>
          ))}</tbody></table>
        ) : <p className="text-sm text-slate-400">{tr("لا حوادث.", "None.")}</p>}

        <H>{tr("4. الفحوص", "4. Scans")}</H>
        <table className="tbl text-xs"><tbody>{data.scans.map((s: any) => (
          <tr key={s.id}><td>#{s.id}</td><td>{s.target_label}</td><td>{s.route}</td><td>{s.summary?.found ?? 0} {tr("ثغرة", "found")}</td><td className="font-bold">{s.score ?? "—"}/100</td><td>{fmtTime(s.started_at, true)}</td></tr>
        ))}</tbody></table>

        <H>{tr("5. نتائج التجارب ومؤشرات الأداء", "5. Experiments & performance metrics")}</H>
        {ex ? (
          <>
            <div className="mb-3 flex gap-2"><Badge tone={ex.passed === ex.total ? "ok" : "bad"}>{ex.passed}/{ex.total}</Badge><Badge>n={ex.n}</Badge><Badge>{fmtTime(ex.ts, true)}</Badge></div>
            <div className="grid gap-4 md:grid-cols-2">
              <table className="tbl text-xs"><tbody>{ex.results.map((r: any) => <tr key={r.id}><td className="font-mono">{r.id}</td><td>{lang === "ar" ? r.title_ar : r.title_en}</td><td>{r.passed ? "✔" : "✘"}</td></tr>)}</tbody></table>
              <table className="tbl text-xs"><tbody>{METRICS.map((m) => <tr key={m.key}><td>{lang === "ar" ? m.ar : m.en}</td><td className="font-mono font-bold">{fmtMetric(ex.summary[m.key], m.pct)} {m.pct ? "" : m.unit}</td></tr>)}</tbody></table>
            </div>
          </>
        ) : <p className="text-sm text-slate-400">{tr("لم تُشغَّل التجارب بعد.", "Experiments not run yet.")}</p>}

        <H>{tr("6. إجراءات وكيل SOC", "6. SOC agent actions")}</H>
        <table className="tbl text-xs"><tbody>{data.agent_actions.slice(0, 20).map((a: any, i: number) => (
          <tr key={i}><td>{fmtTime(a.ts, true)}</td><td className="font-mono">{a.tool}</td><td>{a.risk}</td><td>{a.status}</td><td>{a.actor}</td></tr>
        ))}</tbody></table>

        <H>{tr("7. رأس سجل الشفافية الموقّع", "7. Signed transparency-log head")}</H>
        <pre className="overflow-auto rounded-xl bg-black/40 p-3 font-mono text-[10px] text-emerald-200 print:bg-slate-100 print:text-black" dir="ltr">{JSON.stringify(data.sth, null, 2)}</pre>
      </article>
    </div>
  );
}
