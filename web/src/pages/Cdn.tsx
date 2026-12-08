import { useState } from "react";
import { CloudLightning, FlaskConical, Gauge, KeyRound, Play, RotateCcw, Rocket, ShieldAlert, Zap } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { post } from "../lib/api";
import { Badge, Card, Dot, Empty, PageHeader, Tabs } from "../components/ui";

const TAMPER = ["", "body", "inject_script", "header", "strip_signature", "swap_path", "replay", "forged_key", "unknown_key", "none"];

export default function Cdn() {
  const { tr, lang } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<any>("/api/cdn", 3000);
  const presets = usePoll<{ presets: Record<string, any> }>("/api/cdn/presets", 0);
  const [tab, setTab] = useState("edges");
  const [probe, setProbe] = useState<any>(null);
  const [scen, setScen] = useState<any>(null);
  const [bench, setBench] = useState<any>(null);
  const [canary, setCanary] = useState<any>(null);
  const [busy, setBusy] = useState("");
  const lab = can(me, "superadmin") && me?.lab_mode;

  async function run<T>(key: string, fn: () => Promise<T>, set: (v: T) => void) {
    setBusy(key);
    try { set(await fn()); reload(); } catch (e: any) { toast(e.message, "err"); } finally { setBusy(""); }
  }
  const edge = (body: any) => run("edge", () => post("/api/cdn/edge", body), () => toast(tr("تم تطبيق العطل على الحافة", "Fault applied to edge"), "info"));

  return (
    <div>
      <PageHeader icon={<CloudLightning size={24} />} title={tr("CDN متعدد المزوّدين بثقة صفرية", "Zero-trust multi-CDN")}
        subtitle={tr("الأصل يوقّع كل استجابة (Ed25519 + RFC 9421/9530). البوابة تتحقق من التوقيع والملخّص والحداثة وتمنع إعادة الإرسال — وأي حافة تتلاعب يُقطع عنها الاتصال (Circuit breaker) وتتحول الحركة للحافة الأخرى. مراقب BFT يقارن الحواف.",
          "The origin signs every response (Ed25519 + RFC 9421/9530). The gateway verifies signature, digest and freshness and blocks replays — a tampering edge is tripped by a circuit breaker and traffic fails over. A BFT monitor cross-checks edges.")}
        actions={<button className="btn-primary" disabled={!!busy} onClick={() => run("probe", () => post("/api/cdn/probe"), setProbe)}><Zap size={16} />{tr("طلب تحقق", "Verified fetch")}</button>} />

      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "edges", label: tr("الحواف", "Edges") }, { id: "scenarios", label: tr("سيناريوهات الهجوم", "Attack scenarios") },
        { id: "bench", label: tr("قياس الأداء", "Benchmark") }, { id: "canary", label: tr("لقاح الإعدادات + Canary", "Config vaccine + canary") },
      ]} />

      {tab === "edges" && (
        <div className="grid gap-4 xl:grid-cols-2">
          {data?.edges?.map((e: any) => (
            <Card key={e.name} title={<span className="flex items-center gap-2"><Dot ok={e.breaker.state === "closed"} />{e.name}</span>}
              actions={<Badge tone={e.breaker.state === "closed" ? "ok" : e.breaker.state === "half_open" ? "warn" : "bad"}>{e.breaker.state}</Badge>}>
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="rounded-xl bg-white/[0.03] p-2"><div className="text-xl font-bold text-emerald-300">{e.breaker.totals.success}</div><div className="text-[10px] text-slate-500">{tr("نجاح", "success")}</div></div>
                <div className="rounded-xl bg-white/[0.03] p-2"><div className="text-xl font-bold text-amber-200">{e.breaker.totals.failure}</div><div className="text-[10px] text-slate-500">{tr("فشل", "failure")}</div></div>
                <div className="rounded-xl bg-white/[0.03] p-2"><div className="text-xl font-bold text-rose-300">{e.breaker.totals.security}</div><div className="text-[10px] text-slate-500">{tr("أمني", "security")}</div></div>
              </div>
              {e.breaker.last_reason && <div className="mt-2 text-xs text-rose-300">{tr("آخر سبب", "last reason")}: <span className="font-mono">{e.breaker.last_reason}</span></div>}
              {e.monitor_verdict && <div className="mt-1 text-xs text-slate-400">BFT: {JSON.stringify(e.monitor_verdict)}</div>}
              <div className="mt-1 font-mono text-[11px] text-slate-500" dir="ltr">{e.url}</div>
              {lab && (
                <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/5 pt-3">
                  <button className="btn-danger py-1 text-xs" onClick={() => edge({ edge: e.name, offline: true })}>{tr("إيقاف", "Offline")}</button>
                  <button className="btn-ghost py-1 text-xs" onClick={() => edge({ edge: e.name, latency_ms: 1500 })}>+1500ms</button>
                  <select className="input w-auto py-1 text-xs" defaultValue="" onChange={(ev) => ev.target.value && edge({ edge: e.name, tamper: ev.target.value })}>
                    {TAMPER.map((t) => <option key={t} value={t}>{t || tr("تلاعب…", "tamper…")}</option>)}
                  </select>
                  <button className="btn-ghost py-1 text-xs" onClick={() => run("rel", () => post(`/api/cdn/release/${e.name}`), () => {})}>{tr("إعادة الثقة", "Release")}</button>
                </div>
              )}
            </Card>
          ))}
          <Card title={tr("مخزن الثقة والحداثة", "Trust store & freshness")} icon={<KeyRound size={16} />}>
            {data?.trust_store?.map((k: any) => (
              <div key={k.kid} className="mb-2 flex items-center gap-2 text-xs"><Badge tone={k.status === "active" ? "ok" : "warn"}>{k.status}</Badge><span className="font-mono text-white">{k.kid}</span><span className="text-slate-500">{k.alg}</span><span className="truncate font-mono text-slate-600" dir="ltr">{k.public_key}</span></div>
            ))}
            <div className="mt-3 text-xs text-slate-400">{tr("حارس الاسترجاع (أحدث إصدار لكل مسار)", "Rollback guard (latest version per path)")}: <span className="font-mono" dir="ltr">{JSON.stringify(data?.rollback_guard)}</span></div>
            <div className="mt-1 text-xs text-slate-400">{tr("حجم سجل الشفافية", "Transparency log size")}: {data?.log?.size}</div>
            {lab && <button className="btn-ghost mt-3 text-xs" onClick={() => run("reset", () => post("/api/cdn/reset"), () => toast(tr("أعيدت الحواف لوضعها الطبيعي", "Edges reset")))}><RotateCcw size={14} />{tr("إعادة ضبط المختبر", "Reset lab")}</button>}
          </Card>
          {probe && (
            <Card title={tr("آخر طلب تحقق", "Last verified fetch")} icon={<ShieldAlert size={16} />}>
              <div className="flex flex-wrap gap-2 text-xs">
                <Badge tone={probe.ok ? "ok" : "bad"}>{probe.ok ? "VERIFIED" : "REJECTED"}</Badge>
                <Badge>{tr("الحافة", "edge")}: {probe.edge}</Badge><Badge>{probe.total_ms} ms</Badge><Badge>verify {probe.verify_ms} ms</Badge>
                {probe.failover && <Badge tone="warn">failover {probe.failover_ms} ms</Badge>}
              </div>
              <table className="tbl mt-3"><tbody>
                {probe.attempts?.map((a: any, i: number) => <tr key={i}><td className="font-mono">{a.edge}</td><td><Badge tone={a.outcome === "accepted" ? "ok" : "bad"}>{a.outcome}</Badge></td><td className="font-mono text-xs">{a.reason}</td><td className="tabular-nums">{a.ms} ms</td></tr>)}
              </tbody></table>
            </Card>
          )}
        </div>
      )}

      {tab === "scenarios" && (
        <Card title={tr("15 سيناريو هجوم على CDN", "15 CDN attack scenarios")} icon={<FlaskConical size={16} />}
          actions={lab && <button className="btn-primary text-xs" disabled={!!busy} onClick={() => run("scen", () => post("/api/cdn/scenarios"), setScen)}><Play size={14} />{busy === "scen" ? "…" : tr("تشغيل", "Run")}</button>} bodyClass="p-0">
          {scen ? (
            <>
              <div className="px-5 pt-4 text-sm"><Badge tone={scen.passed === scen.total ? "ok" : "bad"}>{scen.passed}/{scen.total} {tr("ناجح", "passed")}</Badge></div>
              <table className="tbl mt-2">
                <thead><tr><th>{tr("السيناريو", "Scenario")}</th><th>{tr("المتوقع", "Expected")}</th><th>{tr("الملاحظ", "Observed")}</th><th>ms</th><th></th></tr></thead>
                <tbody>
                  {scen.scenarios.map((x: any, i: number) => (
                    <tr key={i}>
                      <td>{lang === "ar" ? x.title_ar : x.title}</td>
                      <td className="font-mono text-xs">{x.expected.edge} {x.expected.reason || ""}</td>
                      <td className="font-mono text-xs">{x.observed.edge} {x.observed.reasons?.join(",")}</td>
                      <td className="tabular-nums">{x.observed.total_ms}</td>
                      <td><Badge tone={x.passed ? "ok" : "bad"}>{x.passed ? "PASS" : "FAIL"}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : <div className="p-5"><Empty>{tr("شغّل السيناريوهات لرؤية الحماية ضد التلاعب، المفاتيح المزورة، إعادة الإرسال والاسترجاع.", "Run the scenarios to see protection against tampering, forged keys, replay and rollback.")}</Empty></div>}
        </Card>
      )}

      {tab === "bench" && (
        <Card title={tr("قياس زمن التحقق والتحويل", "Verification & failover benchmark")} icon={<Gauge size={16} />}
          actions={lab && <button className="btn-primary text-xs" disabled={!!busy} onClick={() => run("bench", () => post("/api/cdn/benchmark?n=30"), setBench)}><Play size={14} />{busy === "bench" ? "…" : tr("تشغيل", "Run")}</button>} bodyClass="p-0">
          {bench ? (
            <table className="tbl">
              <thead><tr><th>{tr("السيناريو", "Scenario")}</th><th>n</th><th>{tr("التوفر", "Availability")}</th><th>median ms</th><th>p95 ms</th><th>verify ms</th><th>{tr("الكشف", "Detection")}</th><th>failover ms</th></tr></thead>
              <tbody>
                {Object.entries(bench.scenarios).map(([k, v]: any) => (
                  <tr key={k}>
                    <td className="font-mono text-xs">{k}</td><td>{v.requests}</td><td>{(v.availability * 100).toFixed(0)}%</td>
                    <td className="tabular-nums">{v.latency_ms?.median}</td><td className="tabular-nums">{v.latency_ms?.p95}</td><td className="tabular-nums">{v.verify_ms?.median}</td>
                    <td>{v.detected ?? v.false_positives ?? "—"}</td><td className="tabular-nums">{v.failover_ms?.median ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="p-5"><Empty>{tr("شغّل القياس لاستخراج أرقام الفصل الثامن.", "Run the benchmark to produce the chapter-8 numbers.")}</Empty></div>}
        </Card>
      )}

      {tab === "canary" && (
        <Card title={tr("لقاح الإعدادات (Config Vaccine) + نشر Canary", "Config vaccine + canary rollout")} icon={<Rocket size={16} />}>
          <p className="mb-4 text-sm text-slate-400">{tr("قبل نشر أي إعداد للحواف: تحقق من المخطط والحجم والترويسات المحمية، ثم نشر تجريبي على حافة واحدة مع مراقبة — وإن فشل يُلغى تلقائياً.",
            "Before any config reaches the edges: schema, size and protected-header checks, then a canary on one edge with monitoring — auto-rolled-back on failure.")}</p>
          <div className="flex flex-wrap gap-2">
            {Object.keys(presets.data?.presets || {}).map((p) => (
              <button key={p} disabled={!lab || !!busy} className="btn-ghost text-xs" onClick={() => run("canary", () => post("/api/cdn/canary", { preset: p }), setCanary)}>{p}</button>
            ))}
          </div>
          {canary && <pre className="mt-4 max-h-96 overflow-auto rounded-xl bg-black/50 p-4 font-mono text-xs text-slate-300 scrollbar-thin" dir="ltr">{JSON.stringify(canary, null, 2)}</pre>}
        </Card>
      )}
    </div>
  );
}
