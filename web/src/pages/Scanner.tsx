import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Bug, CheckCircle2, ChevronDown, ChevronUp, Radar, ShieldCheck, Sparkles, Wand2 } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, fmtTime, post } from "../lib/api";
import { Badge, Card, Empty, Field, PageHeader, ScoreRing, SevBadge, StatusBadge, Terminal } from "../components/ui";

export type Finding = {
  id: number; org_id: number; scan_id: number; target_type: string; target_id: number; check: string; title: string; title_ar: string;
  severity: string; cvss: number; cwe: string; attack: string; attack_name: string; endpoint: string; param: string; evidence: string;
  fix: string; fix_ar: string; status: string; patch_id: number | null; created_at: number;
};
type Scan = {
  id: number; org_id: number; target_type: string; target_id: number; target_label: string; route: string; status: string;
  started_at: number; finished_at: number | null; score: number | null; probes: number; requested_by: string; summary: any;
  lines?: { t: number; kind: string; text: string }[]; findings?: Finding[];
};

export function FindingRow({ f, onFix, selectable, selected, onSelect }: { f: Finding; onFix?: (f: Finding) => void; selectable?: boolean; selected?: boolean; onSelect?: (v: boolean) => void }) {
  const { tr, lang } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr className="cursor-pointer" onClick={() => setOpen(!open)}>
        {selectable && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={selected} disabled={f.status !== "open"} onChange={(e) => onSelect?.(e.target.checked)} /></td>}
        <td><SevBadge sev={f.severity} /></td>
        <td className="font-medium text-white">{lang === "ar" ? f.title_ar : f.title}</td>
        <td className="font-mono text-xs" dir="ltr">{f.endpoint}{f.param && <span className="text-amber-300">?{f.param}</span>}</td>
        <td className="tabular-nums">{f.cvss.toFixed(1)}</td>
        <td><Badge tone="violet">{f.attack}</Badge></td>
        <td><StatusBadge status={f.status} /></td>
        <td>{open ? <ChevronUp size={14} /> : <ChevronDown size={14} />}</td>
      </tr>
      {open && (
        <tr className="bg-white/[0.015]">
          <td colSpan={selectable ? 8 : 7}>
            <div className="grid gap-3 py-2 text-xs md:grid-cols-3">
              <div><div className="label">{tr("الدليل", "Evidence")}</div><code className="block whitespace-pre-wrap rounded-lg bg-black/40 p-2 text-rose-200" dir="ltr">{f.evidence}</code></div>
              <div><div className="label">{tr("التصنيف", "Classification")}</div>
                <div className="space-y-1 text-slate-300"><div>{f.cwe}</div><div>MITRE {f.attack} — {f.attack_name}</div><div>CVSS {f.cvss}</div></div>
              </div>
              <div><div className="label">{tr("الإصلاح الجذري", "Permanent fix")}</div><p className="text-slate-300">{lang === "ar" ? f.fix_ar : f.fix}</p>
                {f.status === "open" && onFix && <button className="btn-primary mt-2 py-1 text-xs" onClick={() => onFix(f)}><Wand2 size={12} />{tr("ترقيع افتراضي الآن", "Virtual-patch now")}</button>}
                {f.patch_id && <div className="mt-2 text-emerald-300">{tr("محمي بالرقعة", "Shielded by patch")} #{f.patch_id}</div>}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export default function Scanner() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const nav = useNavigate();
  const { id } = useParams();
  const scans = usePoll<{ scans: Scan[] }>("/api/scans", 4000);
  const apps = usePoll<{ apps: any[] }>("/api/apps", 0);
  const assets = usePoll<{ assets: any[] }>("/api/assets", 0);
  const current = id ? Number(id) : scans.data?.scans[0]?.id;
  const [live, setLive] = useState(true);
  const scan = usePoll<Scan>(current ? `/api/scans/${current}` : null, live ? 700 : 0, [current]);
  const [target, setTarget] = useState("");
  const [route, setRoute] = useState("gateway");
  const [fixing, setFixing] = useState(false);
  const [fixResult, setFixResult] = useState<any>(null);
  const [sel, setSel] = useState<Set<number>>(new Set());

  const running = scan.data && (scan.data.status === "running" || scan.data.status === "queued");
  useEffect(() => { setLive(true); setFixResult(null); setSel(new Set()); }, [current]);
  useEffect(() => { if (scan.data && !running) { const t = setTimeout(() => setLive(false), 1500); return () => clearTimeout(t); } }, [running, scan.data]);

  const targets = useMemo(() => [
    ...(apps.data?.apps || []).map((a) => ({ v: `app:${a.id}`, l: `🌐 ${a.name} (${a.public_path})` })),
    ...(assets.data?.assets || []).map((a) => ({ v: `asset:${a.id}`, l: `🖥 ${a.name} — ${a.host}` })),
  ], [apps.data, assets.data]);

  async function start() {
    const t = target || targets[0]?.v;
    if (!t) return;
    const [tt, tid] = t.split(":");
    try {
      const r = await post<{ scan_id: number }>("/api/scans", { target_type: tt, target_id: Number(tid), route: tt === "asset" ? "direct" : route });
      nav(`/scanner/${r.scan_id}`);
      scans.reload();
    } catch (e: any) { toast(e.message, "err"); }
  }
  async function autofix(ids?: number[]) {
    setFixing(true);
    try {
      const r = await post("/api/findings/autofix", ids?.length ? { finding_ids: ids } : { scan_id: current });
      setFixResult(r);
      toast(tr(`تم ترقيع ${r.patched} ثغرة والتحقق من ${r.verified}`, `Patched ${r.patched}, verified ${r.verified}`));
      scan.reload(); scans.reload(); setSel(new Set());
    } catch (e: any) { toast(e.message, "err"); }
    finally { setFixing(false); }
  }

  const s = scan.data;
  const findings = s?.findings || [];
  const openCount = findings.filter((f) => f.status === "open").length;

  return (
    <div>
      <PageHeader icon={<Radar size={24} />} title={tr("ماسح الثغرات الذاتي + الإصلاح التلقائي", "Autonomous vulnerability scanner + auto-fix")}
        subtitle={tr("على طريقة Strix: يزحف للتطبيق، يجرّب حمولات SQLi / XSS / Traversal / Command Injection / Open Redirect، يفحص بيانات الدخول الافتراضية والملفات الحساسة والترويسات والمنافذ — ثم يرقّع كل ثغرة افتراضياً على البوابات ويعيد الفحص للتحقق.",
          "Strix-style: crawls the app, fires SQLi / XSS / traversal / command-injection / open-redirect payloads, checks default creds, sensitive files, headers and ports — then virtual-patches every finding on the gateways and re-scans to prove it.")} />

      {can(me, "analyst") && (
        <Card className="mb-4" bodyClass="grid items-end gap-3 md:grid-cols-[1fr_200px_auto]">
          <Field label={tr("الهدف", "Target")}>
            <select className="input" value={target} onChange={(e) => setTarget(e.target.value)}>
              {targets.map((t) => <option key={t.v} value={t.v}>{t.l}</option>)}
            </select>
          </Field>
          <Field label={tr("المسار", "Route")}>
            <select className="input" value={route} onChange={(e) => setRoute(e.target.value)} disabled={(target || targets[0]?.v || "").startsWith("asset")}>
              <option value="gateway">{tr("عبر البوابة (كما يراه المهاجم)", "through gateway (attacker view)")}</option>
              <option value="direct">{tr("مباشر للخادم الأصلي", "direct to upstream")}</option>
            </select>
          </Field>
          <button className="btn-primary h-10" onClick={start}><Radar size={16} />{tr("ابدأ الفحص", "Start scan")}</button>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <div className="space-y-4">
          {s ? (
            <>
              <Terminal lines={s.lines || []} live={!!running} title={`aegis-scan #${s.id} — ${s.target_label}`} />
              <Card title={<>{tr("الثغرات المكتشفة", "Findings")} <span className="text-slate-500">({findings.length})</span></>} icon={<Bug size={16} />} bodyClass="p-0"
                actions={can(me, "analyst") && openCount > 0 && (
                  <>
                    {sel.size > 0 && <button className="btn-ghost text-xs" disabled={fixing} onClick={() => autofix([...sel])}>{tr("ترقيع المحدد", "Patch selected")} ({sel.size})</button>}
                    <button className="btn-primary text-xs" disabled={fixing} onClick={() => autofix()}>
                      <Sparkles size={14} className={fixing ? "animate-spin" : ""} />{fixing ? tr("جارٍ الترقيع والتحقق…", "Patching & verifying…") : tr("إصلاح تلقائي للكل", "Auto-fix all")}
                    </button>
                  </>
                )}>
                {findings.length ? (
                  <div className="overflow-x-auto">
                    <table className="tbl">
                      <thead><tr>{can(me, "analyst") && <th></th>}<th>{tr("الخطورة", "Sev")}</th><th>{tr("الثغرة", "Issue")}</th><th>{tr("الموضع", "Location")}</th><th>CVSS</th><th>ATT&CK</th><th>{tr("الحالة", "Status")}</th><th></th></tr></thead>
                      <tbody>
                        {findings.map((f) => (
                          <FindingRow key={f.id} f={f} selectable={can(me, "analyst")} selected={sel.has(f.id)}
                            onSelect={(v) => setSel((x) => { const n = new Set(x); if (v) n.add(f.id); else n.delete(f.id); return n; })}
                            onFix={can(me, "analyst") ? (x) => autofix([x.id]) : undefined} />
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : <div className="p-5"><Empty>{running ? tr("الفحص جارٍ…", "Scanning…") : tr("لا ثغرات — الهدف نظيف", "No findings — target is clean")}</Empty></div>}
              </Card>
              {fixResult && (
                <Card title={tr("نتيجة الإصلاح التلقائي", "Auto-fix result")} icon={<ShieldCheck size={16} />}>
                  <div className="flex flex-wrap gap-6 text-sm">
                    <div><div className="text-3xl font-bold text-emerald-300">{fixResult.patched}</div><div className="text-slate-400">{tr("رقعة افتراضية", "virtual patches")}</div></div>
                    <div><div className="text-3xl font-bold text-cyan-300">{fixResult.verified}</div><div className="text-slate-400">{tr("تم التحقق بإعادة الفحص", "verified by re-scan")}</div></div>
                    <div><div className="text-3xl font-bold text-white">{fixResult.rescans?.map((r: any) => r.score).join(", ")}</div><div className="text-slate-400">{tr("الدرجة بعد الإصلاح", "score after fix")}</div></div>
                    {fixResult.still_open?.length > 0 && <div><div className="text-3xl font-bold text-rose-300">{fixResult.still_open.length}</div><div className="text-slate-400">{tr("ما زالت مفتوحة", "still open")}</div></div>}
                  </div>
                  <div className="mt-3 space-y-1 text-xs text-slate-400">
                    {fixResult.patches?.slice(0, 20).map((p: any) => <div key={p.finding_id}><CheckCircle2 size={12} className="me-1 inline text-emerald-400" />{p.check} <span className="font-mono" dir="ltr">{p.endpoint}{p.param ? `?${p.param}` : ""}</span> — {p.note}</div>)}
                  </div>
                  {fixResult.rescans?.[0] && <Link className="mt-3 inline-block text-xs text-cyan-300 hover:underline" to={`/scanner/${fixResult.rescans[0].scan_id}`}>{tr("عرض فحص التحقق", "Open verification scan")} #{fixResult.rescans[0].scan_id} →</Link>}
                </Card>
              )}
            </>
          ) : <Empty>{tr("لم يُجرَ أي فحص بعد — اختر هدفاً وابدأ.", "No scans yet — pick a target and start.")}</Empty>}
        </div>

        <div className="space-y-4">
          {s && (
            <Card bodyClass="flex flex-col items-center gap-2 py-6">
              <ScoreRing score={s.score} size={150} label={tr("درجة الأمان", "security score")} />
              <StatusBadge status={s.status} />
              <div className="text-center text-xs text-slate-400">{s.probes} {tr("مسبار", "probes")} · {s.route} · {tr("بواسطة", "by")} {s.requested_by}</div>
              {s.summary?.blocked > 0 && <Badge tone="cyan">{s.summary.blocked} {tr("حمولة حُجبت بالبوابة", "payloads blocked by gateway")}</Badge>}
              {s.summary?.verified > 0 && <Badge tone="ok">{s.summary.verified} {tr("رقعة مؤكَّدة", "patches verified")}</Badge>}
            </Card>
          )}
          <Card title={tr("سجل الفحوص", "Scan history")} bodyClass="p-0">
            <div className="max-h-[520px] divide-y divide-white/5 overflow-auto scrollbar-thin">
              {scans.data?.scans.map((x) => (
                <Link key={x.id} to={`/scanner/${x.id}`} className={`block px-4 py-3 text-xs hover:bg-white/[0.03] ${x.id === current ? "bg-cyan-400/5" : ""}`}>
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-slate-300">#{x.id}</span>
                    <span className={`font-bold tabular-nums ${x.score == null ? "text-slate-500" : x.score >= 80 ? "text-emerald-300" : x.score >= 50 ? "text-amber-200" : "text-rose-300"}`}>{x.score ?? "…"}</span>
                  </div>
                  <div className="mt-1 truncate text-slate-200">{x.target_label}</div>
                  <div className="mt-1 flex items-center gap-2 text-slate-500"><StatusBadge status={x.status} />{x.summary?.found ?? 0} {tr("ثغرة", "found")} · {ago(x.started_at)} · {fmtTime(x.started_at)}</div>
                </Link>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
