import { useState } from "react";
import { ExternalLink, Globe, Plus, Radar, ShieldCheck, Trash2 } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { del, patch, post } from "../lib/api";
import { Badge, Card, Empty, Field, Modal, PageHeader } from "../components/ui";

type App = { id: number; org_id: number; slug: string; name: string; upstream: string; waf_mode: string; harden_headers: boolean; rate_limit: number; enabled: boolean; public_path: string; open_findings: number };

export default function Apps() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<{ apps: App[] }>("/api/apps", 8000);
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ slug: "", name: "", upstream: "http://", waf_mode: "inherit", rate_limit: 120, org_id: me?.scope_org ?? me?.home_org ?? me?.orgs[0]?.id });
  const orgName = (id: number) => me?.orgs.find((o) => o.id === id)?.name || `#${id}`;

  async function upd(a: App, body: Partial<App>) {
    try { await patch(`/api/apps/${a.id}`, body); reload(); } catch (e: any) { toast(e.message, "err"); }
  }
  async function scan(a: App) {
    try {
      const r = await post<{ scan_id: number }>("/api/scans", { target_type: "app", target_id: a.id, route: "gateway" });
      location.href = `/scanner/${r.scan_id}`;
    } catch (e: any) { toast(e.message, "err"); }
  }
  async function create() {
    try { await post("/api/apps", f); setOpen(false); reload(); toast(tr("أصبح التطبيق محمياً", "App is now protected")); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<ShieldCheck size={24} />} title={tr("التطبيقات المحمية", "Protected applications")}
        subtitle={tr("كل تطبيق ويب للمؤسسة يُنشر خلف البوابات عبر المسار /p/<org>/<app>/ — مع جدار حماية، ترقيع افتراضي، تحديد معدل، وتقوية ترويسات الأمان.",
          "Every web app of a tenant is published behind the gateways at /p/<org>/<app>/ — with WAF, virtual patching, rate limiting and security-header hardening.")}
        actions={can(me, "org_admin") && <button className="btn-primary" onClick={() => setOpen(true)}><Plus size={16} />{tr("حماية تطبيق", "Protect an app")}</button>} />

      <Card bodyClass="p-0">
        <div className="overflow-x-auto">
          <table className="tbl">
            <thead><tr>
              <th>{tr("التطبيق", "App")}</th><th>{tr("المؤسسة", "Org")}</th><th>{tr("المسار العام", "Public path")}</th><th>{tr("الخادم الأصلي", "Upstream")}</th>
              <th>WAF</th><th>{tr("ترويسات", "Headers")}</th><th>{tr("حد/دقيقة", "rate/min")}</th><th>{tr("ثغرات", "vulns")}</th><th></th>
            </tr></thead>
            <tbody>
              {data?.apps.map((a) => (
                <tr key={a.id}>
                  <td><div className="font-medium text-white">{a.name}</div><div className="font-mono text-[11px] text-slate-500">{a.slug}</div></td>
                  <td className="text-xs">{orgName(a.org_id)}</td>
                  <td><a href={a.public_path} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-xs text-cyan-300 hover:underline" dir="ltr">{a.public_path}<ExternalLink size={11} /></a></td>
                  <td className="font-mono text-xs text-slate-400" dir="ltr">{a.upstream}</td>
                  <td>
                    {can(me, "analyst") ? (
                      <select className="input w-auto py-1 text-xs" value={a.waf_mode} onChange={(e) => upd(a, { waf_mode: e.target.value })}>
                        <option value="inherit">{tr("وراثة", "inherit")}</option><option value="block">{tr("حجب", "block")}</option><option value="monitor">{tr("مراقبة", "monitor")}</option>
                      </select>
                    ) : <Badge>{a.waf_mode}</Badge>}
                  </td>
                  <td>
                    <button disabled={!can(me, "analyst")} onClick={() => upd(a, { harden_headers: !a.harden_headers })}>
                      <Badge tone={a.harden_headers ? "ok" : "warn"}>{a.harden_headers ? tr("مقوّاة", "hardened") : tr("أصلية", "origin")}</Badge>
                    </button>
                  </td>
                  <td className="tabular-nums">{a.rate_limit || "∞"}</td>
                  <td>{a.open_findings ? <Badge tone="bad">{a.open_findings}</Badge> : <Badge tone="ok">0</Badge>}</td>
                  <td className="whitespace-nowrap">
                    {can(me, "analyst") && <button className="btn-ghost py-1 text-xs" onClick={() => scan(a)}><Radar size={13} />{tr("فحص", "Scan")}</button>}
                    {can(me, "org_admin") && <button className="ms-2 text-slate-500 hover:text-rose-400" onClick={async () => { if (confirm("?")) { await del(`/api/apps/${a.id}`); reload(); } }}><Trash2 size={14} /></button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data && !data.apps.length && <div className="p-5"><Empty>{tr("لا توجد تطبيقات", "No apps")}</Empty></div>}
      </Card>

      <Card className="mt-4" title={tr("كيف تعمل الحماية", "How protection works")} icon={<Globe size={16} />}>
        <ol className="grid gap-3 text-sm text-slate-300 md:grid-cols-4">
          {[
            tr("المستخدم يطلب /p/bank/portal/ عبر HAProxy", "User requests /p/bank/portal/ via HAProxy"),
            tr("البوابة النشطة تفحص الطلب: توقيعات CRS + ترقيع افتراضي + حظر IP + حد المعدل", "Active gateway inspects: CRS signatures + virtual patches + IP blocks + rate limit"),
            tr("الطلب السليم يُمرَّر للخادم الأصلي؛ الضار يُحجب برمز 403 ويُسجَّل كحدث ATT&CK", "Clean requests are forwarded; malicious ones get 403 and an ATT&CK-mapped event"),
            tr("الاستجابة تُقوّى (CSP, HSTS, Secure cookies) وتُكتب في سجل الشفافية", "Responses are hardened (CSP, HSTS, Secure cookies) and logged in the transparency log"),
          ].map((s, i) => (
            <li key={i} className="rounded-xl border border-white/5 bg-white/[0.02] p-3"><span className="me-2 font-mono text-cyan-300">0{i + 1}</span>{s}</li>
          ))}
        </ol>
      </Card>

      <Modal open={open} onClose={() => setOpen(false)} title={tr("حماية تطبيق جديد", "Protect a new app")}>
        <div className="grid gap-3">
          {can(me, "superadmin") && (
            <Field label={tr("المؤسسة", "Organization")}>
              <select className="input" value={f.org_id} onChange={(e) => setF({ ...f, org_id: Number(e.target.value) })}>
                {me?.orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select>
            </Field>
          )}
          <Field label={tr("الاسم", "Name")}><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Slug"><input className="input font-mono" dir="ltr" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value.toLowerCase() })} /></Field>
          <Field label={tr("عنوان الخادم الأصلي", "Upstream URL")}><input className="input font-mono" dir="ltr" value={f.upstream} onChange={(e) => setF({ ...f, upstream: e.target.value })} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="WAF">
              <select className="input" value={f.waf_mode} onChange={(e) => setF({ ...f, waf_mode: e.target.value })}>
                <option value="inherit">inherit</option><option value="block">block</option><option value="monitor">monitor</option>
              </select>
            </Field>
            <Field label={tr("حد الطلبات/دقيقة", "Rate limit/min")}><input type="number" className="input" value={f.rate_limit} onChange={(e) => setF({ ...f, rate_limit: Number(e.target.value) })} /></Field>
          </div>
          <button className="btn-primary mt-2" onClick={create}>{tr("حماية", "Protect")}</button>
        </div>
      </Modal>
    </div>
  );
}
