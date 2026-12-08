import { useState } from "react";
import { Building2, Plus, Trash2 } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { del, patch, post, setScope } from "../lib/api";
import { Badge, Card, Empty, Field, Modal, PageHeader } from "../components/ui";

type Org = { id: number; slug: string; name: string; sector: string; country: string; tier: string; waf_mode: string; color: string; stats: Record<string, number> };

export default function Orgs() {
  const { tr } = useI18n();
  const { me, reload: reloadMe } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<{ orgs: Org[] }>("/api/orgs", 10000);
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ slug: "", name: "", sector: "enterprise", country: "", color: "#22d3ee", waf_mode: "block" });
  const superadmin = can(me, "superadmin");

  async function create() {
    try {
      await post("/api/orgs", f);
      toast(tr("أُنشئت المؤسسة", "Organization created"));
      setOpen(false);
      reload();
      reloadMe();
    } catch (e: any) { toast(e.message, "err"); }
  }
  async function setMode(o: Org, waf_mode: string) {
    try { await patch(`/api/orgs/${o.id}`, { waf_mode }); reload(); toast(tr("تم التحديث", "Updated")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function remove(o: Org) {
    if (!confirm(tr(`حذف ${o.name} وكل بياناتها؟`, `Delete ${o.name} and all its data?`))) return;
    try { await del(`/api/orgs/${o.id}`); reload(); reloadMe(); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<Building2 size={24} />} title={tr("المؤسسات (المستأجرون)", "Organizations (tenants)")}
        subtitle={tr("كل مؤسسة معزولة تماماً: شبكاتها، أصولها، تطبيقاتها، مستخدموها، وسياسة جدار الحماية الخاصة بها.",
          "Every organization is fully isolated: its own networks, assets, apps, users and WAF policy.")}
        actions={superadmin && <button className="btn-primary" onClick={() => setOpen(true)}><Plus size={16} />{tr("مؤسسة جديدة", "New organization")}</button>} />

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {data?.orgs.map((o) => (
          <Card key={o.id} className="group">
            <div className="pointer-events-none absolute -top-16 end-0 h-40 w-40 rounded-full blur-3xl opacity-30" style={{ background: o.color }} />
            <div className="flex items-start justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className="h-3 w-3 rounded-full" style={{ background: o.color, boxShadow: `0 0 12px ${o.color}` }} />
                  <h3 className="text-lg font-semibold text-white">{o.name}</h3>
                </div>
                <div className="mt-1 font-mono text-xs text-slate-500">{o.slug} · {o.sector} · {o.tier}</div>
              </div>
              <Badge tone={o.waf_mode === "block" ? "ok" : "warn"}>WAF {o.waf_mode === "block" ? tr("حجب", "block") : tr("مراقبة", "monitor")}</Badge>
            </div>
            <div className="mt-5 grid grid-cols-5 gap-2 text-center">
              {[["networks", tr("شبكات", "nets")], ["assets", tr("أصول", "assets")], ["apps", tr("تطبيقات", "apps")], ["users", tr("مستخدمون", "users")], ["open_findings", tr("ثغرات", "vulns")]].map(([k, l]) => (
                <div key={k} className="rounded-xl border border-white/5 bg-white/[0.02] py-2">
                  <div className={`text-xl font-bold tabular-nums ${k === "open_findings" && o.stats[k] ? "text-rose-300" : "text-white"}`}>{o.stats?.[k] ?? 0}</div>
                  <div className="text-[10px] text-slate-500">{l}</div>
                </div>
              ))}
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-2">
              {superadmin && <button className="btn-ghost text-xs" onClick={() => { setScope(String(o.id)); toast(tr(`النطاق الآن: ${o.name}`, `Scope: ${o.name}`), "info"); }}>{tr("العمل ضمن هذه المؤسسة", "Work in this tenant")}</button>}
              {can(me, "org_admin") && (
                <select className="input w-auto py-1 text-xs" value={o.waf_mode} onChange={(e) => setMode(o, e.target.value)}>
                  <option value="block">{tr("حجب الهجمات", "Block attacks")}</option>
                  <option value="monitor">{tr("مراقبة فقط", "Monitor only")}</option>
                </select>
              )}
              {superadmin && <button className="ms-auto text-slate-500 hover:text-rose-400" onClick={() => remove(o)} title="delete"><Trash2 size={16} /></button>}
            </div>
          </Card>
        ))}
      </div>
      {data && !data.orgs.length && <Empty>{tr("لا توجد مؤسسات", "No organizations")}</Empty>}

      <Modal open={open} onClose={() => setOpen(false)} title={tr("مؤسسة جديدة", "New organization")}>
        <div className="grid gap-3">
          <Field label={tr("الاسم", "Name")}><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label={tr("المعرّف (slug)", "Slug")}><input className="input font-mono" dir="ltr" value={f.slug} placeholder="acme-corp" onChange={(e) => setF({ ...f, slug: e.target.value.toLowerCase() })} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label={tr("القطاع", "Sector")}>
              <select className="input" value={f.sector} onChange={(e) => setF({ ...f, sector: e.target.value })}>
                {["enterprise", "finance", "healthcare", "government", "education", "energy", "telecom", "retail"].map((s) => <option key={s}>{s}</option>)}
              </select>
            </Field>
            <Field label={tr("اللون", "Color")}><input type="color" className="input h-10 p-1" value={f.color} onChange={(e) => setF({ ...f, color: e.target.value })} /></Field>
          </div>
          <Field label={tr("الدولة", "Country")}><input className="input" value={f.country} onChange={(e) => setF({ ...f, country: e.target.value })} /></Field>
          <Field label={tr("وضع جدار الحماية", "WAF mode")}>
            <select className="input" value={f.waf_mode} onChange={(e) => setF({ ...f, waf_mode: e.target.value })}>
              <option value="block">{tr("حجب", "block")}</option><option value="monitor">{tr("مراقبة", "monitor")}</option>
            </select>
          </Field>
          <button className="btn-primary mt-2" onClick={create}>{tr("إنشاء", "Create")}</button>
        </div>
      </Modal>
    </div>
  );
}
