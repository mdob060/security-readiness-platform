import { useState } from "react";
import { Ban, Download, Flame, Plus, Shield, ShieldCheck, Trash2 } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, api, del, fmtTime, patch, post } from "../lib/api";
import { Badge, Card, Empty, Field, Modal, PageHeader, SevBadge, Tabs } from "../components/ui";

type WafState = {
  orgs: { id: number; slug: string; name: string; waf_mode: string }[];
  signatures: { id: string; category: string; severity: string; attack: string; attack_name: string; where: string[]; hits_24h: number }[];
  patches: { id: number; org_id: number; app: string; kind: string; path: string; param: string; description: string; enabled: boolean; hits_24h: number; created_by: string; created_at: number }[];
  blocks: { id: number; org_id: number | null; cidr: string; reason: string; expires_at: number | null; created_by: string; created_at: number }[];
};

export default function Waf() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<WafState>("/api/waf", 5000);
  const fw = usePoll<{ rules: any[] }>("/api/firewall", 8000);
  const [tab, setTab] = useState("patches");
  const [open, setOpen] = useState(false);
  const [bf, setBf] = useState({ cidr: "", minutes: 60, reason: "" });
  const [nft, setNft] = useState<string | null>(null);

  async function toggle(id: number, enabled: boolean) {
    try { await patch(`/api/waf/patches/${id}`, { enabled }); reload(); } catch (e: any) { toast(e.message, "err"); }
  }
  async function block() {
    try { await post("/api/waf/blocks", bf); setOpen(false); reload(); toast(tr("تم الحظر على كل البوابات", "Blocked on every gateway")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function exportNft() {
    try { setNft(await api<string>("/api/firewall/nftables")); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<Shield size={24} />} title={tr("جدار حماية التطبيقات (WAF) والترقيع الافتراضي", "WAF & virtual patching")}
        subtitle={tr("نموذج سلبي (توقيعات شبيهة بـ OWASP CRS) + نموذج إيجابي (رقع افتراضية لكل ثغرة) + حظر عناوين IP يتزامن فورياً على البوابات الثلاث عبر قاعدة البيانات المشتركة.",
          "Negative model (OWASP-CRS-like signatures) + positive model (one virtual patch per finding) + IP blocks synced instantly to all three gateways through the shared database.")}
        actions={can(me, "analyst") && <button className="btn-danger" onClick={() => setOpen(true)}><Ban size={16} />{tr("حظر IP / شبكة", "Block IP / CIDR")}</button>} />

      <div className="mb-4 flex flex-wrap gap-2">
        {data?.orgs.map((o) => (
          <Badge key={o.id} tone={o.waf_mode === "block" ? "ok" : "warn"}>{o.name}: {o.waf_mode === "block" ? tr("حجب", "blocking") : tr("مراقبة فقط", "monitor only")}</Badge>
        ))}
      </div>

      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "patches", label: `${tr("الرقع الافتراضية", "Virtual patches")} (${data?.patches.length ?? 0})` },
        { id: "signatures", label: `${tr("التوقيعات", "Signatures")} (${data?.signatures.length ?? 0})` },
        { id: "blocks", label: `${tr("عناوين محظورة", "IP blocks")} (${data?.blocks.length ?? 0})` },
        { id: "firewall", label: `${tr("جدار الشبكة", "Network firewall")} (${fw.data?.rules.length ?? 0})` },
      ]} />

      {tab === "patches" && (
        <Card bodyClass="p-0">
          {data?.patches.length ? (
            <table className="tbl">
              <thead><tr><th>#</th><th>{tr("التطبيق", "App")}</th><th>{tr("النوع", "Kind")}</th><th>{tr("الموضع", "Location")}</th><th>{tr("الوصف", "Description")}</th><th>{tr("إصابات 24س", "hits 24h")}</th><th>{tr("أنشأها", "by")}</th><th>{tr("مفعّلة", "on")}</th></tr></thead>
              <tbody>
                {data.patches.map((p) => (
                  <tr key={p.id}>
                    <td className="font-mono text-xs">vpatch-{p.id}</td>
                    <td>{p.app}</td>
                    <td><Badge tone="cyan">{p.kind}</Badge></td>
                    <td className="font-mono text-xs" dir="ltr">{p.path}{p.param && <span className="text-amber-300">?{p.param}</span>}</td>
                    <td className="max-w-xs text-xs text-slate-400">{p.description}</td>
                    <td className="tabular-nums">{p.hits_24h ? <span className="text-rose-300"><Flame size={12} className="inline" /> {p.hits_24h}</span> : 0}</td>
                    <td className="text-xs">{p.created_by}<div className="text-slate-500">{ago(p.created_at)}</div></td>
                    <td><input type="checkbox" checked={p.enabled} disabled={!can(me, "analyst")} onChange={(e) => toggle(p.id, e.target.checked)} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="p-5"><Empty>{tr("لا رقع بعد — شغّل الماسح ثم «إصلاح تلقائي».", "No patches yet — run the scanner then “Auto-fix”.")}</Empty></div>}
        </Card>
      )}

      {tab === "signatures" && (
        <Card bodyClass="p-0">
          <table className="tbl">
            <thead><tr><th>ID</th><th>{tr("الفئة", "Category")}</th><th>{tr("الخطورة", "Severity")}</th><th>MITRE ATT&CK</th><th>{tr("يفحص", "Inspects")}</th><th>{tr("إصابات 24س", "hits 24h")}</th></tr></thead>
            <tbody>
              {data?.signatures.map((s) => (
                <tr key={s.id}>
                  <td className="font-mono">{s.id}</td><td>{s.category}</td><td><SevBadge sev={s.severity} /></td>
                  <td className="text-xs"><Badge tone="violet">{s.attack}</Badge> {s.attack_name}</td>
                  <td className="font-mono text-xs">{s.where.join(", ")}</td>
                  <td className="tabular-nums">{s.hits_24h || 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      {tab === "blocks" && (
        <Card bodyClass="p-0">
          {data?.blocks.length ? (
            <table className="tbl">
              <thead><tr><th>CIDR</th><th>{tr("السبب", "Reason")}</th><th>{tr("ينتهي", "Expires")}</th><th>{tr("بواسطة", "By")}</th><th></th></tr></thead>
              <tbody>
                {data.blocks.map((b) => (
                  <tr key={b.id}>
                    <td className="font-mono" dir="ltr">{b.cidr}</td>
                    <td className="text-xs">{b.reason}</td>
                    <td className="text-xs">{b.expires_at ? fmtTime(b.expires_at, true) : tr("دائم", "permanent")}</td>
                    <td className="text-xs">{b.created_by}</td>
                    <td>{can(me, "analyst") && <button className="text-slate-500 hover:text-rose-400" onClick={async () => { await del(`/api/waf/blocks/${b.id}`); reload(); }}><Trash2 size={14} /></button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="p-5"><Empty>{tr("لا عناوين محظورة", "No blocked addresses")}</Empty></div>}
        </Card>
      )}

      {tab === "firewall" && (
        <Card title={tr("قواعد جدار الشبكة الناتجة عن فحص المنافذ", "Network firewall rules from port scans")} icon={<ShieldCheck size={16} />} bodyClass="p-0"
          actions={<button className="btn-ghost text-xs" onClick={exportNft}><Download size={14} />nftables</button>}>
          {fw.data?.rules.length ? (
            <table className="tbl">
              <thead><tr><th>#</th><th>{tr("الأصل", "Asset")}</th><th>{tr("الإجراء", "Action")}</th><th>{tr("المنفذ", "Port")}</th><th>{tr("المصدر", "Source")}</th><th>{tr("السبب", "Reason")}</th></tr></thead>
              <tbody>
                {fw.data.rules.map((r: any) => (
                  <tr key={r.id}>
                    <td className="font-mono text-xs">{r.id}</td><td className="font-mono text-xs" dir="ltr">{r.dst}</td>
                    <td><Badge tone={r.action === "drop" || r.action === "deny" ? "bad" : "ok"}>{r.action}</Badge></td>
                    <td className="font-mono">{r.proto || "tcp"}/{r.port}</td><td className="font-mono text-xs" dir="ltr">{r.src || "any"}</td>
                    <td className="text-xs text-slate-400">{r.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="p-5"><Empty>{tr("افحص أصلاً من صفحة الشبكات ثم أصلح منافذه الخطرة.", "Scan an asset from Networks, then auto-fix its risky ports.")}</Empty></div>}
          {nft && <pre className="m-4 max-h-80 overflow-auto rounded-xl bg-black/50 p-4 font-mono text-xs text-emerald-200 scrollbar-thin" dir="ltr">{nft}</pre>}
        </Card>
      )}

      <Modal open={open} onClose={() => setOpen(false)} title={tr("حظر عنوان أو شبكة", "Block an address or network")}>
        <div className="grid gap-3">
          <Field label="IP / CIDR"><input className="input font-mono" dir="ltr" placeholder="203.0.113.7 or 198.51.100.0/24" value={bf.cidr} onChange={(e) => setBf({ ...bf, cidr: e.target.value })} /></Field>
          <Field label={tr("المدة (دقائق)", "Duration (minutes)")}><input type="number" className="input" value={bf.minutes} onChange={(e) => setBf({ ...bf, minutes: Number(e.target.value) })} /></Field>
          <Field label={tr("السبب", "Reason")}><input className="input" value={bf.reason} onChange={(e) => setBf({ ...bf, reason: e.target.value })} /></Field>
          <button className="btn-danger mt-2" onClick={block}><Plus size={14} />{tr("حظر", "Block")}</button>
        </div>
      </Modal>
    </div>
  );
}
