import { useState } from "react";
import { CheckCircle2, Siren } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, fmtTime, post } from "../lib/api";
import { Badge, Card, Empty, PageHeader, SevBadge, StatusBadge, Tabs } from "../components/ui";

type Incident = { id: number; org_id: number | null; kind: string; title: string; severity: string; status: string; attack: string; attack_name: string; opened_at: number; updated_at: number; closed_at: number | null; timeline: { ts: number; text?: string; message?: string; actor?: string; kind?: string }[] };

export default function Incidents() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const [tab, setTab] = useState("");
  const { data, reload } = usePoll<{ incidents: Incident[] }>(`/api/incidents${tab ? `?status=${tab}` : ""}`, 4000, [tab]);
  const [sel, setSel] = useState<number | null>(null);
  const inc = data?.incidents.find((i) => i.id === sel) || data?.incidents[0];

  async function resolve(id: number) {
    try { await post(`/api/incidents/${id}/resolve`); toast(tr("أُغلق الحادث", "Incident resolved")); reload(); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<Siren size={24} />} title={tr("الحوادث الأمنية", "Security incidents")}
        subtitle={tr("يفتحها وكيل SOC تلقائياً عند رصد هجوم متكرر، تعطل بوابة، أو تلاعب بحافة CDN — مع خط زمني لكل إجراء احتواء.",
          "Opened automatically by the SOC agent on attack bursts, gateway failures or CDN edge tampering — with a timeline of every containment step.")} />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "", label: tr("الكل", "All") }, { id: "open", label: tr("مفتوحة", "Open") }, { id: "contained", label: tr("محتواة", "Contained") }, { id: "resolved", label: tr("مغلقة", "Resolved") }]} />
      {data?.incidents.length ? (
        <div className="grid gap-4 lg:grid-cols-[380px_1fr]">
          <Card bodyClass="p-0">
            <div className="max-h-[640px] divide-y divide-white/5 overflow-auto scrollbar-thin">
              {data.incidents.map((i) => (
                <button key={i.id} onClick={() => setSel(i.id)} className={`block w-full px-4 py-3 text-start hover:bg-white/[0.03] ${inc?.id === i.id ? "bg-cyan-400/5" : ""}`}>
                  <div className="flex items-center gap-2"><SevBadge sev={i.severity} /><StatusBadge status={i.status} /><span className="ms-auto text-[11px] text-slate-500">{ago(i.opened_at)}</span></div>
                  <div className="mt-1.5 text-sm text-white">{i.title}</div>
                  <div className="mt-0.5 text-[11px] text-slate-500">#{i.id} · {i.kind}{i.attack && ` · ${i.attack}`}</div>
                </button>
              ))}
            </div>
          </Card>
          {inc && (
            <Card title={<>#{inc.id} — {inc.title}</>} actions={can(me, "analyst") && inc.status !== "resolved" && <button className="btn-primary text-xs" onClick={() => resolve(inc.id)}><CheckCircle2 size={14} />{tr("إغلاق", "Resolve")}</button>}>
              <div className="mb-5 flex flex-wrap gap-2">
                <SevBadge sev={inc.severity} /><StatusBadge status={inc.status} /><Badge>{inc.kind}</Badge>
                {inc.attack && <Badge tone="violet">{inc.attack} — {inc.attack_name}</Badge>}
                <Badge>{tr("فُتح", "opened")} {fmtTime(inc.opened_at, true)}</Badge>
                {inc.closed_at && <Badge tone="ok">{tr("أُغلق", "closed")} {fmtTime(inc.closed_at, true)}</Badge>}
              </div>
              <ol className="relative ms-3 border-s border-cyan-400/20">
                {(inc.timeline || []).map((t, k) => (
                  <li key={k} className="mb-5 ms-5">
                    <span className="absolute -start-1.5 mt-1.5 h-3 w-3 rounded-full border border-cyan-300 bg-ink-950 shadow-[0_0_10px_rgba(34,211,238,0.8)]" />
                    <div className="text-xs text-slate-500">{fmtTime(t.ts, true)}{t.actor && ` · ${t.actor}`}</div>
                    <div className="mt-0.5 text-sm text-slate-200" dir="auto">{t.text || t.message || JSON.stringify(t)}</div>
                  </li>
                ))}
              </ol>
            </Card>
          )}
        </div>
      ) : <Empty>{tr("لا حوادث — كل شيء هادئ. جرّب هجوماً على تطبيق محمي أو أوقف بوابة.", "No incidents — all quiet. Try attacking a protected app or failing a gateway.")}</Empty>}
    </div>
  );
}
