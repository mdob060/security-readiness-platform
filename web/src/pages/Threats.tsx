import { useState } from "react";
import { Crosshair, Pause, Play } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { fmtTime } from "../lib/api";
import { Badge, Card, Empty, PageHeader, SevBadge } from "../components/ui";

const KINDS = ["", "waf", "failover", "scan", "incident", "agent", "cdn", "bft", "experiment", "auth", "cluster", "patch"];

export default function Threats() {
  const { tr } = useI18n();
  const [kind, setKind] = useState("");
  const [sev, setSev] = useState("");
  const [paused, setPaused] = useState(false);
  const q = `/api/events?limit=200${kind ? `&kind=${kind}` : ""}${sev ? `&severity=${sev}` : ""}`;
  const { data } = usePoll<{ events: any[] }>(q, paused ? 0 : 3000, [q]);
  const ev = data?.events || [];
  const matrix: Record<string, { name: string; count: number }> = {};
  for (const e of ev) if (e.attack) { matrix[e.attack] ||= { name: e.attack_name, count: 0 }; matrix[e.attack].count++; }
  const max = Math.max(1, ...Object.values(matrix).map((m) => m.count));

  return (
    <div>
      <PageHeader icon={<Crosshair size={24} />} title={tr("صيد التهديدات", "Threat hunting")}
        subtitle={tr("كل حدث أمني من كل البوابات، مربوط بتقنيات MITRE ATT&CK، قابل للتصفية لحظياً.", "Every security event from every gateway, mapped to MITRE ATT&CK, filterable live.")}
        actions={<button className="btn-ghost" onClick={() => setPaused(!paused)}>{paused ? <Play size={14} /> : <Pause size={14} />}{paused ? tr("استئناف", "Resume") : tr("إيقاف مؤقت", "Pause")}</button>} />

      <Card className="mb-4" title={tr("خريطة ATT&CK الحرارية", "ATT&CK heat map")}>
        {Object.keys(matrix).length ? (
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {Object.entries(matrix).sort((a, b) => b[1].count - a[1].count).map(([id, m]) => (
              <div key={id} className="relative overflow-hidden rounded-xl border border-white/5 p-3" style={{ background: `rgba(244,63,94,${0.05 + 0.35 * (m.count / max)})` }}>
                <div className="font-mono text-xs text-rose-200">{id}</div>
                <div className="truncate text-sm text-white" title={m.name}>{m.name}</div>
                <div className="mt-1 text-2xl font-bold tabular-nums text-white">{m.count}</div>
              </div>
            ))}
          </div>
        ) : <Empty>{tr("لا أحداث مرتبطة بـ ATT&CK", "No ATT&CK-mapped events")}</Empty>}
      </Card>

      <Card bodyClass="p-0" title={<>{tr("الأحداث", "Events")} <span className="text-slate-500">({ev.length})</span></>}
        actions={<>
          <select className="input w-auto py-1 text-xs" value={kind} onChange={(e) => setKind(e.target.value)}>
            {KINDS.map((k) => <option key={k} value={k}>{k || tr("كل الأنواع", "all kinds")}</option>)}
          </select>
          <select className="input w-auto py-1 text-xs" value={sev} onChange={(e) => setSev(e.target.value)}>
            {["", "critical", "high", "medium", "low", "info"].map((k) => <option key={k} value={k}>{k || tr("كل الخطورات", "all severities")}</option>)}
          </select>
        </>}>
        {ev.length ? (
          <div className="max-h-[640px] overflow-auto scrollbar-thin">
            <table className="tbl">
              <thead className="sticky top-0 bg-ink-900"><tr><th>{tr("الوقت", "Time")}</th><th>{tr("الخطورة", "Sev")}</th><th>{tr("النوع", "Kind")}</th><th>{tr("البوابة", "GW")}</th><th>{tr("المصدر", "Source")}</th><th>{tr("القاعدة", "Rule")}</th><th>ATT&CK</th><th>{tr("الرسالة", "Message")}</th></tr></thead>
              <tbody>
                {ev.map((e) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap text-xs">{fmtTime(e.ts)}</td>
                    <td><SevBadge sev={e.severity} /></td>
                    <td><Badge>{e.kind}</Badge>{e.data?.action && <Badge className="ms-1" tone={e.data.action === "block" ? "bad" : "warn"}>{e.data.action}</Badge>}</td>
                    <td className="font-mono text-xs">{e.gateway}</td>
                    <td className="font-mono text-xs" dir="ltr">{e.source_ip}</td>
                    <td className="font-mono text-xs">{e.rule}</td>
                    <td>{e.attack && <Badge tone="violet">{e.attack}</Badge>}</td>
                    <td className="max-w-md truncate text-xs text-slate-300" title={e.message} dir="ltr">{e.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="p-5"><Empty>{tr("لا أحداث", "No events")}</Empty></div>}
      </Card>
    </div>
  );
}
