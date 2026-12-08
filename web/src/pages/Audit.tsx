import { ScrollText } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { fmtTime } from "../lib/api";
import { Badge, Card, Empty, PageHeader } from "../components/ui";

export default function Audit() {
  const { tr } = useI18n();
  const { data } = usePoll<{ entries: { index: number; leaf_hash: string; entry: any }[] }>("/api/audit?limit=300", 8000);
  return (
    <div>
      <PageHeader icon={<ScrollText size={24} />} title={tr("سجل التدقيق", "Audit trail")}
        subtitle={tr("كل إجراء إداري (دخول، تغيير صلاحيات، ترقيع، حظر، تمرين تعطيل…) مسجّل في شجرة Merkle غير قابلة للتعديل.", "Every administrative action (login, role change, patch, block, chaos drill…) recorded in the tamper-evident Merkle log.")} />
      <Card bodyClass="p-0">
        {data?.entries.length ? (
          <table className="tbl">
            <thead><tr><th>#</th><th>{tr("الوقت", "Time")}</th><th>{tr("المنفّذ", "Actor")}</th><th>{tr("الإجراء", "Action")}</th><th>{tr("التفاصيل", "Details")}</th><th>{tr("البوابة", "GW")}</th></tr></thead>
            <tbody>
              {data.entries.map(({ index, entry: e }) => {
                const { ts, actor, action, gateway, type, kind, message, ...rest } = e;
                return (
                  <tr key={index}>
                    <td className="font-mono text-xs">{index}</td>
                    <td className="whitespace-nowrap text-xs">{fmtTime(ts, true)}</td>
                    <td className="font-mono text-xs">{actor || "system"}</td>
                    <td><Badge tone="violet">{action || kind || type}</Badge></td>
                    <td className="max-w-lg truncate font-mono text-[11px] text-slate-400" dir="ltr" title={JSON.stringify(rest)}>{message || JSON.stringify(rest)}</td>
                    <td className="font-mono text-xs">{gateway}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : <div className="p-5"><Empty>—</Empty></div>}
      </Card>
    </div>
  );
}
