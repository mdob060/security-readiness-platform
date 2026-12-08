import { useState } from "react";
import { BadgeCheck, FileLock2, GitBranch, ShieldX } from "lucide-react";
import { usePoll, useI18n, useToast } from "../lib/hooks";
import { api, fmtTime, post } from "../lib/api";
import { Badge, Card, Empty, PageHeader, Stat } from "../components/ui";

export default function Log() {
  const { tr } = useI18n();
  const toast = useToast();
  const { data } = usePoll<{ sth: any; entries: { index: number; leaf_hash: string; entry: any }[] }>("/api/log?limit=80", 5000);
  const [verify, setVerify] = useState<any>(null);
  const [proof, setProof] = useState<any>(null);

  async function doVerify() {
    try { setVerify(await post("/api/log/verify")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function getProof(i: number) {
    try { setProof(await api(`/api/log/proof/${i}`)); } catch (e: any) { toast(e.message, "err"); }
  }
  const sth = data?.sth;

  return (
    <div>
      <PageHeader icon={<FileLock2 size={24} />} title={tr("سجل الشفافية (Merkle / RFC 9162)", "Transparency log (Merkle / RFC 9162)")}
        subtitle={tr("كل حدث وإجراء إداري يُلحق بشجرة Merkle مشتركة بين البوابات. القائد يوقّع رأس الشجرة (STH) بمفتاح Ed25519 كل 20 ثانية — أي تعديل أو حذف أو إعادة كتابة للتاريخ يُكتشف فوراً.",
          "Every event and admin action is appended to a Merkle tree shared by all gateways. The leader signs the tree head (STH) with Ed25519 every 20s — any edit, deletion or history rewrite is detected.")}
        actions={<button className="btn-primary" onClick={doVerify}><BadgeCheck size={16} />{tr("تحقق من السلامة", "Verify integrity")}</button>} />

      <div className="grid gap-4 md:grid-cols-3">
        <Stat label={tr("حجم الشجرة", "Tree size")} value={sth?.tree_size ?? "—"} icon={<GitBranch size={18} />} />
        <Stat label={tr("جذر الشجرة", "Root hash")} value={<span className="block truncate font-mono text-sm" dir="ltr">{sth?.root_hash}</span>} tone="violet" sub={fmtTime(sth?.timestamp, true)} />
        {verify ? (
          <Stat label={tr("نتيجة التحقق", "Verification")} value={verify.ok ? "✓ OK" : "✗ TAMPERED"} tone={verify.ok ? "emerald" : "rose"} icon={verify.ok ? <BadgeCheck size={18} /> : <ShieldX size={18} />}
            sub={`${verify.size} ${tr("إدخال", "entries")} · ${verify.checkpoints_checked} ${tr("نقطة تفتيش", "checkpoints")} · ${verify.ms} ms`} />
        ) : <Stat label={tr("نتيجة التحقق", "Verification")} value="—" sub={tr("اضغط «تحقق»", "press Verify")} />}
      </div>
      {verify?.problems?.length > 0 && <Card className="mt-4 border-rose-500/40"><ul className="list-inside list-disc text-sm text-rose-300">{verify.problems.map((p: string, i: number) => <li key={i}>{p}</li>)}</ul></Card>}

      <div className="mt-4 grid gap-4 xl:grid-cols-[1fr_420px]">
        <Card title={tr("آخر الإدخالات", "Latest entries")} bodyClass="p-0">
          {data?.entries.length ? (
            <div className="max-h-[620px] overflow-auto scrollbar-thin">
              <table className="tbl">
                <thead className="sticky top-0 bg-ink-900"><tr><th>#</th><th>{tr("النوع", "Type")}</th><th>{tr("المحتوى", "Content")}</th><th>{tr("البوابة", "GW")}</th><th>leaf</th><th></th></tr></thead>
                <tbody>
                  {data.entries.map((e) => (
                    <tr key={e.index}>
                      <td className="font-mono">{e.index}</td>
                      <td><Badge tone={e.entry.type === "audit" ? "violet" : "cyan"}>{e.entry.kind || e.entry.action || e.entry.type}</Badge></td>
                      <td className="max-w-md truncate text-xs" dir="ltr" title={JSON.stringify(e.entry)}>{e.entry.message || `${e.entry.actor || ""} ${e.entry.action || ""} ${e.entry.path || ""}`}</td>
                      <td className="font-mono text-xs">{e.entry.gateway}</td>
                      <td className="font-mono text-[10px] text-slate-500" dir="ltr">{e.leaf_hash.slice(0, 12)}…</td>
                      <td><button className="text-xs text-cyan-300 hover:underline" onClick={() => getProof(e.index)}>{tr("إثبات", "proof")}</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="p-5"><Empty>—</Empty></div>}
        </Card>
        <div className="space-y-4">
          <Card title={tr("رأس الشجرة الموقّع (STH)", "Signed tree head (STH)")}>
            <pre className="overflow-auto rounded-xl bg-black/50 p-3 font-mono text-[11px] leading-5 text-emerald-200 scrollbar-thin" dir="ltr">{JSON.stringify(sth, null, 2)}</pre>
          </Card>
          {proof && (
            <Card title={`${tr("إثبات التضمين", "Inclusion proof")} #${proof.index}`}>
              <Badge tone={proof.verified ? "ok" : "bad"}>{proof.verified ? tr("مُثبَت رياضياً", "mathematically verified") : "INVALID"}</Badge>
              <div className="mt-3 space-y-1 font-mono text-[11px] text-slate-400" dir="ltr">
                <div>leaf: {proof.leaf_hash}</div>
                {proof.audit_path.map((h: string, i: number) => <div key={i} className="ps-3">├ {h}</div>)}
                <div className="text-cyan-300">root: {proof.root_hash}</div>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
