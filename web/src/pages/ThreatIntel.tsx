import { useMemo, useState } from "react";
import { Crosshair, Globe, ShieldAlert, ShieldCheck, Search, Ban, Clock } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { ago, num } from "../lib/api";
import { Badge, Card, Empty, PageHeader, Stat } from "../components/ui";

type Dossier = {
  source_ip: string; reputation: number; verdict: string; events: number;
  techniques: string[]; targets: string[]; endpoints: number; tenants: number;
  severity_counts: Record<string, number>; max_severity: string; blocked_events: number;
  blocklisted: boolean; first_seen: number; last_seen: number; signals: string[];
  feeds?: { source: string; score: number; detail: string; url: string }[];
};
type Report = {
  generated_at: number; total_sources: number; events_analysed: number;
  verdict_counts: Record<string, number>; dossiers: Dossier[];
  feeds?: { enabled: boolean; sources: string[] };
};

const VERDICT_TONE: Record<string, string> = {
  malicious: "critical", suspicious: "high", low: "low", benign: "ok",
};
const VERDICT_AR: Record<string, string> = {
  malicious: "خبيث", suspicious: "مشبوه", low: "منخفض", benign: "حميد",
};
const repColor = (s: number) => (s >= 70 ? "#f43f5e" : s >= 40 ? "#fb923c" : s >= 15 ? "#38bdf8" : "#34d399");

export default function ThreatIntel() {
  const { tr } = useI18n();
  const { data } = usePoll<Report>("/api/intel/reputation?window_h=72", 9000);
  const [q, setQ] = useState("");

  const dossiers = data?.dossiers || [];
  const filtered = useMemo(() => {
    const t = q.trim().toLowerCase();
    if (!t) return dossiers;
    return dossiers.filter(
      (d) => d.source_ip.toLowerCase().includes(t) ||
        d.verdict.includes(t) ||
        d.techniques.some((x) => x.toLowerCase().includes(t)),
    );
  }, [dossiers, q]);
  const vc = data?.verdict_counts || {};

  return (
    <div>
      <PageHeader
        icon={<Crosshair size={24} />}
        title={tr("استخبارات التهديد وسمعة العناوين", "Threat Intelligence & IP Reputation")}
        subtitle={tr(
          "ملف استخباراتي لكل عنوان مصدر عبر جميع المؤسسات: الحجم، تقنيات MITRE، الأهداف، أول/آخر ظهور، وحكم سمعة قابل للتفسير — مبني على بيانات المنصة الحقيقية.",
          "A cross-tenant dossier for every source address: volume, MITRE techniques, targets, first/last seen, and an explainable reputation verdict — built from the platform's own telemetry.",
        )}
        actions={
          <div className="flex items-center gap-2">
            {data?.feeds?.enabled
              ? <Badge tone="violet">{tr("تغذية خارجية: ", "external feeds: ")}{data.feeds.sources.join(", ")}</Badge>
              : <Badge tone="info">{tr("تغذية خارجية: خاملة", "external feeds: dormant")}</Badge>}
            <Badge tone="cyan"><Globe size={13} /> {tr("آخر 72 ساعة", "last 72h")}</Badge>
          </div>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label={tr("مصادر مُتعقَّبة", "Sources tracked")} value={num(data?.total_sources)} icon={<Globe size={18} />} tone="cyan" />
        <Stat label={tr("خبيثة", "Malicious")} value={num(vc.malicious)} icon={<ShieldAlert size={18} />} tone="rose" />
        <Stat label={tr("مشبوهة", "Suspicious")} value={num(vc.suspicious)} icon={<ShieldAlert size={18} />} tone="amber" />
        <Stat label={tr("حميدة", "Benign")} value={num((vc.benign || 0) + (vc.low || 0))} icon={<ShieldCheck size={18} />} tone="emerald" />
      </div>

      <Card
        className="mt-4"
        title={tr("ملفّات سمعة العناوين", "IP reputation dossiers")}
        icon={<Crosshair size={16} />}
        actions={
          <div className="relative">
            <Search size={14} className="absolute start-2.5 top-2.5 text-slate-500" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={tr("بحث عن IP أو تقنية…", "search IP or technique…")}
              className="w-56 rounded-lg border border-white/10 bg-black/30 py-1.5 ps-8 pe-3 text-xs text-slate-200 outline-none focus:border-cyan-400/50"
            />
          </div>
        }
      >
        {filtered.length === 0 ? (
          <Empty>{tr("لا توجد مصادر هجوم في النافذة الحالية.", "No attack sources in the current window.")}</Empty>
        ) : (
          <div className="space-y-2">
            {filtered.map((d) => (
              <div key={d.source_ip} className="rounded-xl border border-white/10 bg-white/[0.02] p-3">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                  <span className="font-mono text-sm text-slate-100">{d.source_ip}</span>
                  <Badge tone={VERDICT_TONE[d.verdict] || "info"}>
                    {tr(VERDICT_AR[d.verdict] || d.verdict, d.verdict)}
                  </Badge>
                  {d.blocklisted && (
                    <Badge tone="critical"><Ban size={12} /> {tr("محجوب", "blocklisted")}</Badge>
                  )}
                  {d.tenants > 1 && (
                    <Badge tone="violet">{tr(`${d.tenants} مؤسسات`, `${d.tenants} tenants`)}</Badge>
                  )}
                  <span className="ms-auto flex items-center gap-1 text-[11px] text-slate-500">
                    <Clock size={11} /> {ago(d.last_seen)}
                  </span>
                </div>

                <div className="mt-2 flex items-center gap-3">
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-white/5">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{ width: `${d.reputation}%`, background: repColor(d.reputation) }}
                    />
                  </div>
                  <span className="w-20 text-end font-mono text-sm" style={{ color: repColor(d.reputation) }}>
                    {d.reputation}/100
                  </span>
                </div>

                <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-slate-400">
                  <span>{tr("أحداث", "events")}: <b className="text-slate-200">{num(d.events)}</b></span>
                  <span>{tr("نقاط نهاية", "endpoints")}: <b className="text-slate-200">{num(d.endpoints)}</b></span>
                  <span>{tr("أحداث عالية", "high-sev")}: <b className="text-slate-200">{num(d.blocked_events)}</b></span>
                  {d.targets.length > 0 && (
                    <span>{tr("الأهداف", "targets")}: <b className="text-slate-200">{d.targets.slice(0, 3).join(", ")}</b></span>
                  )}
                </div>

                {d.techniques.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {d.techniques.map((t) => (
                      <span key={t} className="rounded-md border border-violet-400/30 bg-violet-400/10 px-1.5 py-0.5 font-mono text-[10px] text-violet-200">{t}</span>
                    ))}
                  </div>
                )}

                {d.signals.length > 0 && (
                  <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
                    <span className="text-slate-400">{tr("المؤشرات: ", "signals: ")}</span>
                    {d.signals.join(" · ")}
                  </p>
                )}
                {d.feeds && d.feeds.length > 0 && (
                  <div className="mt-2 flex flex-wrap items-center gap-1">
                    <span className="text-[11px] text-slate-400">{tr("تغذية خارجية:", "external feeds:")}</span>
                    {d.feeds.map((f) => (
                      <span key={f.source} title={f.detail}>
                        <Badge tone="violet">{f.source} {f.score}</Badge>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
