import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { useI18n } from "../lib/hooks";

export function Card({ title, icon, actions, children, className = "", bodyClass = "" }: {
  title?: ReactNode; icon?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string;
}) {
  return (
    <section className={`glass relative overflow-hidden ${className}`}>
      {title && (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-white/5 px-5 py-3.5">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            {icon && <span className="text-cyan-300">{icon}</span>}
            {title}
          </h3>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={`p-5 ${bodyClass}`}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, icon, actions }: { title: string; subtitle?: string; icon?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="flex items-center gap-4">
        {icon && (
          <div className="grid h-12 w-12 place-items-center rounded-2xl border border-cyan-400/20 bg-cyan-400/10 text-cyan-300 shadow-[0_0_30px_-8px_rgba(34,211,238,0.7)]">
            {icon}
          </div>
        )}
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
          {subtitle && <p className="mt-1 max-w-3xl text-sm text-slate-400">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const TONES: Record<string, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  medium: "border-amber-400/40 bg-amber-400/10 text-amber-200",
  low: "border-sky-400/40 bg-sky-400/10 text-sky-200",
  info: "border-slate-400/30 bg-slate-400/10 text-slate-300",
  ok: "border-emerald-400/40 bg-emerald-400/10 text-emerald-300",
  bad: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  warn: "border-amber-400/40 bg-amber-400/10 text-amber-200",
  cyan: "border-cyan-400/40 bg-cyan-400/10 text-cyan-200",
  violet: "border-violet-400/40 bg-violet-400/10 text-violet-200",
};
export function Badge({ tone = "info", children, className = "" }: { tone?: string; children: ReactNode; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium ${TONES[tone] || TONES.info} ${className}`}>
      {children}
    </span>
  );
}

export function SevBadge({ sev }: { sev: string }) {
  const { tr } = useI18n();
  const ar: Record<string, string> = { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة", info: "معلومة" };
  return <Badge tone={sev}>{tr(ar[sev] || sev, sev)}</Badge>;
}

const STATUS_TONE: Record<string, string> = {
  open: "bad", patched: "warn", mitigated: "cyan", fixed: "ok", accepted: "info",
  healthy: "ok", down: "bad", resolved: "ok", contained: "warn", done: "ok", running: "cyan", queued: "info", failed: "bad",
  pending: "warn", approved: "ok", rejected: "bad", error: "bad", denied: "bad", closed: "ok", open_state: "bad",
};
export function StatusBadge({ status }: { status: string }) {
  const { tr } = useI18n();
  const ar: Record<string, string> = {
    open: "مفتوحة", patched: "مُرقّعة", mitigated: "محمية", fixed: "مُصلحة", accepted: "مقبولة", healthy: "سليمة",
    down: "متعطلة", resolved: "مغلق", contained: "محتوى", done: "تم", running: "يعمل", queued: "بالانتظار",
    failed: "فشل", pending: "بانتظار الموافقة", approved: "موافق", rejected: "مرفوض", error: "خطأ", denied: "مرفوض",
  };
  return <Badge tone={STATUS_TONE[status] || "info"}>{tr(ar[status] || status, status)}</Badge>;
}

export function Stat({ label, value, sub, icon, tone = "cyan", spark }: {
  label: string; value: ReactNode; sub?: ReactNode; icon?: ReactNode; tone?: "cyan" | "rose" | "emerald" | "violet" | "amber"; spark?: ReactNode;
}) {
  const tones = {
    cyan: "from-cyan-400/20 text-cyan-300", rose: "from-rose-500/20 text-rose-300", emerald: "from-emerald-400/20 text-emerald-300",
    violet: "from-violet-400/20 text-violet-300", amber: "from-amber-400/20 text-amber-200",
  }[tone];
  return (
    <div className="glass group relative overflow-hidden p-4">
      <div className={`pointer-events-none absolute -end-10 -top-10 h-32 w-32 rounded-full bg-gradient-to-br ${tones} to-transparent blur-2xl opacity-60 transition group-hover:opacity-100`} />
      <div className="flex items-start justify-between">
        <div className="text-xs font-medium text-slate-400">{label}</div>
        {icon && <div className={tones.split(" ")[1]}>{icon}</div>}
      </div>
      <div className="mt-2 text-3xl font-bold tracking-tight text-white tabular-nums">{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-400">{sub}</div>}
      {spark}
    </div>
  );
}

export function ScoreRing({ score, size = 120, label }: { score: number | null | undefined; size?: number; label?: string }) {
  const s = score ?? 0;
  const r = size / 2 - 9;
  const c = 2 * Math.PI * r;
  const color = s >= 80 ? "#34d399" : s >= 50 ? "#fbbf24" : "#fb7185";
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="rgba(255,255,255,0.06)" strokeWidth="9" fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth="9" fill="none" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - s / 100)} style={{ transition: "stroke-dashoffset 1s ease", filter: `drop-shadow(0 0 8px ${color})` }} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div>
          <div className="text-3xl font-bold text-white tabular-nums">{score ?? "—"}</div>
          <div className="text-[10px] uppercase tracking-widest text-slate-400">{label || "/ 100"}</div>
        </div>
      </div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="grid place-items-center rounded-xl border border-dashed border-white/10 p-8 text-center text-sm text-slate-500">{children}</div>;
}

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/70 p-4 backdrop-blur-sm" onClick={onClose}>
      <div className={`glass w-full ${wide ? "max-w-3xl" : "max-w-lg"} max-h-[90vh] overflow-auto scrollbar-thin`} onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b border-white/5 px-5 py-3.5">
          <h3 className="font-semibold text-white">{title}</h3>
          <button className="text-slate-400 hover:text-white" onClick={onClose} aria-label="close"><X size={18} /></button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function Terminal({ lines, title = "aegis-scan", live, height = "h-[420px]" }: {
  lines: { text: string; kind: string }[]; title?: string; live?: boolean; height?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [lines.length]);
  const color: Record<string, string> = {
    cmd: "text-slate-100", phase: "text-sky-300", found: "text-rose-400", ok: "text-emerald-400", info: "text-slate-400",
    done: "text-cyan-300 font-semibold", error: "text-rose-400", fixed: "text-emerald-300",
  };
  return (
    <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#05070d] shadow-[0_30px_80px_-40px_rgba(34,211,238,0.5)]" dir="ltr">
      <div className="flex items-center gap-2 border-b border-white/5 bg-white/[0.02] px-4 py-2.5">
        <span className="h-3 w-3 rounded-full bg-rose-500/80" />
        <span className="h-3 w-3 rounded-full bg-amber-400/80" />
        <span className="h-3 w-3 rounded-full bg-emerald-400/80" />
        <span className="ms-3 font-mono text-xs text-slate-400">{title}</span>
        {live && <span className="ms-auto flex items-center gap-1.5 text-[11px] text-cyan-300"><span className="h-2 w-2 animate-pulse rounded-full bg-cyan-300" />LIVE</span>}
      </div>
      <div ref={ref} className={`${height} overflow-auto scrollbar-thin p-4 font-mono text-[12.5px] leading-6`}>
        {lines.map((l, i) => (
          <div key={i} className={`whitespace-pre-wrap ${color[l.kind] || "text-slate-300"}`}>
            {l.kind === "cmd" ? <span className="text-cyan-400">$ </span> : null}
            {l.kind === "cmd" ? l.text.replace(/^\$ /, "") : l.text}
          </div>
        ))}
        {live && <span className="inline-block h-4 w-2 animate-blink bg-cyan-300 align-middle" />}
      </div>
    </div>
  );
}

export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: string }[]; value: string; onChange: (v: string) => void }) {
  return (
    <div className="mb-5 inline-flex flex-wrap gap-1 rounded-xl border border-white/10 bg-ink-900/60 p-1">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)}
          className={`rounded-lg px-3.5 py-1.5 text-sm transition ${value === t.id ? "bg-cyan-400/15 text-cyan-200 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.3)]" : "text-slate-400 hover:text-slate-200"}`}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      {children}
    </label>
  );
}

export function Dot({ ok }: { ok: boolean }) {
  return (
    <span className="relative inline-flex h-2.5 w-2.5">
      {ok && <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />}
      <span className={`relative inline-flex h-2.5 w-2.5 rounded-full ${ok ? "bg-emerald-400" : "bg-rose-500"}`} />
    </span>
  );
}
