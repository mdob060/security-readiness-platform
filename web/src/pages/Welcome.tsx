import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useI18n } from "../lib/hooks";
import { Logo } from "../components/Logo";

type Branding = Record<string, any>;

// 20-second cinematic splash: project identity, student, university and supervisor.
export default function Welcome() {
  const { tr, lang } = useI18n();
  const nav = useNavigate();
  const [b, setB] = useState<Branding | null>(null);
  const [left, setLeft] = useState(20);
  useEffect(() => {
    api<Branding>("/api/branding").then((x) => { setB(x); setLeft(x.splash_seconds ?? 20); }).catch(() => setB({}));
  }, []);
  useEffect(() => {
    if (!b) return;
    if (left <= 0) { sessionStorage.setItem("aegis.splash", "1"); nav("/login"); return; }
    const id = setTimeout(() => setLeft((x) => x - 1), 1000);
    return () => clearTimeout(id);
  }, [left, b, nav]);
  const total = b?.splash_seconds || 20;
  const stars = useMemo(() => Array.from({ length: 70 }, (_, i) => ({ x: (i * 37) % 100, y: (i * 61) % 100, d: (i % 7) * 0.6 })), []);
  const ar = lang === "ar";
  return (
    <div className="relative h-full overflow-hidden grid-bg">
      {stars.map((s, i) => (
        <span key={i} className="absolute h-0.5 w-0.5 animate-pulse rounded-full bg-cyan-200/60" style={{ left: `${s.x}%`, top: `${s.y}%`, animationDelay: `${s.d}s` }} />
      ))}
      <div className="pointer-events-none absolute inset-x-0 top-0 h-1/2 animate-scan bg-gradient-to-b from-transparent via-cyan-400/[0.06] to-transparent" />
      <div className="relative z-10 mx-auto flex h-full max-w-4xl flex-col items-center justify-center px-6 text-center">
        <div className="relative mb-6 animate-float">
          <span className="absolute inset-0 animate-pulse-ring rounded-full border border-cyan-300/40" />
          <span className="absolute inset-0 animate-pulse-ring rounded-full border border-violet-300/30 [animation-delay:1.1s]" />
          {b?.has_logo ? <img src="/api/branding/logo" alt="logo" className="h-28 w-28 rounded-full object-contain" /> : <Logo size={112} />}
        </div>
        <div className="text-xs uppercase tracking-[0.5em] text-cyan-300/80">{tr("مشروع تخرج", "Graduation Project")} {b?.year}</div>
        <h1 className="mt-3 bg-gradient-to-r from-cyan-200 via-white to-violet-200 bg-clip-text text-5xl font-black tracking-[0.18em] text-transparent md:text-7xl">AEGIS</h1>
        <p className="mt-3 max-w-2xl text-lg text-slate-300">{ar ? b?.project_title_ar : b?.project_title_en}</p>
        <p className="mt-1 text-sm text-slate-500">{tr("منصة حماية مؤسسية: بوابات عالية التوافر، جدار ناري ذكي، فحص ثغرات وإصلاح تلقائي، ووكيل ذكاء اصطناعي",
          "Enterprise shield: high-availability gateways, smart WAF, vulnerability scanning with auto-fix and an AI SOC agent")}</p>

        <div className="mt-10 grid w-full gap-4 md:grid-cols-3">
          {[
            { k: tr("إعداد الطالب", "Presented by"), v: ar ? b?.student_name_ar : b?.student_name_en, s: b?.student_id ? `${tr("الرقم الجامعي", "ID")}: ${b.student_id}` : "" },
            { k: tr("الجامعة", "University"), v: ar ? b?.university_ar : b?.university_en, s: [b?.college_ar, b?.department_ar].filter(Boolean).join(" · ") },
            { k: tr("إشراف", "Supervisor"), v: ar ? b?.supervisor_ar : b?.supervisor_en, s: "" },
          ].map((c, i) => (
            <div key={i} className="glass px-5 py-4" style={{ animation: `float 6s ease-in-out ${i * 0.4}s infinite` }}>
              <div className="text-[11px] uppercase tracking-widest text-cyan-300/80">{c.k}</div>
              <div className="mt-1 text-lg font-semibold text-white">{c.v || "—"}</div>
              {c.s && <div className="mt-0.5 text-xs text-slate-400">{c.s}</div>}
            </div>
          ))}
        </div>

        <div className="mt-10 w-full max-w-md">
          <div className="h-1.5 overflow-hidden rounded-full bg-white/5">
            <div className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-violet-400 transition-all duration-1000" style={{ width: `${((total - left) / total) * 100}%` }} />
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
            <span className="mono">{tr("تهيئة الأنظمة الدفاعية…", "Initializing defense systems…")} {left}s</span>
            <button className="btn-ghost !py-1" onClick={() => { sessionStorage.setItem("aegis.splash", "1"); nav("/login"); }}>{tr("تخطٍّ", "Skip")}</button>
          </div>
        </div>
      </div>
    </div>
  );
}
