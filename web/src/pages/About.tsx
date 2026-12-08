import { Boxes, Cpu, Database, Globe, Info, Layers, Lock, Server, ShieldCheck } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { Badge, Card, PageHeader } from "../components/ui";

const STACK = [
  { icon: Globe, t: "HAProxy 2.8", d: "L7 load balancer · health checks · retry-on · redispatch" },
  { icon: Server, t: "FastAPI · Python 3.12", d: "3 stateless gateway nodes (async, uvicorn)" },
  { icon: Database, t: "PostgreSQL 16", d: "shared state · leader lease · advisory locks" },
  { icon: Layers, t: "SQLAlchemy 2 async", d: "asyncpg / aiosqlite" },
  { icon: Lock, t: "Ed25519 · SHA-256", d: "RFC 9421 signatures · RFC 9530 digests" },
  { icon: ShieldCheck, t: "Merkle log", d: "RFC 9162 transparency log + signed checkpoints" },
  { icon: Cpu, t: "Claude API", d: "optional LLM brain for the SOC agent (offline rules otherwise)" },
  { icon: Boxes, t: "React 19 · Vite 7 · Tailwind 4", d: "recharts · lucide · react-router 7" },
  { icon: Boxes, t: "Docker Compose", d: "12 containers · Prometheus /metrics · Playwright e2e" },
];

export default function About() {
  const { tr, lang } = useI18n();
  const b = usePoll<any>("/api/branding", 0).data || {};
  const sys = usePoll<any>("/api/system", 0).data;

  return (
    <div>
      <PageHeader icon={<Info size={24} />} title={tr("عن المشروع", "About the project")} />
      <Card className="mb-4" bodyClass="py-10 text-center">
        {b.has_logo && <img src="/api/branding/logo" alt="" className="mx-auto mb-4 h-20" />}
        <div className="text-xs uppercase tracking-[0.4em] text-slate-400">{lang === "ar" ? b.university_ar : b.university_en}</div>
        <h2 className="glow-text mt-3 text-3xl font-black text-white">{lang === "ar" ? b.project_title_ar : b.project_title_en}</h2>
        <div className="mt-4 flex flex-wrap justify-center gap-2">
          <Badge tone="cyan">{tr("الطالب", "Student")}: {lang === "ar" ? b.student_name_ar : b.student_name_en}</Badge>
          {b.student_id && <Badge tone="violet">ID {b.student_id}</Badge>}
          <Badge tone="ok">{tr("المشرف", "Supervisor")}: {lang === "ar" ? b.supervisor_ar : b.supervisor_en}</Badge>
          <Badge>{b.year}</Badge>
        </div>
      </Card>
      <div className="grid gap-4 lg:grid-cols-[1fr_360px]">
        <Card title={tr("التقنيات", "Technology stack")}>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {STACK.map((s) => (
              <div key={s.t} className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
                <div className="flex items-center gap-2 font-semibold text-white"><s.icon size={16} className="text-cyan-300" />{s.t}</div>
                <div className="mt-1 text-xs text-slate-400" dir="ltr">{s.d}</div>
              </div>
            ))}
          </div>
        </Card>
        <Card title={tr("النظام", "System")}>
          <dl className="grid grid-cols-[110px_1fr] gap-y-1.5 text-xs" dir="ltr">
            {sys && Object.entries(sys).filter(([k]) => k !== "attack_techniques").map(([k, v]) => (
              <div key={k} className="contents"><dt className="text-slate-500">{k}</dt><dd className="truncate font-mono text-slate-200">{String(v)}</dd></div>
            ))}
          </dl>
          <a href="/api/docs" target="_blank" rel="noreferrer" className="btn-ghost mt-4 w-full justify-center text-xs">OpenAPI / Swagger</a>
        </Card>
      </div>
    </div>
  );
}
