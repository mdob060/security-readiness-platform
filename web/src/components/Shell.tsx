import { useEffect, useState, type ReactNode } from "react";
import { alertDevice } from "../lib/device";
import { NavLink, useNavigate } from "react-router-dom";
import {
  Activity, Bot, Boxes, Building2, ClipboardList, FileText, FlaskConical, GraduationCap, Info, KeyRound, LayoutDashboard,
  LogOut, Network, Radar, ScrollText, Server, ShieldAlert, ShieldCheck, Siren, Bug, Users, Globe2, Bell, Languages, Menu,
  BrainCircuit, Crosshair, Workflow, Sparkles,
} from "lucide-react";
import { api, getScope, post, setScope } from "../lib/api";
import { can, useI18n, useMe, usePoll } from "../lib/hooks";
import { Logo } from "./Logo";

type Item = { to: string; icon: ReactNode; ar: string; en: string; role?: "analyst" | "org_admin" | "superadmin" };
const GROUPS: { ar: string; en: string; items: Item[] }[] = [
  { ar: "مركز العمليات", en: "Operations", items: [
    { to: "/", icon: <LayoutDashboard size={17} />, ar: "مركز القيادة", en: "Command Center" },
    { to: "/threats", icon: <Radar size={17} />, ar: "التهديدات الحية", en: "Live Threats" },
    { to: "/incidents", icon: <Siren size={17} />, ar: "الحوادث", en: "Incidents" },
    { to: "/agent", icon: <Bot size={17} />, ar: "الوكيل الذكي (AI)", en: "AI SOC Agent" },
    { to: "/intel", icon: <BrainCircuit size={17} />, ar: "تحليلات الذكاء الاصطناعي", en: "AI Threat Analytics", role: "analyst" },
    { to: "/threat-intel", icon: <Crosshair size={17} />, ar: "استخبارات التهديد", en: "Threat Intelligence", role: "analyst" },
    { to: "/soar", icon: <Workflow size={17} />, ar: "الاستجابة الآلية SOAR", en: "SOAR Response", role: "analyst" },
    { to: "/compliance", icon: <ShieldCheck size={17} />, ar: "الامتثال", en: "Compliance", role: "analyst" },
  ] },
  { ar: "البنية والمؤسسات", en: "Infrastructure", items: [
    { to: "/cluster", icon: <Server size={17} />, ar: "مجموعة البوابات", en: "Gateway Cluster" },
    { to: "/orgs", icon: <Building2 size={17} />, ar: "المؤسسات", en: "Organizations" },
    { to: "/networks", icon: <Network size={17} />, ar: "الشبكات والأصول", en: "Networks & Assets" },
    { to: "/apps", icon: <Boxes size={17} />, ar: "التطبيقات المحمية", en: "Protected Apps" },
  ] },
  { ar: "الحماية", en: "Protection", items: [
    { to: "/scanner", icon: <Bug size={17} />, ar: "فحص الثغرات والإصلاح", en: "Scanner & Auto-fix" },
    { to: "/waf", icon: <ShieldCheck size={17} />, ar: "الجدار الناري WAF", en: "WAF & Policies" },
    { to: "/cdn", icon: <Globe2 size={17} />, ar: "Zero-Trust CDN", en: "Zero-Trust CDN" },
    { to: "/advanced", icon: <Sparkles size={17} />, ar: "القدرات المتقدمة", en: "Advanced Security", role: "analyst" },
    { to: "/ai-defense", icon: <BrainCircuit size={17} />, ar: "الدفاع بالذكاء الاصطناعي", en: "AI Defense", role: "analyst" },
    { to: "/log", icon: <ScrollText size={17} />, ar: "سجل الشفافية", en: "Transparency Log" },
  ] },
  { ar: "المختبر والتقارير", en: "Lab & Reports", items: [
    { to: "/experiments", icon: <FlaskConical size={17} />, ar: "تجارب المرونة", en: "Experiments", role: "superadmin" },
    { to: "/reports", icon: <FileText size={17} />, ar: "التقارير", en: "Reports" },
    { to: "/defense", icon: <GraduationCap size={17} />, ar: "تحضير المناقشة", en: "Defense Prep" },
  ] },
  { ar: "الإدارة", en: "Administration", items: [
    { to: "/users", icon: <Users size={17} />, ar: "المستخدمون", en: "Users", role: "org_admin" },
    { to: "/audit", icon: <ClipboardList size={17} />, ar: "سجل التدقيق", en: "Audit Trail", role: "org_admin" },
    { to: "/account", icon: <KeyRound size={17} />, ar: "حسابي و MFA", en: "My Account" },
    { to: "/about", icon: <Info size={17} />, ar: "عن المشروع", en: "About" },
  ] },
];

const ROLE_AR: Record<string, string> = { superadmin: "مدير المنصة", org_admin: "مدير مؤسسة", analyst: "محلل أمني", viewer: "مشاهد" };

export function Shell({ children }: { children: ReactNode }) {
  const { me } = useMe();
  const { lang, setLang, tr } = useI18n();
  const nav = useNavigate();
  const [open, setOpen] = useState(false);
  const [scope, setScopeState] = useState(getScope());
  const { data: cluster } = usePoll<any>("/api/cluster", 3000);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [showAlerts, setShowAlerts] = useState(false);

  useEffect(() => {
    const es = new EventSource("/api/events/stream" + (scope !== "all" ? `?org=${scope}` : ""));
    es.addEventListener("security", (m) => {
      const ev = JSON.parse((m as MessageEvent).data);
      if (["high", "critical", "medium"].includes(ev.severity) && !ev.data?.scan) {
        setAlerts((a) => [ev, ...a].slice(0, 30));
        alertDevice(ev);
      }
    });
    return () => es.close();
  }, [scope]);

  const logout = async () => {
    await post("/api/auth/logout").catch(() => {});
    nav("/login");
  };
  const changeScope = (s: string) => {
    setScope(s);
    setScopeState(s);
  };
  const serving = cluster?.serving;
  return (
    <div className="flex h-full">
      <aside className={`no-print fixed inset-y-0 start-0 z-40 w-72 shrink-0 border-e border-cyan-400/10 bg-ink-900/95 backdrop-blur-xl transition lg:static lg:translate-x-0 ${open ? "" : "max-lg:hidden"}`}>
        <div className="flex h-full flex-col">
          <div className="flex items-center gap-3 px-5 py-5">
            <Logo size={38} />
            <div>
              <div className="text-lg font-black tracking-[0.25em] text-white glow-text">AEGIS</div>
              <div className="text-[10px] uppercase tracking-[0.2em] text-cyan-300/70">Sentinel · Zero-Trust</div>
            </div>
          </div>
          <nav className="flex-1 overflow-y-auto scrollbar-thin px-3 pb-4">
            {GROUPS.map((g) => {
              const items = g.items.filter((i) => !i.role || can(me, i.role));
              if (!items.length) return null;
              return (
                <div key={g.en} className="mb-4">
                  <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500">{tr(g.ar, g.en)}</div>
                  {items.map((i) => (
                    <NavLink key={i.to} to={i.to} end={i.to === "/"} onClick={() => setOpen(false)}
                      className={({ isActive }) =>
                        `group mb-0.5 flex items-center gap-3 rounded-xl px-3 py-2 text-[13.5px] transition ${
                          isActive ? "bg-gradient-to-l from-cyan-400/5 to-cyan-400/15 text-cyan-100 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.25)]" : "text-slate-400 hover:bg-white/[0.03] hover:text-slate-100"
                        }`}>
                      <span className="opacity-80 group-hover:opacity-100">{i.icon}</span>
                      {tr(i.ar, i.en)}
                    </NavLink>
                  ))}
                </div>
              );
            })}
          </nav>
          <div className="border-t border-white/5 p-4 text-[11px] text-slate-500">
            <div className="flex items-center justify-between">
              <span>{tr("تخدمك البوابة", "Served by")}: <b className="text-cyan-300">{me?.node}</b></span>
              <span className="mono">v4.0</span>
            </div>
          </div>
        </div>
      </aside>
      {open && <div className="fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={() => setOpen(false)} />}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="no-print sticky top-0 z-20 flex items-center gap-3 border-b border-white/5 bg-ink-950/80 px-4 py-3 backdrop-blur-xl lg:px-8">
          <button className="btn-ghost lg:hidden" onClick={() => setOpen(true)}><Menu size={18} /></button>
          {me && (me.home_org === null && me.role === "superadmin" ? (
            <select className="input !w-auto !py-1.5" value={scope} onChange={(e) => changeScope(e.target.value)} aria-label="tenant">
              <option value="all">{tr("كل المؤسسات", "All organizations")}</option>
              {me.orgs.map((o) => <option key={o.slug} value={o.slug}>{o.name}</option>)}
            </select>
          ) : (
            <div className="flex items-center gap-2 rounded-xl border border-white/10 px-3 py-1.5 text-sm">
              <Building2 size={15} className="text-cyan-300" />{me.orgs[0]?.name}
            </div>
          ))}
          <div className="hidden items-center gap-2 rounded-xl border border-white/10 bg-white/[0.02] px-3 py-1.5 text-xs md:flex">
            {(cluster?.nodes || []).map((n: any) => (
              <span key={n.name} title={`${n.name}: ${n.status}`} className={`flex items-center gap-1.5 ${n.status === "healthy" ? "text-slate-300" : "text-rose-300"}`}>
                <span className={`h-2 w-2 rounded-full ${n.status === "healthy" ? (n.name === serving ? "bg-cyan-300 shadow-[0_0_8px_#22d3ee]" : "bg-emerald-400") : "bg-rose-500"}`} />
                {n.name}
              </span>
            ))}
            {cluster && <span className="text-slate-500">· {tr("النشطة", "active")}: <b className="text-cyan-300">{serving || "—"}</b></span>}
          </div>
          <div className="ms-auto flex items-center gap-2">
            <div className="relative">
              <button className="btn-ghost relative" onClick={() => setShowAlerts((x) => !x)} aria-label="alerts">
                <Bell size={17} />
                {alerts.length > 0 && <span className="absolute -end-1 -top-1 grid h-5 min-w-5 place-items-center rounded-full bg-rose-500 px-1 text-[10px] font-bold text-white">{alerts.length}</span>}
              </button>
              {showAlerts && (
                <div className="glass absolute end-0 top-12 z-50 w-96 p-3">
                  <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
                    <span>{tr("تنبيهات مباشرة", "Live alerts")}</span>
                    <button className="hover:text-white" onClick={() => setAlerts([])}>{tr("مسح", "clear")}</button>
                  </div>
                  <div className="max-h-96 space-y-2 overflow-auto scrollbar-thin">
                    {alerts.length === 0 && <div className="p-4 text-center text-sm text-slate-500">{tr("لا تنبيهات", "No alerts")}</div>}
                    {alerts.map((a) => (
                      <div key={a.id} className="rounded-lg border border-white/5 bg-white/[0.02] p-2 text-xs">
                        <div className="flex items-center gap-2"><ShieldAlert size={13} className="text-rose-400" /><b className="text-slate-200">{a.kind}</b><span className="text-slate-500">{new Date(a.ts * 1000).toLocaleTimeString()}</span></div>
                        <div className="mt-1 text-slate-400">{a.message}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
            <button className="btn-ghost" onClick={() => setLang(lang === "ar" ? "en" : "ar")} title="language"><Languages size={17} />{lang === "ar" ? "EN" : "ع"}</button>
            <div className="hidden items-center gap-3 rounded-xl border border-white/10 px-3 py-1.5 sm:flex">
              <div className="grid h-8 w-8 place-items-center rounded-full bg-gradient-to-br from-cyan-400 to-violet-500 text-sm font-bold text-ink-950">
                {(me?.display_name || "?").slice(0, 1).toUpperCase()}
              </div>
              <div className="leading-tight">
                <div className="text-sm font-medium text-white">{me?.display_name}</div>
                <div className="text-[11px] text-slate-400">{tr(ROLE_AR[me?.role || ""] || "", me?.role || "")}</div>
              </div>
            </div>
            <button className="btn-ghost" onClick={logout} title={tr("خروج", "Sign out")}><LogOut size={17} /></button>
          </div>
        </header>
        <main className="print-area flex-1 overflow-y-auto scrollbar-thin px-4 py-6 lg:px-8">
          <Activity className="hidden" />
          {children}
        </main>
      </div>
    </div>
  );
}

export async function loadMe() {
  return api("/api/auth/me");
}
