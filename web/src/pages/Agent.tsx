import { useEffect, useRef, useState } from "react";
import { Bot, Check, Cpu, Eraser, Lock, Send, Sparkles, User, X } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, del, fmtTime, post } from "../lib/api";
import { Badge, Card, Empty, PageHeader, StatusBadge } from "../components/ui";

type Msg = { role: string; text: string; ts: number; actions: { tool: string; title: string; args: any; status: string }[] };
type Act = { id: number; ts: number; tool: string; args: any; risk: string; status: string; actor: string; reason: string; result: any; decided_by: string | null };

const RISK_TONE: Record<string, string> = { read: "info", low: "cyan", high: "bad" };

export default function Agent() {
  const { tr, lang } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const st = usePoll<any>("/api/agent", 3000);
  const chat = usePoll<{ messages: Msg[] }>("/api/agent/chat", 0);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => { box.current?.scrollTo({ top: box.current.scrollHeight, behavior: "smooth" }); }, [chat.data?.messages.length, busy]);

  const suggestions = lang === "ar"
    ? ["ما حالة البوابات؟", "اعرض الثغرات المفتوحة", "افحص تطبيق البنك", "رقّع كل الثغرات", "تحقق من سلامة السجل", "من يهاجمنا الآن؟", "احظر 203.0.113.9"]
    : ["gateway status", "show open findings", "scan the bank portal", "patch all findings", "verify the audit log", "who is attacking us?", "block 203.0.113.9"];

  async function send(m?: string) {
    const msg = (m ?? text).trim();
    if (!msg) return;
    setText(""); setBusy(true);
    chat.setData((d) => ({ messages: [...(d?.messages || []), { role: "user", text: msg, ts: Date.now() / 1000, actions: [] }] }));
    try { await post("/api/agent/chat", { message: msg }); } catch (e: any) { toast(e.message, "err"); }
    await chat.reload(); st.reload(); setBusy(false);
  }
  async function decide(id: number, d: "approve" | "reject") {
    try { await post(`/api/agent/actions/${id}/${d}`); st.reload(); chat.reload(); } catch (e: any) { toast(e.message, "err"); }
  }
  async function autonomy(level: string) {
    try { await post("/api/agent/autonomy", { level }); st.reload(); toast(tr("تم تغيير مستوى الاستقلالية", "Autonomy changed")); } catch (e: any) { toast(e.message, "err"); }
  }
  const s = st.data;

  return (
    <div>
      <PageHeader icon={<Bot size={24} />} title={tr("وكيل مركز العمليات الأمنية (AI SOC Agent)", "AI SOC Agent")}
        subtitle={tr("محلل أمني آلي يعمل 24/7 على البوابة القائدة: يراقب الأحداث، يفتح الحوادث، يحظر المهاجمين، ويرقّع الثغرات — بأدوات مقيّدة بالصلاحيات ومستوى خطورة، والإجراءات الحساسة تتطلب موافقة بشرية.",
          "A 24/7 automated analyst on the leader gateway: watches events, opens incidents, blocks attackers and patches findings — with permission-scoped, risk-rated tools; sensitive actions need human approval.")} />

      {s && (
        <div className={`mb-4 flex flex-wrap items-center gap-3 rounded-xl border px-4 py-3 text-sm ${s.brain === "claude" ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-100" : "border-amber-400/30 bg-amber-400/10 text-amber-100"}`}>
          <span className={`grid h-8 w-8 shrink-0 place-items-center rounded-lg ${s.brain === "claude" ? "bg-emerald-400/20 text-emerald-300" : "bg-amber-400/20 text-amber-300"}`}>
            {s.brain === "claude" ? <Sparkles size={16} /> : <Cpu size={16} />}
          </span>
          {s.brain === "claude" ? (
            <div><span className="font-semibold">{tr("الذكاء الاصطناعي متصل بـ Claude", "AI connected to Claude")}</span>
              <span className="opacity-80"> · {s.model} · {tr("الوكيل والتحليل الذكي يعملان", "agent & smart triage are live")}</span></div>
          ) : (
            <div><span className="font-semibold">{tr("وضع القواعد المحلي — Claude غير متصل", "Local rules mode — Claude not connected")}</span>
              <span className="opacity-80"> — {tr("أضِف ANTHROPIC_API_KEY إلى ملف .env ثم أعد تشغيل المنصة لتفعيل الوكيل الذكي", "add ANTHROPIC_API_KEY to the .env file and restart to enable the AI agent")}</span></div>
          )}
          <span className={`ms-auto inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-semibold ${s.brain === "claude" ? "bg-emerald-400/20 text-emerald-200" : "bg-amber-400/20 text-amber-200"}`}>
            <span className={`h-2 w-2 rounded-full ${s.brain === "claude" ? "bg-emerald-400" : "bg-amber-400"}`} />
            {s.brain === "claude" ? tr("متصل", "Connected") : tr("غير متصل", "Not connected")}
          </span>
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
        <Card bodyClass="flex h-[640px] flex-col p-0" title={<span className="flex items-center gap-2">{tr("محادثة", "Chat")} <Badge tone={s?.brain === "claude" ? "violet" : "cyan"}><Cpu size={10} />{s?.brain === "claude" ? `Claude · ${s?.model}` : tr("محرك قواعد محلي", "offline rules engine")}</Badge></span>}
          actions={<button className="text-slate-500 hover:text-white" title="clear" onClick={async () => { await del("/api/agent/chat"); chat.reload(); }}><Eraser size={16} /></button>}>
          <div ref={box} className="flex-1 space-y-4 overflow-auto p-5 scrollbar-thin">
            {!chat.data?.messages.length && (
              <div className="grid h-full place-items-center text-center">
                <div>
                  <div className="mx-auto grid h-20 w-20 animate-float place-items-center rounded-3xl border border-cyan-400/30 bg-cyan-400/10 text-cyan-300 shadow-[0_0_60px_-10px_rgba(34,211,238,0.8)]"><Sparkles size={36} /></div>
                  <p className="mt-4 text-slate-400">{tr("اسألني عن أي شيء في المنصة، أو اطلب إجراءً.", "Ask me anything about the platform, or ask for an action.")}</p>
                </div>
              </div>
            )}
            {chat.data?.messages.map((m, i) => (
              <div key={i} className={`flex gap-3 ${m.role === "user" ? "flex-row-reverse" : ""}`}>
                <div className={`grid h-8 w-8 shrink-0 place-items-center rounded-xl ${m.role === "user" ? "bg-violet-500/20 text-violet-200" : "bg-cyan-400/15 text-cyan-200"}`}>{m.role === "user" ? <User size={16} /> : <Bot size={16} />}</div>
                <div className={`max-w-[80%] rounded-2xl px-4 py-3 text-sm leading-7 ${m.role === "user" ? "bg-violet-500/15 text-violet-50" : "border border-white/5 bg-white/[0.03] text-slate-200"}`}>
                  <div className="whitespace-pre-wrap" dir="auto">{m.text}</div>
                  {m.actions?.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {m.actions.map((a, k) => <Badge key={k} tone={a.status === "done" ? "ok" : a.status === "pending" ? "warn" : "bad"}>⚙ {a.title || a.tool} · {a.status}</Badge>)}
                    </div>
                  )}
                  <div className="mt-1 text-[10px] text-slate-500">{fmtTime(m.ts)}</div>
                </div>
              </div>
            ))}
            {busy && <div className="flex gap-2 text-sm text-cyan-300"><Bot size={16} /><span className="animate-pulse">{tr("يفكر وينفّذ…", "thinking & acting…")}</span></div>}
          </div>
          <div className="border-t border-white/5 p-3">
            <div className="mb-2 flex flex-wrap gap-1.5">
              {suggestions.map((x) => <button key={x} className="rounded-full border border-white/10 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-400/40 hover:text-cyan-200" onClick={() => send(x)}>{x}</button>)}
            </div>
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); send(); }}>
              <input className="input flex-1" value={text} onChange={(e) => setText(e.target.value)} placeholder={tr("اكتب رسالة… (عربي أو English)", "Type a message… (English or Arabic)")} />
              <button className="btn-primary" disabled={busy}><Send size={16} /></button>
            </form>
          </div>
        </Card>

        <div className="space-y-4">
          <Card title={tr("مستوى الاستقلالية", "Autonomy level")} icon={<Cpu size={16} />}>
            <div className="grid grid-cols-3 gap-2">
              {(s?.levels || []).map((l: string) => (
                <button key={l} disabled={!can(me, "superadmin")} onClick={() => autonomy(l)}
                  className={`rounded-xl border px-2 py-3 text-xs transition ${s?.autonomy === l ? "border-cyan-400/60 bg-cyan-400/15 text-cyan-100" : "border-white/10 text-slate-400 hover:border-white/20"}`}>
                  <div className="font-semibold">{{ observe: tr("مراقبة", "Observe"), assist: tr("مساعدة", "Assist"), autonomous: tr("ذاتي", "Autonomous") }[l] || l}</div>
                </button>
              ))}
            </div>
            <p className="mt-3 text-[11px] leading-5 text-slate-500">
              {tr("مراقبة: لا ينفّذ شيئاً. مساعدة: ينفّذ الإجراءات منخفضة الخطورة ويطلب موافقة على العالية. ذاتي: ينفّذ كل شيء عدا المحظورات.",
                "Observe: never acts. Assist: runs low-risk actions, asks approval for high-risk ones. Autonomous: runs everything except forbidden actions.")}
            </p>
            {s?.llm_error && <p className="mt-2 text-[11px] text-amber-300">LLM: {s.llm_error}</p>}
            <div className="mt-2 text-[11px] text-slate-500">{tr("آخر دورة", "last tick")}: {ago(s?.last_tick)} · {tr("على", "on")} {s?.leader}</div>
          </Card>

          <Card title={<>{tr("بانتظار الموافقة", "Pending approval")} {s?.pending?.length ? <Badge tone="warn">{s.pending.length}</Badge> : null}</>}>
            {s?.pending?.length ? s.pending.map((a: Act) => (
              <div key={a.id} className="mb-2 rounded-xl border border-amber-400/20 bg-amber-400/5 p-3 text-xs">
                <div className="flex items-center gap-2"><Badge tone={RISK_TONE[a.risk]}>{a.risk}</Badge><span className="font-mono text-white">{a.tool}</span></div>
                <div className="mt-1 font-mono text-slate-400" dir="ltr">{JSON.stringify(a.args)}</div>
                {a.reason && <div className="mt-1 text-slate-300" dir="auto">{a.reason}</div>}
                {can(me, "analyst") && <div className="mt-2 flex gap-2">
                  <button className="btn-primary py-1 text-xs" onClick={() => decide(a.id, "approve")}><Check size={12} />{tr("موافقة", "Approve")}</button>
                  <button className="btn-ghost py-1 text-xs" onClick={() => decide(a.id, "reject")}><X size={12} />{tr("رفض", "Reject")}</button>
                </div>}
              </div>
            )) : <Empty>{tr("لا شيء", "Nothing pending")}</Empty>}
          </Card>

          <Card title={tr("سجل إجراءات الوكيل", "Agent action log")} bodyClass="p-0">
            <div className="max-h-64 divide-y divide-white/5 overflow-auto scrollbar-thin">
              {s?.actions?.map((a: Act) => (
                <div key={a.id} className="px-4 py-2 text-xs">
                  <div className="flex items-center gap-2"><Badge tone={RISK_TONE[a.risk]}>{a.risk}</Badge><span className="font-mono text-slate-200">{a.tool}</span><StatusBadge status={a.status} /><span className="ms-auto text-slate-500">{ago(a.ts)}</span></div>
                  <div className="mt-0.5 truncate text-slate-500" dir="auto">{a.actor}{a.reason && ` — ${a.reason}`}</div>
                </div>
              ))}
            </div>
          </Card>

          <Card title={tr("الأدوات والحدود", "Tools & guardrails")} icon={<Lock size={16} />}>
            <div className="flex flex-wrap gap-1.5">
              {s?.tools?.map((t: any) => <Badge key={t.name} tone={RISK_TONE[t.risk]}>{lang === "ar" ? t.title_ar : t.title_en}</Badge>)}
            </div>
            <div className="mt-3 text-[11px] font-semibold text-rose-300">{tr("ممنوع على الوكيل دائماً:", "Always forbidden for the agent:")}</div>
            <ul className="mt-1 list-inside list-disc text-[11px] text-slate-400">{s?.forbidden?.map((f: string) => <li key={f}>{f}</li>)}</ul>
          </Card>
        </div>
      </div>
    </div>
  );
}
