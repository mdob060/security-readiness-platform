import { useState } from "react";
import {
  ShieldCheck, Bot, Workflow, KeyRound, BrainCircuit, Database, Fingerprint, FileDown, Siren, RefreshCw,
} from "lucide-react";
import { api, patch, post, del } from "../lib/api";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { Card, PageHeader, Badge, Field, Modal, Empty } from "../components/ui";

// download a protected endpoint's body as a file (keeps the cookie session)
async function download(path: string, filename: string) {
  const r = await fetch(path, { credentials: "same-origin", headers: { accept: "*/*" } });
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------- Headers / CSP
function HeadersPanel({ su, tr }: any) {
  const { data, error } = usePoll<any>("/api/headers", 0);
  const t = useToast();
  const cfg = data?.config;
  const set = async (level: string) => {
    try { await patch("/api/headers", { level }); t(tr("تم تحديث الترويسات", "Headers updated")); }
    catch (e: any) { t(e.message, "err"); }
  };
  return (
    <Card title={tr("ترويسات الأمان و CSP", "Security Headers & CSP")} icon={<ShieldCheck size={16} />}>
      {error && <Empty>{tr("تعذّر التحميل", "Could not load")}</Empty>}
      {cfg && (
        <div className="space-y-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={cfg.level === "strict" ? "ok" : "cyan"}>{cfg.level}</Badge>
            {cfg.hsts && <Badge tone="cyan">HSTS</Badge>}
            {cfg.coep && <Badge tone="cyan">COOP/COEP</Badge>}
            {cfg.nonce_csp && <Badge tone="violet">nonce-CSP</Badge>}
          </div>
          <div className="rounded-lg border border-white/5 bg-black/30 p-3 font-mono text-[11px] leading-relaxed text-slate-300 break-all">
            {cfg.sample?.["content-security-policy"] || "—"}
          </div>
          {su && (
            <div className="flex gap-2">
              <button className="btn-ghost text-xs" onClick={() => set("baseline")}>{tr("أساسي", "Baseline")}</button>
              <button className="btn text-xs" onClick={() => set("strict")}>{tr("صارم", "Strict")}</button>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- Bots
function BotsPanel({ su, tr }: any) {
  const { data } = usePoll<any>("/api/bots", 0);
  const t = useToast();
  const cfg = data?.config;
  const set = async (mode: string) => {
    try { await patch("/api/bots", { mode }); t(tr("تم التحديث", "Updated")); }
    catch (e: any) { t(e.message, "err"); }
  };
  return (
    <Card title={tr("كشف البوتات والأتمتة", "Bot & Automation Detection")} icon={<Bot size={16} />}>
      {cfg && (
        <div className="space-y-3 text-sm">
          <div className="flex items-center gap-2">
            {["off", "monitor", "block"].map((m) => (
              <button key={m} disabled={!su} onClick={() => set(m)}
                className={`rounded-lg px-3 py-1 text-xs ${cfg.mode === m ? "bg-cyan-400/15 text-cyan-100 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.3)]" : "text-slate-400 hover:bg-white/5"}`}>
                {m}
              </button>
            ))}
          </div>
          <div className="text-slate-400">{tr("فئات محظورة", "Blocked")}: <span className="text-slate-200">{(cfg.block_categories || []).join(", ")}</span></div>
          {cfg.sample && (
            <div className="rounded-lg border border-white/5 bg-black/30 p-3 text-xs">
              <div>{tr("عيّنة", "Sample")}: <Badge tone={cfg.sample.is_bot ? "bad" : "ok"}>{cfg.sample.category}</Badge> · {tr("ثقة", "confidence")} {Math.round((cfg.sample.score || 0) * 100)}%</div>
              <div className="mt-1 text-slate-500">{(cfg.sample.reasons || []).join("; ")}</div>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- Policy-as-Code
function PolicyPanel({ tr }: any) {
  const { data } = usePoll<any>("/api/policy", 0);
  const [method, setMethod] = useState("POST");
  const [path, setPath] = useState("/admin/users");
  const [res, setRes] = useState<any>(null);
  const run = async () => {
    try { setRes((await post("/api/policy/test", { method, path })).decision); }
    catch (e: any) { setRes({ action: "error", rule: e.message }); }
  };
  const pol = data?.policy;
  return (
    <Card title={tr("السياسات كشيفرة", "Policy-as-Code")} icon={<Workflow size={16} />}>
      {pol && (
        <div className="space-y-3 text-sm">
          <div className="flex items-center gap-2">
            <Badge tone={pol.enabled ? "ok" : "slate"}>{pol.enabled ? tr("مُفعّل", "enabled") : tr("معطّل", "disabled")}</Badge>
            <span className="text-slate-400">{pol.rule_count} {tr("قاعدة", "rules")}</span>
            {pol.errors?.length > 0 && <Badge tone="bad">{pol.errors.length} {tr("أخطاء", "errors")}</Badge>}
          </div>
          <div className="flex items-end gap-2">
            <Field label={tr("الطريقة", "Method")}><input className="input !w-24 !py-1 text-xs" value={method} onChange={(e) => setMethod(e.target.value)} /></Field>
            <Field label={tr("المسار", "Path")}><input className="input !py-1 text-xs" value={path} onChange={(e) => setPath(e.target.value)} /></Field>
            <button className="btn text-xs" onClick={run}>{tr("تجربة", "Dry-run")}</button>
          </div>
          {res && (
            <div className="rounded-lg border border-white/5 bg-black/30 p-3 text-xs">
              {tr("القرار", "Decision")}: <Badge tone={res.action === "block" ? "bad" : res.action === "monitor" ? "warn" : "ok"}>{res.action}</Badge>
              {res.rule && <span className="ms-2 text-slate-400">{res.rule}</span>}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- SIEM
function SiemPanel({ tr }: any) {
  const { data } = usePoll<any>("/api/siem", 0);
  return (
    <Card title={tr("تصدير SIEM", "SIEM Export")} icon={<Siren size={16} />}>
      {data && (
        <div className="space-y-3 text-sm">
          <div className="text-slate-400">{tr("إعادة التوجيه", "Forwarding")}: <Badge tone={data.active ? "ok" : "slate"}>{data.active ? "active" : tr("خامل", "dormant")}</Badge></div>
          <div className="rounded-lg border border-white/5 bg-black/30 p-3 font-mono text-[10.5px] leading-relaxed text-slate-300 break-all">{data.sample_cef}</div>
          <div className="flex gap-2">
            <button className="btn-ghost text-xs" onClick={() => download("/api/export/events?format=cef", "aegis-events.cef")}><FileDown size={13} /> CEF</button>
            <button className="btn-ghost text-xs" onClick={() => download("/api/export/events?format=jsonl", "aegis-events.jsonl")}><FileDown size={13} /> JSON Lines</button>
          </div>
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- API keys
const SCOPES = ["events:read", "metrics:read", "config:read", "config:write", "export"];
function ApiKeysPanel({ tr }: any) {
  const { data, error } = usePoll<any>("/api/apikeys", 0);
  const [, force] = useState(0);
  const [name, setName] = useState("integration");
  const [scopes, setScopes] = useState<string[]>(["events:read", "export"]);
  const [minted, setMinted] = useState<string | null>(null);
  const t = useToast();
  const reload = () => force((x) => x + 1);
  const create = async () => {
    try { const r = await post("/api/apikeys", { name, role: "analyst", scopes }); setMinted(r.key); reload(); }
    catch (e: any) { t(e.message, "err"); }
  };
  const revoke = async (id: number) => { try { await del(`/api/apikeys/${id}`); reload(); } catch (e: any) { t(e.message, "err"); } };
  const keys = data?.keys || [];
  return (
    <Card title={tr("مفاتيح API والحسابات الخدمية", "Service Accounts & API Keys")} icon={<KeyRound size={16} />}>
      {error && <Empty>{tr("للمسؤولين فقط", "Admins only")}</Empty>}
      {!error && (
        <div className="space-y-3 text-sm">
          <div className="flex flex-wrap items-end gap-2">
            <Field label={tr("الاسم", "Name")}><input className="input !w-36 !py-1 text-xs" value={name} onChange={(e) => setName(e.target.value)} /></Field>
            <button className="btn text-xs" onClick={create}>{tr("إنشاء مفتاح", "Create key")}</button>
          </div>
          <div className="flex flex-wrap gap-1">
            {SCOPES.map((s) => (
              <button key={s} onClick={() => setScopes((cur) => cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s])}
                className={`rounded px-2 py-0.5 text-[10px] ${scopes.includes(s) ? "bg-cyan-400/15 text-cyan-100" : "bg-white/5 text-slate-400"}`}>{s}</button>
            ))}
          </div>
          <div className="space-y-1">
            {keys.map((k: any) => (
              <div key={k.id} className="flex items-center justify-between rounded-lg border border-white/5 bg-white/[0.02] px-3 py-1.5 text-xs">
                <div><span className="font-mono text-cyan-300">aegk_{k.prefix}…</span> · {k.name} · <Badge tone="info">{k.role}</Badge></div>
                {!k.revoked ? <button className="text-rose-300 hover:text-rose-200" onClick={() => revoke(k.id)}>{tr("إبطال", "revoke")}</button> : <Badge tone="bad">revoked</Badge>}
              </div>
            ))}
            {keys.length === 0 && <div className="text-slate-500">{tr("لا مفاتيح بعد", "No keys yet")}</div>}
          </div>
        </div>
      )}
      <Modal open={!!minted} onClose={() => setMinted(null)} title={tr("مفتاحك (يُعرض مرة واحدة)", "Your key (shown once)")}>
        <div className="rounded-lg border border-amber-400/30 bg-amber-400/5 p-3 font-mono text-xs break-all text-amber-200">{minted}</div>
        <p className="mt-2 text-xs text-slate-400">{tr("احفظه الآن — لن يُعرض مجدداً، ويُخزَّن مجزّأً فقط.", "Store it now — it will not be shown again; only a hash is stored.")}</p>
      </Modal>
    </Card>
  );
}

// ---------------------------------------------------------------- JWT
function TokenPanel({ tr }: any) {
  const [tok, setTok] = useState<any>(null);
  const t = useToast();
  const mint = async () => { try { setTok(await post("/api/tokens", { ttl: 3600 })); } catch (e: any) { t(e.message, "err"); } };
  return (
    <Card title={tr("رموز الوصول عديمة الحالة (JWT)", "Stateless Access Tokens (JWT)")} icon={<Fingerprint size={16} />}>
      <div className="space-y-3 text-sm">
        <button className="btn text-xs" onClick={mint}>{tr("إصدار رمز (1 ساعة)", "Mint token (1h)")}</button>
        {tok && (
          <div className="space-y-1 text-xs">
            <div className="rounded-lg border border-white/5 bg-black/30 p-3 font-mono break-all text-slate-300">{String(tok.access_token).slice(0, 48)}…</div>
            <div className="text-slate-400">{tok.token_type} · {tr("الدور", "role")} {tok.role} · {tr("ينتهي خلال", "expires in")} {tok.expires_in}s</div>
            <div className="text-slate-500">{tr("يُتحقَّق منه بلا قاعدة بيانات؛ HS256 فقط، و‘none’ مرفوض.", "Verified with no DB lookup; HS256 only, 'none' rejected.")}</div>
          </div>
        )}
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- MLOps
function MlopsPanel({ su, tr }: any) {
  const { data, error } = usePoll<any>("/api/ml/model", 0);
  const [score, setScore] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const t = useToast();
  const train = async () => { setBusy(true); try { await post("/api/ml/train?window_h=168"); t(tr("تم التدريب", "Trained")); } catch (e: any) { t(e.message, "err"); } setBusy(false); };
  const run = async () => { try { setScore(await api("/api/ml/score?window_h=168")); } catch (e: any) { t(e.message, "err"); } };
  const card = data?.card;
  return (
    <Card title={tr("نموذج الشذوذ المُشغَّل (MLOps)", "Operationalised Anomaly Model (MLOps)")} icon={<BrainCircuit size={16} />}>
      {error && <Empty>{tr("غير متاح", "Unavailable")}</Empty>}
      {data && (
        <div className="space-y-3 text-sm">
          <div className="flex items-center gap-2">
            <Badge tone={data.ready ? "ok" : "slate"}>{data.ready ? tr("جاهز", "ready") : tr("غير مُدرَّب", "not trained")}</Badge>
            {card && <span className="font-mono text-[11px] text-slate-400">v{card.version}</span>}
          </div>
          {card && <div className="text-xs text-slate-400">{card.algo} · {card.n_samples} {tr("عيّنة", "samples")} · sha256 {String(card.sha256).slice(0, 10)}…</div>}
          <div className="flex gap-2">
            {su && <button className="btn text-xs" disabled={busy} onClick={train}><RefreshCw size={13} className={busy ? "animate-spin" : ""} /> {tr("تدريب", "Train")}</button>}
            <button className="btn-ghost text-xs" onClick={run}>{tr("تسجيل", "Score")}</button>
          </div>
          {score?.ready && (
            <div className="rounded-lg border border-white/5 bg-black/30 p-3 text-xs">
              {tr("مصادر مُسجَّلة", "scored")}: {score.sources_scored} · {tr("شاذة", "anomalies")}: {score.anomalies}
              {score.scored?.[0] && <div className="mt-1 text-slate-400">{tr("الأعلى", "top")}: <span className="font-mono text-rose-300">{score.scored[0].source_ip}</span> ({score.scored[0].score})</div>}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- Backup / DR
function BackupPanel({ su, tr }: any) {
  return (
    <Card title={tr("النسخ الاحتياطي الموقّع (DR)", "Signed Backup & Recovery")} icon={<Database size={16} />}>
      <div className="space-y-3 text-sm">
        <p className="text-slate-400 text-xs">{tr(
          "يُصدَّر الإعداد في مغلّف موقّع بـ HMAC، ويُتحقَّق من التوقيع قبل أي استعادة.",
          "Configuration is exported in an HMAC-sealed envelope; the signature is verified before any restore.")}</p>
        {su
          ? <button className="btn text-xs" onClick={() => download("/api/backup/export", "aegis-backup.json")}><FileDown size={13} /> {tr("تنزيل نسخة موقّعة", "Download signed backup")}</button>
          : <Empty>{tr("للمسؤولين فقط", "Admins only")}</Empty>}
      </div>
    </Card>
  );
}

export default function Advanced() {
  const { tr } = useI18n();
  const { me } = useMe();
  const su = can(me, "superadmin");
  return (
    <div className="space-y-6">
      <PageHeader
        icon={<ShieldCheck />}
        title={tr("القدرات الأمنية المتقدمة", "Advanced Security Capabilities")}
        subtitle={tr(
          "ثماني قدرات حديثة: الترويسات/CSP، كشف البوتات، السياسات كشيفرة، تصدير SIEM، مفاتيح API، رموز JWT، نموذج الشذوذ، والنسخ الاحتياطي الموقّع",
          "Eight modern capabilities: headers/CSP, bot detection, policy-as-code, SIEM export, API keys, JWT, anomaly model and signed backup")}
      />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-3">
        <HeadersPanel su={su} tr={tr} />
        <BotsPanel su={su} tr={tr} />
        <PolicyPanel tr={tr} />
        <SiemPanel tr={tr} />
        <ApiKeysPanel tr={tr} />
        <TokenPanel tr={tr} />
        <MlopsPanel su={su} tr={tr} />
        <BackupPanel su={su} tr={tr} />
      </div>
    </div>
  );
}
