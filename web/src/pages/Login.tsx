import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Fingerprint, Lock, ShieldCheck, User } from "lucide-react";
import { api, post } from "../lib/api";
import { useI18n } from "../lib/hooks";
import { loginWithPasskey, passkeySupported } from "../lib/webauthn";
import { Logo } from "../components/Logo";

export default function Login() {
  const { tr, lang, setLang } = useI18n();
  const nav = useNavigate();
  const [qs] = useSearchParams();
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [otp, setOtp] = useState("");
  const [mfa, setMfa] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [b, setB] = useState<any>({});
  useEffect(() => { api("/api/branding").then(setB).catch(() => {}); }, []);

  const passkey = async () => {
    setErr("");
    setBusy(true);
    try {
      await loginWithPasskey(u.trim() || undefined);
      const next = qs.get("next");
      nav(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
    } catch (e: any) {
      if (e?.name !== "NotAllowedError" && e?.message !== "authentication cancelled")
        setErr(tr("فشل الدخول بمفتاح المرور", "Passkey sign-in failed"));
    } finally {
      setBusy(false);
    }
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const r = await post("/api/auth/login", { username: u, password: p, otp: mfa ? otp : undefined });
      if (r.mfa_required) { setMfa(true); return; }
      const next = qs.get("next");
      nav(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
    } catch (e: any) {
      setErr(e.status === 429 ? tr("محاولات كثيرة فاشلة - انتظر 5 دقائق", "Too many attempts - wait 5 minutes") : tr("اسم المستخدم أو كلمة المرور غير صحيحة", "Invalid username or password"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid h-full lg:grid-cols-2">
      <div className="relative hidden overflow-hidden border-e border-cyan-400/10 grid-bg lg:block">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-1/2 animate-scan bg-gradient-to-b from-transparent via-cyan-400/[0.07] to-transparent" />
        <div className="relative flex h-full flex-col justify-between p-12">
          <div className="flex items-center gap-3"><Logo size={44} /><span className="text-xl font-black tracking-[0.3em] text-white">AEGIS</span></div>
          <div>
            <h2 className="text-4xl font-bold leading-tight text-white">{tr("درع رقمي للمؤسسات", "A digital shield for every enterprise")}</h2>
            <p className="mt-4 max-w-md text-slate-400">{tr("ثلاث بوابات بتحويل تلقائي، جدار ناري بترقيع افتراضي، فحص ثغرات بالمحاكاة، تحقق تشفيري Ed25519 لكل استجابة، ووكيل ذكي يدير العمليات.",
              "Three gateways with automatic failover, WAF with virtual patching, attack-simulation scanning, Ed25519 verification of every response and an AI agent running operations.")}</p>
            <div className="mt-8 grid max-w-md grid-cols-3 gap-3 text-center">
              {[["3+", tr("بوابات", "gateways")], ["Ed25519", tr("توقيعات", "signatures")], ["24/7", tr("وكيل AI", "AI agent")]].map(([a, c]) => (
                <div key={c} className="glass px-3 py-3"><div className="text-lg font-bold text-cyan-300">{a}</div><div className="text-[11px] text-slate-400">{c}</div></div>
              ))}
            </div>
          </div>
          <div className="text-xs text-slate-500">
            <div>{lang === "ar" ? b.student_name_ar : b.student_name_en} · {lang === "ar" ? b.university_ar : b.university_en}</div>
            {(b.supervisor_ar || b.supervisor_en) && (
              <div className="mt-1 text-slate-600">{tr("إشراف", "Supervised by")}: {lang === "ar" ? b.supervisor_ar : b.supervisor_en}</div>
            )}
          </div>
        </div>
      </div>
      <div className="flex items-center justify-center p-6">
        <form onSubmit={submit} className="glass w-full max-w-sm p-8">
          <div className="mb-6 flex items-center justify-between">
            <div className="flex items-center gap-2 text-cyan-300"><ShieldCheck size={22} /><span className="font-semibold text-white">{tr("تسجيل الدخول", "Sign in")}</span></div>
            <button type="button" className="text-xs text-slate-400 hover:text-white" onClick={() => setLang(lang === "ar" ? "en" : "ar")}>{lang === "ar" ? "English" : "العربية"}</button>
          </div>
          {!mfa ? (
            <>
              <label className="label">{tr("اسم المستخدم", "Username")}</label>
              <div className="relative mb-4">
                <User size={16} className="absolute start-3 top-2.5 text-slate-500" />
                <input className="input ps-9" value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" autoFocus required name="username" />
              </div>
              <label className="label">{tr("كلمة المرور", "Password")}</label>
              <div className="relative mb-5">
                <Lock size={16} className="absolute start-3 top-2.5 text-slate-500" />
                <input className="input ps-9" type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" required name="password" />
              </div>
            </>
          ) : (
            <>
              <label className="label">{tr("رمز التحقق من تطبيق المصادقة", "Authenticator code")}</label>
              <div className="relative mb-5">
                <Fingerprint size={16} className="absolute start-3 top-2.5 text-slate-500" />
                <input className="input ps-9 mono tracking-[0.4em]" inputMode="numeric" maxLength={6} value={otp} onChange={(e) => setOtp(e.target.value)} autoFocus required name="otp" />
              </div>
            </>
          )}
          {err && <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-300">{err}</div>}
          <button className="btn-primary w-full" disabled={busy}>{busy ? "…" : mfa ? tr("تحقق", "Verify") : tr("دخول", "Sign in")}</button>
          {!mfa && passkeySupported() && (
            <>
              <div className="my-4 flex items-center gap-3 text-[11px] text-slate-500">
                <span className="h-px flex-1 bg-white/10" />{tr("أو", "or")}<span className="h-px flex-1 bg-white/10" />
              </div>
              <button type="button" onClick={passkey} disabled={busy}
                className="flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-400/30 bg-cyan-400/5 py-2.5 text-sm font-medium text-cyan-200 transition-colors hover:bg-cyan-400/10">
                <Fingerprint size={16} /> {tr("الدخول بمفتاح مرور", "Sign in with a passkey")}
              </button>
            </>
          )}
          <p className="mt-6 text-center text-[11px] leading-5 text-slate-500">
            {tr("الجلسة محمية بكوكي HttpOnly وSameSite=Strict، وتُقفل الحسابات بعد 5 محاولات فاشلة. يدعم التحقق الثنائي TOTP.",
              "Session: HttpOnly + SameSite=Strict cookie; accounts lock after 5 failures; TOTP two-factor supported.")}
          </p>
          <div className="mt-5 border-t border-white/5 pt-4 text-center text-[11px] leading-5 text-slate-500 lg:hidden">
            <div>{lang === "ar" ? b.student_name_ar : b.student_name_en}{b.student_id ? ` · ${b.student_id}` : ""}</div>
            <div>{lang === "ar" ? b.university_ar : b.university_en}</div>
            {(b.supervisor_ar || b.supervisor_en) && (
              <div>{tr("إشراف", "Supervised by")}: {lang === "ar" ? b.supervisor_ar : b.supervisor_en}</div>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}
