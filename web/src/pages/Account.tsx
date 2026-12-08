import { useEffect, useState } from "react";
import { BellRing, Download, KeyRound, MonitorSmartphone, ShieldCheck, Smartphone, UserCircle } from "lucide-react";
import { canInstall, disableNotify, enableNotify, install, isStandalone, notifyEnabled, notifySupported, onInstallChange } from "../lib/device";
import { useI18n, useMe, useToast } from "../lib/hooks";
import { post } from "../lib/api";
import { Badge, Card, Field, PageHeader } from "../components/ui";

export default function Account() {
  const { tr } = useI18n();
  const { me, reload } = useMe();
  const toast = useToast();
  const [pw, setPw] = useState({ current: "", new: "", confirm: "" });
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");

  async function changePw() {
    if (pw.new !== pw.confirm) return toast(tr("كلمتا المرور غير متطابقتين", "Passwords do not match"), "err");
    try { await post("/api/auth/password", { current: pw.current, new: pw.new }); toast(tr("تم تغيير كلمة المرور", "Password changed")); setPw({ current: "", new: "", confirm: "" }); } catch (e: any) { toast(e.message, "err"); }
  }
  async function startMfa() {
    try { setSetup(await post("/api/auth/mfa", {})); } catch (e: any) { toast(e.message, "err"); }
  }
  async function confirmMfa() {
    try { await post("/api/auth/mfa", { secret: setup?.secret, code }); setSetup(null); setCode(""); reload(); toast(tr("تم تفعيل التحقق الثنائي", "MFA enabled")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function disableMfa() {
    try { await post("/api/auth/mfa", { disable: true, code }); setCode(""); reload(); toast(tr("تم إيقاف التحقق الثنائي", "MFA disabled"), "info"); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<UserCircle size={24} />} title={tr("حسابي", "My account")} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={tr("الملف", "Profile")} icon={<UserCircle size={16} />}>
          <dl className="grid grid-cols-[140px_1fr] gap-y-2 text-sm">
            <dt className="text-slate-400">{tr("المستخدم", "Username")}</dt><dd className="font-mono text-white">{me?.username}</dd>
            <dt className="text-slate-400">{tr("الاسم", "Name")}</dt><dd className="text-white">{me?.display_name}</dd>
            <dt className="text-slate-400">{tr("الدور", "Role")}</dt><dd><Badge tone="cyan">{me?.role}</Badge></dd>
            <dt className="text-slate-400">{tr("المؤسسات", "Tenants")}</dt><dd className="text-white">{me?.orgs.map((o) => o.name).join("، ")}</dd>
            <dt className="text-slate-400">{tr("البوابة الحالية", "Served by")}</dt><dd className="font-mono text-white">{me?.node}</dd>
          </dl>
        </Card>

        <Card title={tr("التحقق الثنائي (TOTP)", "Two-factor auth (TOTP)")} icon={<Smartphone size={16} />}
          actions={me?.mfa ? <Badge tone="ok"><ShieldCheck size={10} />{tr("مفعّل", "enabled")}</Badge> : <Badge tone="warn">{tr("غير مفعّل", "disabled")}</Badge>}>
          {me?.mfa ? (
            <div className="grid gap-3">
              <p className="text-sm text-slate-400">{tr("لإيقافه أدخل رمزاً حالياً من التطبيق.", "Enter a current code from your app to disable it.")}</p>
              <input className="input text-center font-mono text-lg tracking-[0.5em]" dir="ltr" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
              <button className="btn-danger" onClick={disableMfa}>{tr("إيقاف التحقق الثنائي", "Disable MFA")}</button>
            </div>
          ) : setup ? (
            <div className="grid gap-3">
              <p className="text-sm text-slate-400">{tr("أضف هذا المفتاح في Google Authenticator / Authy / FreeOTP ثم أدخل الرمز المكوّن من 6 أرقام:", "Add this key to Google Authenticator / Authy / FreeOTP, then enter the 6-digit code:")}</p>
              <code className="break-all rounded-xl bg-black/50 p-3 text-center font-mono text-lg tracking-widest text-cyan-200" dir="ltr">{setup.secret}</code>
              <code className="break-all text-[10px] text-slate-500" dir="ltr">{setup.uri}</code>
              <input className="input text-center font-mono text-lg tracking-[0.5em]" dir="ltr" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
              <button className="btn-primary" onClick={confirmMfa}>{tr("تأكيد وتفعيل", "Confirm & enable")}</button>
            </div>
          ) : (
            <div>
              <p className="mb-3 text-sm text-slate-400">{tr("أضف طبقة حماية ثانية لحسابك (RFC 6238).", "Add a second factor to your account (RFC 6238).")}</p>
              <button className="btn-primary" onClick={startMfa}><Smartphone size={16} />{tr("تفعيل", "Set up")}</button>
            </div>
          )}
        </Card>

        <Card title={tr("تغيير كلمة المرور", "Change password")} icon={<KeyRound size={16} />}>
          <div className="grid gap-3">
            <Field label={tr("الحالية", "Current")}><input type="password" className="input" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} /></Field>
            <Field label={tr("الجديدة (10+ أحرف، 3 أنواع)", "New (10+ chars, 3 classes)")}><input type="password" className="input" value={pw.new} onChange={(e) => setPw({ ...pw, new: e.target.value })} /></Field>
            <Field label={tr("تأكيد", "Confirm")}><input type="password" className="input" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} /></Field>
            <button className="btn-primary" onClick={changePw}>{tr("تغيير", "Change")}</button>
          </div>
        </Card>
        <DeviceCard />
      </div>
    </div>
  );
}

function DeviceCard() {
  const { tr } = useI18n();
  const toast = useToast();
  const [, force] = useState(0);
  useEffect(() => onInstallChange(() => force((x) => x + 1)), []);
  const secure = window.isSecureContext;
  const notifyOn = notifyEnabled();
  return (
    <Card title={tr("التطبيق على هذا الجهاز", "App on this device")} icon={<MonitorSmartphone size={16} />} className="lg:col-span-2">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-sm text-white"><Download size={15} /> {tr("تثبيت AEGIS كتطبيق", "Install AEGIS as an app")}
            {isStandalone() && <Badge tone="ok">{tr("مثبّت", "installed")}</Badge>}</div>
          <p className="text-xs text-slate-400">{tr(
            "على الجوال (Android/iPhone) أو الحاسوب: أيقونة على الشاشة الرئيسية، نافذة مستقلة بلا شريط متصفح، ويفتح حتى بدون إنترنت (آخر واجهة محفوظة).",
            "Phone (Android/iPhone) or desktop: a home-screen icon, its own window without browser bars, and the shell opens offline.")}</p>
          {canInstall() ? (
            <button className="btn-primary" onClick={async () => { if (await install()) toast(tr("تم التثبيت", "Installed"), "ok"); }}>
              <Download size={15} /> {tr("تثبيت الآن", "Install now")}</button>
          ) : !isStandalone() && (
            <p className="text-xs text-amber-300/90">{secure ? tr(
              "إن لم يظهر زر التثبيت: Android/Chrome ← القائمة ⋮ ← «تثبيت التطبيق». iPhone/Safari ← مشاركة ← «إضافة إلى الشاشة الرئيسية».",
              "No button? Android/Chrome: menu ⋮ → “Install app”. iPhone/Safari: Share → “Add to Home Screen”.") : tr(
              "التثبيت يتطلب HTTPS: شغّل النشر العام (docker compose --profile public) ثم افتح الرابط https من الجوال.",
              "Installing needs HTTPS: run the public profile (docker compose --profile public) and open the https link on the phone.")}</p>
          )}
        </div>
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-sm text-white"><BellRing size={15} /> {tr("تنبيهات الهجمات على الجهاز", "Attack alerts on this device")}
            {notifyOn && <Badge tone="ok">{tr("مفعّلة", "on")}</Badge>}</div>
          <p className="text-xs text-slate-400">{tr(
            "إشعار نظام (مع اهتزاز على الجوال) لكل حدث عالي الخطورة: هجوم محظور، سقوط بوابة، حادثة جديدة.",
            "A system notification (with vibration on phones) for every high-severity event: blocked attack, gateway down, new incident.")}</p>
          {!notifySupported() ? <p className="text-xs text-slate-500">{tr("غير مدعوم في هذا المتصفح", "Not supported by this browser")}</p>
            : notifyOn ? <button className="btn-ghost" onClick={() => { disableNotify(); force((x) => x + 1); }}>{tr("إيقاف", "Turn off")}</button>
            : <button className="btn-primary" onClick={async () => {
                if (await enableNotify()) { toast(tr("تم تفعيل التنبيهات", "Alerts enabled"), "ok"); force((x) => x + 1); }
                else toast(tr("رفض المتصفح الإذن", "Permission denied"), "err");
              }}><BellRing size={15} /> {tr("تفعيل التنبيهات", "Enable alerts")}</button>}
        </div>
      </div>
    </Card>
  );
}
