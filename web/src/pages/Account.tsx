import { useEffect, useState } from "react";
import { BellRing, Download, Fingerprint, KeyRound, MonitorSmartphone, QrCode, ShieldCheck, Smartphone, Trash2, UserCircle } from "lucide-react";
import QRCode from "qrcode";
import { canInstall, disableNotify, enableNotify, install, isStandalone, notifyEnabled, notifySupported, onInstallChange } from "../lib/device";
import { useI18n, useMe, useToast } from "../lib/hooks";
import { ago, api, del, post } from "../lib/api";
import { passkeySupported, registerPasskey } from "../lib/webauthn";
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
        <PasskeyCard />
        <PairPhoneCard />
        <DeviceCard />
      </div>
    </div>
  );
}

function PasskeyCard() {
  const { tr } = useI18n();
  const toast = useToast();
  const [creds, setCreds] = useState<{ id: number; name: string; created_at: number; last_used: number | null }[]>([]);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const supported = passkeySupported();

  const load = () => api("/api/webauthn/credentials").then((r) => setCreds(r.credentials)).catch(() => {});
  useEffect(() => { load(); }, []);

  const add = async () => {
    setBusy(true);
    try {
      await registerPasskey(name.trim() || tr("مفتاح مرور", "passkey"));
      setName("");
      toast(tr("تم تسجيل مفتاح المرور", "Passkey registered"));
      load();
    } catch (e: any) {
      toast(e?.message || tr("تعذّر التسجيل", "Registration failed"), "err");
    } finally {
      setBusy(false);
    }
  };
  const remove = async (id: number) => {
    try { await del(`/api/webauthn/credentials/${id}`); toast(tr("حُذف المفتاح", "Passkey removed"), "info"); load(); }
    catch (e: any) { toast(e?.message || "error", "err"); }
  };

  return (
    <Card
      title={tr("مفاتيح المرور (Passkeys)", "Passkeys (WebAuthn / FIDO2)")}
      icon={<Fingerprint size={16} />}
      className="lg:col-span-2"
      actions={creds.length ? <Badge tone="ok"><ShieldCheck size={10} />{tr(`${creds.length} مُسجّل`, `${creds.length} registered`)}</Badge> : <Badge tone="warn">{tr("لا يوجد", "none")}</Badge>}
    >
      <p className="mb-3 text-[12px] leading-relaxed text-slate-400">
        {tr("دخول بلا كلمة مرور مقاوم للتصيّد: يوقّع جهازك تحدّيًا من الخادم بمفتاح خاص لا يغادر الجهاز أبدًا. لا سرّ مشترك يُسرق أو يُعاد تشغيله.",
          "Phishing-resistant passwordless sign-in: your device signs a server challenge with a private key that never leaves it — no shared secret to steal or replay.")}
      </p>
      {!supported ? (
        <div className="rounded-lg border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-[12px] text-amber-200">
          {tr("هذا المتصفح لا يدعم WebAuthn.", "This browser does not support WebAuthn.")}
        </div>
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-end gap-2">
            <Field label={tr("اسم المفتاح", "Passkey name")}>
              <input className="input w-48" value={name} onChange={(e) => setName(e.target.value)} placeholder={tr("مثال: ماك بوك", "e.g. MacBook")} />
            </Field>
            <button className="btn-primary" onClick={add} disabled={busy}>
              <Fingerprint size={15} /> {busy ? "…" : tr("إضافة مفتاح مرور", "Add a passkey")}
            </button>
          </div>
          {creds.length > 0 && (
            <div className="space-y-2">
              {creds.map((c) => (
                <div key={c.id} className="flex items-center gap-3 rounded-lg border border-white/5 bg-white/[0.02] px-3 py-2">
                  <Fingerprint size={16} className="text-cyan-300" />
                  <div className="min-w-0 flex-1">
                    <div className="text-sm text-slate-100">{c.name}</div>
                    <div className="text-[11px] text-slate-500">
                      {tr("أُضيف", "added")} {ago(c.created_at)}
                      {c.last_used ? ` · ${tr("آخر استخدام", "last used")} ${ago(c.last_used)}` : ""}
                    </div>
                  </div>
                  <button className="text-slate-500 hover:text-rose-300" onClick={() => remove(c.id)} title={tr("حذف", "remove")}>
                    <Trash2 size={15} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </Card>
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

type MobileDevice = { id: number; name: string; platform: string; created_at: number; last_seen: number | null; last_ip: string | null; revoked: boolean };

/** Pair the AEGIS Responder mobile app: one-time QR (5 min), device-bound key, revocable from here. */
function PairPhoneCard() {
  const { tr } = useI18n();
  const toast = useToast();
  const [pair, setPair] = useState<{ code: string; expires_at: number; url: string } | null>(null);
  const [url, setUrl] = useState("");
  const [qr, setQr] = useState("");
  const [left, setLeft] = useState(0);
  const [devices, setDevices] = useState<MobileDevice[]>([]);
  const load = () => api<{ devices: MobileDevice[] }>("/api/mobile/devices").then((d) => setDevices(d.devices.filter((x) => !x.revoked))).catch(() => undefined);
  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    if (!pair) return;
    const t = setInterval(() => {
      const l = Math.max(0, Math.round(pair.expires_at - Date.now() / 1000));
      setLeft(l);
      if (!l) setPair(null);
    }, 500);
    return () => clearInterval(t);
  }, [pair]);
  useEffect(() => {
    if (!pair) return setQr("");
    const text = `aegis://pair?u=${encodeURIComponent(url.replace(/\/+$/, ""))}&c=${pair.code}`;
    QRCode.toDataURL(text, { margin: 1, width: 240, color: { dark: "#0b1220", light: "#ffffff" }, errorCorrectionLevel: "M" }).then(setQr);
  }, [pair, url]);

  const start = async () => {
    try {
      const r = await post<{ code: string; expires_at: number; url: string }>("/api/mobile/pair/start");
      setPair(r);
      setUrl(r.url);
    } catch (e: any) {
      toast(e.message, "err");
    }
  };
  const revoke = async (id: number) => {
    await del(`/api/mobile/devices/${id}`);
    toast(tr("تم إلغاء الجهاز", "Device revoked"), "ok");
    load();
  };
  const local = /\/\/(localhost|127\.)/.test(url);

  return (
    <Card title={tr("ربط تطبيق الجوال AEGIS Responder", "Pair the AEGIS Responder mobile app")} icon={<QrCode size={16} />} className="lg:col-span-2">
      <div className="grid gap-5 md:grid-cols-2">
        <div className="space-y-3">
          <p className="text-xs text-slate-400">{tr(
            "تطبيق الجوال منفصل ومخصّص للاستجابة الميدانية: تنبيهات فورية، موافقة على قرارات الوكيل، حظر IP، وإغلاق طوارئ. كل أمر منه موقّع بمفتاح P-256 لا يغادر الجوال.",
            "The mobile app is a separate on-call product: instant alerts, agent approvals, IP blocking and emergency lockdown. Every command is signed by a P-256 key that never leaves the phone.")}</p>
          {!pair ? (
            <button className="btn-primary" onClick={start}><QrCode size={15} /> {tr("إنشاء رمز ربط", "Create pairing code")}</button>
          ) : (
            <>
              <Field label={tr("عنوان البوابة كما يراه الجوال", "Gateway URL as the phone sees it")}>
                <input className="input" dir="ltr" value={url} onChange={(e) => setUrl(e.target.value)} />
              </Field>
              {local && <p className="text-xs text-amber-300/90">{tr(
                "هذا عنوان محلي لن يصل إليه الجوال: استبدله بعنوان الجهاز على الشبكة (مثل http://192.168.1.10:8080) أو بالنطاق العام.",
                "That is a local address the phone cannot reach: use this machine's LAN address (e.g. http://192.168.1.10:8080) or the public domain.")}</p>}
              <div className="text-sm">{tr("الرمز", "Code")}: <code className="text-cyan-300 tracking-widest">{pair.code}</code>
                <span className="text-xs text-slate-500"> · {tr("ينتهي خلال", "expires in")} {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}</span></div>
            </>
          )}
        </div>
        <div className="flex items-center justify-center">
          {qr ? <img src={qr} alt="pairing QR" className="rounded-xl bg-white p-2 size-56" />
            : <div className="size-56 rounded-xl border border-dashed border-slate-700 grid place-items-center text-slate-600"><QrCode size={48} /></div>}
        </div>
      </div>
      <div className="mt-5">
        <div className="text-sm text-white mb-2 flex items-center gap-2"><Smartphone size={15} />{tr("الأجهزة المرتبطة", "Paired devices")} <Badge>{devices.length}</Badge></div>
        {devices.length === 0 ? <p className="text-xs text-slate-500">{tr("لا توجد أجهزة", "No devices yet")}</p> : (
          <ul className="divide-y divide-slate-800">
            {devices.map((d) => (
              <li key={d.id} className="flex items-center justify-between py-2 text-sm">
                <div><div className="text-white">{d.name} <span className="text-xs text-slate-500">({d.platform})</span></div>
                  <div className="text-xs text-slate-500">{tr("آخر ظهور", "Last seen")}: {d.last_seen ? ago(d.last_seen) : "-"} {d.last_ip && `· ${d.last_ip}`}</div></div>
                <button className="btn-ghost text-red-300" onClick={() => revoke(d.id)}><Trash2 size={14} /> {tr("إلغاء", "Revoke")}</button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}
