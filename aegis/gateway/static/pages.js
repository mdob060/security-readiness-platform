/* AEGIS dashboard: shell (language, user, alerts) + Agent, Reports, Settings, Account, About pages. */
import { api, bad, badge, busy, fmt, h, ok, post, show, time, toast } from "./app.js";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/* ------------------------------------------------------------------ i18n */
const AR = {
  tagline: "معمارية صفرية الثقة متعددة المزوّدين", g_monitor: "المراقبة", g_security: "الأمن والتحقق", g_lab: "المختبر والاختبارات", g_admin: "الإدارة",
  v_overview: "لوحة المعلومات", v_agent: "الوكيل الذكي (AI)", v_console: "وحدة الطلبات", v_log: "سجل الشفافية", v_bft: "مراقبة BFT", v_ai: "تحليل الشذوذ",
  v_sw: "Service Worker", v_scenarios: "عرض اللجنة", v_bench: "قياس الأداء", v_vaccine: "Config Vaccine", v_reports: "التقارير والتصدير",
  v_settings: "الإعدادات", v_account: "الحساب والمستخدمون", v_about: "عن المشروع",
  p_req: "الطلبات", p_ok: "موثّقة", p_fo: "تحويل", p_fc: "مرفوضة", p_log: "السجل", logout: "خروج", alerts: "التنبيهات", mark_read: "تعليم الكل كمقروء",
  agent_title: "وكيل AEGIS الأمني", agent_sub: "يراقب المنصة، يفتح الحوادث، يحقق فيها، وينفذ إجراءات الاستجابة بنفسه. لا يستطيع المساس بالتحقق التشفيري أو المفاتيح الموثوقة.",
  autonomy: "مستوى الاستقلالية", chat: "تحدث مع الوكيل", clear: "مسح", send: "إرسال", pending: "بانتظار موافقتك", incidents: "الحوادث",
  actions: "إجراءات الوكيل (مسجّلة في سجل التدقيق)", toolbox: "صندوق الأدوات والضوابط", t_time: "الوقت", t_action: "الإجراء", t_risk: "الخطورة", t_by: "بواسطة", t_status: "الحالة",
  rep_title: "تقرير قابل للطباعة", rep_sub: "تقرير كامل (الهوية، الوضع الأمني، السيناريوهات، الأداء، حوادث الوكيل، رأس الشجرة الموقّع) جاهز للطباعة أو الحفظ PDF.",
  rep_open: "فتح التقرير", exp_title: "تصدير البيانات", exp_sub: "أدلة خام لملحق تقرير التخرج.", exp_log: "سجل الشفافية (JSONL)", exp_scen: "السيناريوهات (CSV)",
  exp_bench: "قياس الأداء (JSON)", exp_note: "تصدير السيناريوهات والأداء متاح بعد تشغيلهما.",
  set_title: "إعدادات التشغيل", set_sub: "تُطبّق فوراً (حتى إعادة التشغيل). التحقق نفسه غير قابل للتعديل هنا - هذا مقصود بالتصميم.",
  s_timeout: "مهلة المزوّد (ثانية)", s_hedge: "تأخير الطلب الاحتياطي (ms، 0 = معطّل)", s_breaker: "مدة قاطع الدائرة (ثانية)", s_security: "مدة العزل بعد التزوير (ثانية)",
  s_strict: "حداثة صارمة (رفض التواقيع المنتهية)", save: "حفظ", add: "إضافة",
  acc_pw: "تغيير كلمة المرور", acc_cur: "كلمة المرور الحالية", acc_new: "كلمة المرور الجديدة (8 أحرف و3 أنواع على الأقل)", acc_new2: "تأكيد كلمة المرور الجديدة",
  acc_add: "إضافة مستخدم", acc_uname: "اسم المستخدم", acc_dname: "الاسم الظاهر", acc_pass: "كلمة المرور", acc_role: "الصلاحية", acc_users: "المستخدمون والجلسات النشطة",
  acc_created: "تاريخ الإنشاء", acc_sessions: "الجلسات",
  v_scan: "الفحص الأمني", scan_title: "محاكاة الهجمات على AEGIS نفسه", scan_run: "ابدأ الفحص",
  scan_sub: "يلعب دور المهاجم: تجاوز الدخول، حقن SQL، XSS، CSRF، تخمين كلمات المرور، اجتياز المسارات، ترويسات الأمان، تسريب الأسرار. يبلّغ عن النتائج ولا يعدّل الكود تلقائياً.",
};
const H2_AR = {
  "Edge providers (lab control)": "مزوّدو المحتوى (تحكم المختبر)",
  "Topology": "مخطط المعمارية", "Gateway latency, last 60 requests": "زمن البوابة لآخر 60 طلب", "Recent decisions": "آخر القرارات",
  "Send a request through AEGIS": "أرسل طلباً عبر AEGIS", "Verified page preview": "معاينة الصفحة الموثّقة",
  "Committee demonstration (guide §10 and §14)": "العرض أمام اللجنة (الدليل §10 و§14)", "Measured benchmark": "قياس الأداء الفعلي",
  "Signed tree head": "رأس الشجرة الموقّع", "Inclusion proof": "إثبات التضمين", "Latest entries": "آخر المدخلات",
  "Independent monitoring: 7 nodes, quorum certificates": "مراقبة مستقلة: 7 عقد وشهادات نصاب", "Edge configuration candidate": "إعدادات مرشّحة للمزوّد",
  "Pipeline result": "نتيجة خط الفحص", "AI security intelligence (advisory only)": "تحليل ذكي استشاري (بلا صلاحية قرار)",
  "Browser self-healing (Service Worker)": "الإصلاح الذاتي في المتصفح", "Service Worker events": "أحداث Service Worker",
};
const EN_DEFAULT = new Map();
let LANG = localStorage.getItem("aegis.lang") === "en" ? "en" : "ar";
const tr = (k, en) => (LANG === "ar" ? AR[k] || en : en);

function applyLang() {
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === "ar" ? "rtl" : "ltr";
  $$("[data-i18n]").forEach((el) => {
    if (!EN_DEFAULT.has(el)) EN_DEFAULT.set(el, el.textContent);
    el.textContent = tr(el.dataset.i18n, EN_DEFAULT.get(el));
  });
  $$("main h2, main h3").forEach((el) => {
    if (el.dataset.i18n || el.closest("#about")) return;
    if (!EN_DEFAULT.has(el)) EN_DEFAULT.set(el, el.textContent);
    const en = EN_DEFAULT.get(el);
    el.textContent = LANG === "ar" ? H2_AR[en] || en : en;
  });
  $("#btn-lang").textContent = LANG === "ar" ? "EN" : "ع";
  const active = $("#tabs button.active span");
  if (active) $("#view-title").textContent = active.textContent;
  renderAgent(); renderAbout(); if (SCAN) renderScan();
  document.dispatchEvent(new CustomEvent("aegis:lang", { detail: LANG }));
}
$("#btn-lang").addEventListener("click", () => { LANG = LANG === "ar" ? "en" : "ar"; localStorage.setItem("aegis.lang", LANG); applyLang(); });

/* ------------------------------------------------------------------ user */
let ME = null;
async function loadMe() {
  ME = await api("/auth/me");
  $("#user-name").textContent = ME.display_name || ME.username;
  $("#user-role").textContent = ME.role === "admin" ? (LANG === "ar" ? "مسؤول" : "admin") : (LANG === "ar" ? "مشاهد" : "viewer");
  $("#avatar").textContent = (ME.display_name || ME.username).slice(0, 1).toUpperCase();
  document.body.classList.toggle("is-viewer", ME.role !== "admin");
}
$("#btn-logout").addEventListener("click", async () => {
  await fetch("/auth/logout", { method: "POST", credentials: "same-origin" });
  sessionStorage.removeItem("aegis.splashSeen");
  location.replace("/welcome");
});

/* ------------------------------------------------------------------ alerts */
let lastSeen = +(localStorage.getItem("aegis.alertsSeen") || 0);
let lastPolled = Date.now() / 1000 - 5;
let ALERTS = [];
async function pollAlerts() {
  try {
    const list = await api("/aegis/alerts?limit=50");
    const fresh = list.filter((a) => a.ts > lastPolled);
    if (list.length) lastPolled = Math.max(lastPolled, list[0].ts);
    fresh.slice(0, 3).forEach((a) => toast(`${a.title} — ${a.detail}`, a.severity === "critical" ? "crit" : "warn"));
    ALERTS = list;
    const unread = list.filter((a) => a.ts > lastSeen).length;
    $("#alert-count").hidden = !unread;
    $("#alert-count").textContent = unread > 99 ? "99+" : unread;
    renderAlertList();
  } catch { /* ignore */ }
}
function renderAlertList() {
  $("#alert-list").replaceChildren(...(ALERTS.length ? ALERTS.slice(0, 30).map((a) => h("li", { class: a.ts > lastSeen ? "unread" : "" },
    a.severity === "critical" ? bad(a.kind) : badge("warn", a.kind, "!"), h("b", {}, a.title), h("div", { class: "muted" }, `${time(a.ts)} · ${a.detail}`)))
    : [h("li", { class: "muted" }, LANG === "ar" ? "لا توجد تنبيهات" : "No alerts")]));
}
$("#btn-alerts").addEventListener("click", () => { $("#alert-panel").hidden = !$("#alert-panel").hidden; });
$("#btn-alerts-clear").addEventListener("click", () => {
  lastSeen = Date.now() / 1000; localStorage.setItem("aegis.alertsSeen", lastSeen);
  $("#alert-count").hidden = true; renderAlertList();
});

/* ------------------------------------------------------------------ agent */
let AGENT = null;
const RISK = { read: ["muted", "قراءة", "read"], low: ["info", "منخفضة", "low"], high: ["warn", "عالية", "high"] };
const riskBadge = (r) => badge(RISK[r][0], LANG === "ar" ? RISK[r][1] : RISK[r][2]);
const LEVELS = { observe: ["مراقبة فقط", "Observe", "كل إجراء يحتاج موافقتك", "every action needs approval"],
  assist: ["مساعد", "Assist", "ينفّذ منخفض الخطورة وحده، ويطلب موافقتك للعالي", "runs low-risk itself; asks for high-risk"],
  autonomous: ["مستقل", "Autonomous", "ينفّذ كل الإجراءات المسموحة وحده", "runs every allowed action itself"] };
const STATUS_AR = { open: "مفتوحة", contained: "محتواة", awaiting_approval: "بانتظار موافقة", resolved: "محلولة", done: "تم", error: "خطأ", denied: "مرفوض", pending_approval: "بانتظار موافقة" };
const st = (s) => (LANG === "ar" ? STATUS_AR[s] || s : s.replace("_", " "));
const stBadge = (s) => badge({ resolved: "good", done: "good", contained: "info", open: "crit", error: "crit", denied: "crit" }[s] || "warn", st(s));

async function loadAgent() {
  try { AGENT = await api("/aegis/agent"); } catch { return; }
  const n = AGENT.pending.length;
  $("#nav-pending").hidden = !n; $("#nav-pending").textContent = n;
  const open = AGENT.incidents.filter((i) => i.status !== "resolved").length;
  $("#p-agent").textContent = `${LANG === "ar" ? "الوكيل" : "Agent"}: ${open ? `${open} ⚠` : "✓"}`;
  $("#p-agent").className = `pill ${open ? "pill-warn" : ""}`;
  if ($("#view-agent").classList.contains("active")) renderAgent();
}

function renderAgent() {
  if (!AGENT) return;
  const A = AGENT, ar = LANG === "ar";
  $("#agent-badges").replaceChildren(...[
    A.enabled ? ok(ar ? "يعمل" : "running") : bad(ar ? "متوقف" : "disabled"),
    badge("info", A.brain === "claude" ? `${ar ? "العقل" : "brain"}: Claude (${A.model})` : `${ar ? "العقل" : "brain"}: ${ar ? "محرك قواعد محلي" : "local rules engine"}`),
    A.llm_error ? badge("warn", A.llm_error.slice(0, 60), "!") : null,
    badge("muted", `${ar ? "آخر فحص" : "last check"} ${A.last_tick ? time(A.last_tick) : "–"}`)].filter(Boolean));
  $("#autonomy").replaceChildren(...A.levels.map((l) => h("button", {
    class: l === A.autonomy ? "on" : "", title: ar ? LEVELS[l][2] : LEVELS[l][3],
    onclick: (ev) => busy(ev.target, async () => { await post("/aegis/agent/autonomy", { level: l }); await loadAgent(); renderAgent(); }),
  }, ar ? LEVELS[l][0] : LEVELS[l][1])));
  $("#agent-pending").replaceChildren(...(A.pending.length ? A.pending.map((p) => h("div", { class: "approval" },
    h("div", {}, h("b", {}, ar ? p.title_ar : p.title_en), " ", riskBadge(p.risk), h("div", { class: "muted mono" }, `${JSON.stringify(p.args)} · ${p.reason} · ${p.actor}`)),
    h("div", { class: "row admin-only" },
      h("button", { class: "btn primary", onclick: (ev) => busy(ev.target, async () => { const r = await post(`/aegis/agent/approve/${p.id}`); toast(`${ar ? "تم التنفيذ" : "Executed"}: ${r.status}`, r.status === "done" ? "good" : "warn"); await loadAgent(); renderAgent(); }) }, ar ? "موافقة وتنفيذ" : "Approve & run"),
      h("button", { class: "btn", onclick: (ev) => busy(ev.target, async () => { await post(`/aegis/agent/reject/${p.id}`); await loadAgent(); renderAgent(); }) }, ar ? "رفض" : "Reject"))))
    : [h("p", { class: "muted" }, ar ? "لا شيء بانتظار موافقتك." : "Nothing waiting for you.")]));
  $("#agent-incidents").replaceChildren(...(A.incidents.length ? A.incidents.slice(0, 12).map((i) => h("details", { class: `incident ${i.severity}`, open: i.status !== "resolved" ? true : null },
    h("summary", {}, stBadge(i.status), " ", h("b", {}, ar ? i.title_ar : i.title_en), h("span", { class: "muted" }, ` · ${i.id} · ×${i.count} · ${time(i.updated)}`)),
    h("ul", { class: "timeline" }, ...i.timeline.map((t) => h("li", {}, badge(t.kind === "action" ? "info" : t.kind === "resolve" ? "good" : t.kind === "detect" ? "crit" : "muted", t.kind), h("span", {}, `${time(t.ts)} — ${ar ? t.ar : t.en}`))))))
    : [h("p", { class: "muted" }, ar ? "لا حوادث. جرّب تفعيل وضع تزوير على أحد المزوّدين من لوحة المعلومات ثم أرسل طلبات." : "No incidents. Try a tamper mode on an edge in Overview, then send traffic.")]));
  $("#agent-actions").replaceChildren(...A.actions.slice(0, 25).map((a) => h("tr", {}, h("td", {}, time(a.ts)),
    h("td", {}, ar ? a.title_ar : a.title_en, h("div", { class: "muted mono" }, Object.keys(a.args).length ? JSON.stringify(a.args) : "")),
    h("td", {}, riskBadge(a.risk)), h("td", { class: "mono" }, a.approved_by ? `${a.actor} ✔${a.approved_by}` : a.actor), h("td", {}, stBadge(a.status)))));
  $("#agent-tools").replaceChildren(
    h("table", {}, h("tbody", {}, ...A.tools.map((t) => h("tr", {}, h("td", {}, ar ? t.title_ar : t.title_en), h("td", {}, riskBadge(t.risk)), h("td", { class: "muted" }, t.description))))),
    h("p", {}, h("b", {}, ar ? "ممنوع على الوكيل بالتصميم (لا توجد أدوات لها): " : "Impossible for the agent by design (no such tools): ")),
    h("ul", {}, ...A.forbidden.map((f) => h("li", { class: "muted" }, `✕ ${f}`))));
  const chips = ar ? ["ما حالة المنصة؟", "هل هناك هجمات؟", "افحص المزوّدين", "افحص الثغرات", "تحقق من السجل", "حلّل الشذوذ", "أعطني تقريراً", "شغّل سيناريوهات الهجوم"]
    : ["status", "any attacks?", "probe edges", "security scan", "check the log", "analyse anomalies", "report", "run scenarios"];
  $("#chat-chips").replaceChildren(...chips.map((c) => h("button", { class: "chip", type: "button", onclick: () => sendChat(c) }, c)));
  $("#chat-input").placeholder = ar ? "اكتب سؤالك أو أمرك… (مثال: اعزل edge-a لمدة 10 دقائق)" : "Ask or instruct… (e.g. isolate edge-a 10 min)";
}

let CHAT = [];
function renderChat() {
  const log = $("#chat-log");
  log.replaceChildren(...(CHAT.length ? CHAT.map((m) => h("div", { class: `msg ${m.role}` },
    h("div", { class: "bubble" }, m.text),
    m.actions && m.actions.length ? h("div", { class: "acts" }, ...m.actions.map((a) => h("span", {}, stBadge(a.status), " ", a.title))) : null,
    h("div", { class: "meta" }, time(m.ts))))
    : [h("div", { class: "muted", style: "padding:20px;text-align:center" }, LANG === "ar" ? "مرحباً، أنا وكيل AEGIS. اسألني عن حالة المنصة أو اطلب مني تنفيذ إجراء." : "Hi, I'm the AEGIS agent. Ask about the platform or tell me what to do.")]));
  log.scrollTop = log.scrollHeight;
}
async function loadChat() { const r = await api("/aegis/agent/chat"); CHAT = r.messages; renderChat(); }
async function sendChat(text) {
  text = text.trim(); if (!text) return;
  CHAT.push({ role: "user", text, ts: Date.now() / 1000 });
  CHAT.push({ role: "agent", text: "…", ts: Date.now() / 1000, typing: true });
  renderChat();
  $("#chat-input").value = "";
  try {
    const r = await post("/aegis/agent/chat", { message: text });
    CHAT.pop(); CHAT.push({ role: "agent", text: r.reply, actions: r.actions, ts: Date.now() / 1000 });
  } catch (e) { CHAT.pop(); CHAT.push({ role: "agent", text: `⚠ ${e.message}`, ts: Date.now() / 1000 }); }
  renderChat(); loadAgent();
}
$("#chat-form").addEventListener("submit", (ev) => { ev.preventDefault(); sendChat($("#chat-input").value); });
$("#chat-clear").addEventListener("click", async () => { await api("/aegis/agent/chat", { method: "DELETE" }); CHAT = []; renderChat(); });

/* ------------------------------------------------------------------ security scan */
const SEV = { critical: "crit", high: "warn", medium: "info", low: "muted" };
const SEV_AR = { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة" };
let SCAN = null;
function renderScan() {
  const out = $("#scan-out"), ar = LANG === "ar";
  if (!SCAN || !SCAN.checks) { out.replaceChildren(h("p", { class: "muted" }, ar ? "لم يُشغّل الفحص بعد." : "Not run yet.")); return; }
  const r = SCAN;
  out.replaceChildren(
    h("div", { class: "scan-score" },
      h("div", { class: `ring ${r.score === 100 ? "good" : r.score >= 70 ? "warn" : "crit"}` }, h("b", {}, r.score), h("small", {}, "/100")),
      h("div", {}, h("div", {}, r.passed === r.total ? ok(ar ? `${r.passed}/${r.total} صمدت` : `${r.passed}/${r.total} held`) : bad(ar ? `${r.total - r.passed} ثغرة` : `${r.total - r.passed} finding(s)`)),
        h("div", { class: "muted" }, ar ? `${r.probes} محاولة هجوم خلال ${fmt(r.duration_ms, 0)} ms · ${time(r.generated_at)}` : `${r.probes} attack probes in ${fmt(r.duration_ms, 0)} ms · ${time(r.generated_at)}`))),
    h("table", {}, h("thead", {}, h("tr", {}, ...(ar ? ["الاختبار", "الفئة", "الخطورة", "النتيجة", "الدليل"] : ["Check", "Category", "Severity", "Result", "Evidence"]).map((t) => h("th", {}, t)))),
      h("tbody", {}, ...r.checks.map((c) => h("tr", {},
        h("td", {}, ar ? c.title_ar : c.title_en), h("td", { class: "mono" }, c.category),
        h("td", {}, badge(SEV[c.severity], ar ? SEV_AR[c.severity] : c.severity)),
        h("td", {}, c.passed ? ok(ar ? "صمد" : "held") : bad(ar ? "ثغرة" : "VULNERABLE")),
        h("td", { class: "muted" }, c.evidence.join(" · "), !c.passed && c.fix ? h("div", {}, `↳ ${c.fix}`) : null))))),
    h("p", { class: "muted" }, ar ? "كل خطوة مسجلة في سجل الشفافية (security_scan_started / finished). محاولات الفحص تأتي من عنوان مخصص فلا تقفل أي مستخدم حقيقي."
      : "Logged in the transparency log (security_scan_started / finished). Probes come from a reserved address so no real user is locked out."));
}
async function loadScan() { SCAN = await api("/aegis/security/scan").catch(() => null); renderScan(); }
$("#btn-scan").addEventListener("click", (ev) => busy(ev.target, async () => {
  $("#scan-out").textContent = LANG === "ar" ? "جارٍ الهجوم على التطبيق…" : "Attacking the application…";
  SCAN = await post("/aegis/security/scan"); renderScan();
  toast(`${LANG === "ar" ? "الفحص الأمني" : "Security scan"}: ${SCAN.score}/100`, SCAN.score === 100 ? "good" : "warn");
}));

/* ------------------------------------------------------------------ settings */
async function loadSettings() {
  const s = await api("/aegis/settings");
  const f = $("#settings-form");
  for (const [k, v] of Object.entries(s)) { const el = f.elements[k]; if (!el) continue; if (el.type === "checkbox") el.checked = !!v; else el.value = v; }
}
$("#settings-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  busy(ev.submitter || ev.target, async () => {
    const f = ev.target, body = {};
    for (const el of f.elements) { if (!el.name) continue; body[el.name] = el.type === "checkbox" ? el.checked : +el.value; }
    const r = await api("/aegis/settings", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (r.detail) throw new Error(JSON.stringify(r.detail));
    $("#settings-msg").textContent = LANG === "ar" ? "✓ حُفظت" : "✓ saved"; toast(LANG === "ar" ? "حُفظت الإعدادات" : "Settings saved", "good");
  });
});

/* ------------------------------------------------------------------ account */
async function formPost(url, body) {
  const r = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : j.error || JSON.stringify(j.detail || j));
  return j;
}
$("#pw-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  busy(ev.submitter || f, async () => {
    if (f.elements.new_password.value !== f.elements.confirm.value) throw new Error(LANG === "ar" ? "كلمتا المرور غير متطابقتين" : "Passwords do not match");
    await formPost("/auth/password", { current_password: f.elements.current_password.value, new_password: f.elements.new_password.value });
    f.reset(); $("#pw-msg").textContent = "✓"; toast(LANG === "ar" ? "تم تغيير كلمة المرور" : "Password changed", "good");
  });
});
$("#user-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  busy(ev.submitter || f, async () => {
    await formPost("/aegis/users", Object.fromEntries(new FormData(f)));
    f.reset(); toast(LANG === "ar" ? "أُضيف المستخدم" : "User added", "good"); loadUsers();
  });
});
async function loadUsers() {
  if (!ME || ME.role !== "admin") return;
  const r = await api("/aegis/users");
  const count = (u) => r.sessions.filter((s) => s.username === u).length;
  $("#users-body").replaceChildren(...r.users.map((u) => h("tr", {}, h("td", { class: "mono" }, u.username), h("td", {}, u.display_name || "–"),
    h("td", {}, badge(u.role === "admin" ? "info" : "muted", u.role)), h("td", {}, u.created ? new Date(u.created * 1000).toLocaleDateString() : "–"),
    h("td", { class: "num" }, count(u.username)),
    h("td", {}, u.username === ME.username ? "" : h("button", { class: "btn danger", onclick: (ev) => busy(ev.target, async () => {
      if (!confirm(`${LANG === "ar" ? "حذف" : "Delete"} ${u.username}?`)) return;
      await api(`/aegis/users/${encodeURIComponent(u.username)}`, { method: "DELETE" }); loadUsers();
    }) }, LANG === "ar" ? "حذف" : "Delete")))));
}

/* ------------------------------------------------------------------ about */
let BRAND = null;
function renderAbout() {
  if (!BRAND) return;
  const b = BRAND, ar = LANG === "ar";
  const pick = (k) => (ar ? b[`${k}_ar`] || b[`${k}_en`] : b[`${k}_en`] || b[`${k}_ar`]) || "–";
  $("#side-foot").replaceChildren(h("div", {}, pick("student_name")), h("small", {}, pick("university")));
  const row = (k, v) => [h("dt", {}, k), h("dd", {}, v || "–")];
  $("#about").replaceChildren(h("div", {},
    b.has_logo ? h("img", { src: "/branding/logo", alt: "", class: "about-logo" }) : null,
    h("h2", {}, pick("project_title")),
    h("p", { class: "sub" }, ar ? `مشروع تخرج ${b.year}` : `Graduation project ${b.year}`),
    h("dl", { class: "kv" },
      ...row(ar ? "الطالب" : "Student", `${pick("student_name")}${b.student_id ? ` (${b.student_id})` : ""}`),
      ...row(ar ? "الجامعة" : "University", pick("university")),
      ...row(ar ? "الكلية / القسم" : "College / department", [b.college_ar, b.department_ar].filter(Boolean).join(" — ")),
      ...row(ar ? "المشرف" : "Supervisor", pick("supervisor"))),
    h("h3", {}, ar ? "ما الذي يقدمه النظام" : "What the system does"),
    h("ul", {}, ...(ar ? [
      "كل استجابة من مزوّدي CDN تُتحقق بتوقيع Ed25519 وتجزئة SHA-256 (RFC 9421 / RFC 9530) قبل أن تصل للمستخدم.",
      "عند التزوير أو التعطل: تحويل فوري لمزوّد آخر، وإن لم توجد استجابة موثّقة يُرفض الطلب بأمان (fail-closed).",
      "كل قرار يُسجّل في سجل شفافية Merkle (RFC 9162) مع إثباتات تضمين واتساق ورأس شجرة موقّع.",
      "مراقبة بيزنطية مستقلة (7 عقد، f=2) بشهادات نصاب، وخط Config Vaccine للإعدادات مع canary وتراجع تلقائي.",
      "وكيل ذكاء اصطناعي يدير الاستجابة للحوادث ضمن أدوات محددة وموافقة بشرية للإجراءات عالية الخطورة، مع تسجيل كل شيء.",
    ] : [
      "Every CDN response is verified (Ed25519 signature + SHA-256 digest, RFC 9421 / RFC 9530) before reaching the user.",
      "On forgery or outage: instant failover; with no verified response the request fails closed.",
      "Every decision goes into an RFC 9162 Merkle transparency log with inclusion/consistency proofs and a signed tree head.",
      "Independent Byzantine monitoring (7 nodes, f=2) with quorum certificates; Config Vaccine pipeline with canary and auto-rollback.",
      "An AI agent runs incident response with allowlisted tools, human approval for high-risk actions, and full audit.",
    ]).map((t) => h("li", {}, t))),
    h("p", { class: "muted" }, ar ? "لتعديل هذه البيانات: حرّر الملف config/branding.json وضع شعارك باسم config/logo.png ثم أعد تحميل الصفحة."
      : "To change these details edit config/branding.json (and add config/logo.png), then reload.")));
}

/* ------------------------------------------------------------------ boot */
document.addEventListener("aegis:view", (e) => {
  const v = e.detail;
  if (v === "agent") { loadAgent().then(renderAgent); loadChat(); }
  if (v === "settings") loadSettings();
  if (v === "scan") loadScan();
  if (v === "account") loadUsers();
});
(async () => {
  await loadMe().catch(() => {});
  BRAND = await api("/aegis/branding").catch(() => null);
  applyLang();
  show(location.hash.slice(1) || "overview");
  loadAgent(); pollAlerts();
  setInterval(loadAgent, 3000);
  setInterval(pollAlerts, 4000);
})();
