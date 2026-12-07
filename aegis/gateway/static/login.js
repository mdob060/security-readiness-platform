(() => {
  const $ = (id) => document.getElementById(id);
  const T = {
    ar: { user: "اسم المستخدم", pass: "كلمة المرور", login: "تسجيل الدخول", show: "إظهار", hide: "إخفاء", sub: "بوابة التحقق صفرية الثقة", busy: "جارٍ التحقق…",
      bad: "اسم المستخدم أو كلمة المرور غير صحيحة", locked: (s) => `تم قفل الدخول مؤقتاً بسبب محاولات فاشلة. حاول بعد ${s} ثانية`, net: "تعذر الاتصال بالخادم",
      hint: "أول تشغيل: المستخدم <b>admin</b> وكلمة المرور موجودة في الملف <code>data/initial_admin_password.txt</code>. غيّرها بعد الدخول من صفحة «حسابي».", other: "EN" },
    en: { user: "Username", pass: "Password", login: "Sign in", show: "Show", hide: "Hide", sub: "Zero-trust verification gateway", busy: "Verifying…",
      bad: "Wrong username or password", locked: (s) => `Sign-in temporarily locked after failed attempts. Retry in ${s}s`, net: "Cannot reach the server",
      hint: "First run: user <b>admin</b>; the password is in <code>data/initial_admin_password.txt</code>. Change it after signing in (My account).", other: "ع" },
  };
  let lang = localStorage.getItem("aegis.lang") === "en" ? "en" : "ar";
  const apply = () => {
    const t = T[lang];
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-t]").forEach((el) => (el.textContent = t[el.dataset.t]));
    $("sub").textContent = t.sub;
    $("hint").innerHTML = t.hint;
    $("lang").textContent = t.other;
  };
  apply();
  $("lang").addEventListener("click", () => { lang = lang === "ar" ? "en" : "ar"; localStorage.setItem("aegis.lang", lang); apply(); });
  $("show").addEventListener("click", () => {
    const p = $("p"); const vis = p.type === "password";
    p.type = vis ? "text" : "password"; $("show").textContent = T[lang][vis ? "hide" : "show"];
  });
  fetch("/auth/me", { credentials: "same-origin" }).then((r) => { if (r.ok) location.replace("/"); }).catch(() => {});

  $("form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const t = T[lang];
    $("err").textContent = ""; $("go").disabled = true; $("go").textContent = t.busy;
    try {
      const r = await fetch("/auth/login", { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" },
        body: JSON.stringify({ username: $("u").value.trim(), password: $("p").value }) });
      const j = await r.json().catch(() => ({}));
      if (r.ok) { location.replace("/"); return; }
      $("err").textContent = r.status === 429 ? t.locked(j.retry_after_s || 60) : t.bad;
      $("p").value = ""; $("p").focus();
    } catch { $("err").textContent = t.net; }
    $("go").disabled = false; $("go").textContent = t.login;
  });
})();
