(() => {
  const $ = (id) => document.getElementById(id);
  const T = {
    ar: { student: "إعداد الطالب", university: "الجامعة", supervisor: "إشراف", skip: "تخطي ←", left: (s) => `ينتقل إلى تسجيل الدخول خلال ${s} ثانية`, sub: (y) => `مشروع التخرج ${y}` },
    en: { student: "Prepared by", university: "University", supervisor: "Supervised by", skip: "Skip →", left: (s) => `Continuing to sign-in in ${s}s`, sub: (y) => `Graduation Project ${y}` },
  };
  const lang = localStorage.getItem("aegis.lang") === "en" ? "en" : "ar";
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  const t = T[lang];
  const go = () => { sessionStorage.setItem("aegis.splashSeen", "1"); location.replace("/login"); };
  $("skip").textContent = t.skip;
  $("skip").addEventListener("click", go);
  document.querySelectorAll("[data-k]").forEach((el) => (el.textContent = t[el.dataset.k]));

  fetch("/aegis/branding").then((r) => r.json()).catch(() => ({})).then((b) => {
    const pick = (k) => (lang === "en" ? b[k + "_en"] || b[k + "_ar"] : b[k + "_ar"] || b[k + "_en"]) || "";
    const other = (k) => (lang === "en" ? b[k + "_ar"] : b[k + "_en"]) || "";
    $("title").textContent = pick("project_title");
    $("subtitle").textContent = t.sub(b.year || "");
    $("student").textContent = pick("student_name");
    $("student-s").textContent = [other("student_name"), b.student_id].filter(Boolean).join(" · ");
    $("university").textContent = pick("university");
    $("university-s").textContent = [b.college_ar, b.department_ar].filter(Boolean).join(" — ");
    $("supervisor").textContent = pick("supervisor");
    $("supervisor-s").textContent = other("supervisor");
    document.title = `AEGIS — ${pick("project_title")}`;
    if (b.has_logo) { $("logo").src = "/branding/logo"; $("logo").hidden = false; $("shield").style.display = "none"; }

    const total = Number.isFinite(b.splash_seconds) ? b.splash_seconds : 20;
    if (total <= 0) return go();
    const start = performance.now();
    const tick = () => {
      const el = (performance.now() - start) / 1000;
      $("bar").style.width = Math.min(100, (el / total) * 100) + "%";
      $("count").textContent = t.left(Math.max(0, Math.ceil(total - el)));
      if (el >= total) return go();
      setTimeout(tick, 250);
    };
    tick();
  });
})();
