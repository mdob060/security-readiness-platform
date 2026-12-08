(() => {
  const doc = document.getElementById("doc");
  const el = (tag, attrs = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) if (v != null) e.setAttribute(k, v);
    for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : String(k));
    return e;
  };
  const table = (head, rows) => el("table", {}, el("thead", {}, el("tr", {}, ...head.map((x) => el("th", {}, x)))), el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c) => el("td", {}, c))))));
  const t = (ts) => new Date(ts * 1000).toLocaleString("ar");
  const yes = (b, a = "ناجح", n = "فاشل") => el("span", { class: b ? "ok" : "bad" }, b ? a : n);
  document.getElementById("print").addEventListener("click", () => window.print());

  fetch("/aegis/report", { credentials: "same-origin" }).then((r) => {
    if (r.status === 401) { location.replace("/login"); throw new Error("auth"); }
    return r.json();
  }).then((R) => {
    const b = R.branding, s = R.status, ag = R.agent || { incidents: [], actions: [] };
    doc.replaceChildren(...[
      el("section", { class: "cover" },
        b.has_logo ? el("img", { src: "/branding/logo", alt: "" }) : null,
        el("div", { class: "muted" }, [b.university_ar, b.college_ar, b.department_ar].filter(Boolean).join(" — ")),
        el("h1", {}, b.project_title_ar), el("div", { class: "muted" }, b.project_title_en),
        el("p", { class: "meta" }, `إعداد: ${b.student_name_ar}${b.student_id ? ` (${b.student_id})` : ""} · إشراف: ${b.supervisor_ar} · ${b.year}`),
        el("p", { class: "meta" }, `تقرير الحالة الأمنية — أُنشئ في ${t(R.generated_at)} — إصدار AEGIS ${R.version}`)),

      el("h2", {}, "1. ملخص تنفيذي"),
      el("div", { class: "kpis" },
        el("div", { class: "kpi" }, el("b", {}, s.log.size), "مدخل في سجل الشفافية"),
        el("div", { class: "kpi" }, el("b", {}, s.log.integrity_ok ? "✔" : "✘"), "سلامة السجل"),
        el("div", { class: "kpi" }, el("b", {}, R.scenarios ? `${R.scenarios.passed}/${R.scenarios.total}` : "–"), "سيناريوهات اللجنة"),
        el("div", { class: "kpi" }, el("b", {}, R.security && R.security.checks ? `${R.security.score}/100` : "–"), "الفحص الأمني"),
        el("div", { class: "kpi" }, el("b", {}, ag.incidents.length), "حوادث تعامل معها الوكيل")),

      el("h2", {}, "2. حالة المزوّدين (Edges)"),
      table(["المزوّد", "قاطع الدائرة", "آخر سبب", "نجاح", "فشل", "أمني", "حكم BFT"],
        s.edges.map((e) => [e.name, e.breaker.state, e.breaker.last_reason || "–", e.breaker.totals.success, e.breaker.totals.failure, e.breaker.totals.security, e.monitor_verdict || "–"])),

      el("h2", {}, "3. مخزن المفاتيح الموثوقة"),
      table(["معرّف المفتاح", "الحالة", "الخوارزمية"], s.trust_store.map((k) => [k.kid, k.status, k.alg || "ed25519"])),

      el("h2", {}, "4. سيناريوهات الهجوم (العرض أمام اللجنة)"),
      R.scenarios ? table(["#", "السيناريو", "المتوقع", "الملاحظ", "ms", "النتيجة"], R.scenarios.scenarios.map((x, i) => [i + 1, x.title_ar,
        x.expected.ok ? `عبر ${x.expected.edge}${x.expected.reason ? ` / ${x.expected.reason}` : ""}` : "502",
        x.observed.ok ? `${x.observed.status} عبر ${x.observed.edge}` : "502", x.observed.total_ms, yes(x.passed)]))
        : el("p", { class: "muted" }, "لم تُشغّل بعد — شغّلها من صفحة «عرض اللجنة» ثم أعد فتح التقرير."),

      el("h2", {}, "5. قياس الأداء"),
      R.benchmark ? table(["السيناريو", "n", "المتوسط ms", "الوسيط ms", "P95 ms", "التوفر", "الكشف / الإيجابيات الكاذبة"],
        Object.entries(R.benchmark.scenarios).map(([k, v]) => [k, v.latency_ms.n, v.latency_ms.mean, v.latency_ms.median, v.latency_ms.p95,
          `${(v.availability * 100).toFixed(1)}%`, v.detected || v.false_positives || "–"]))
        : el("p", { class: "muted" }, "لم يُشغّل بعد."),
      R.benchmark ? el("p", { class: "muted" }, `البيئة: ${R.benchmark.environment.platform} · Python ${R.benchmark.environment.python} · ${R.benchmark.environment.timestamp}`) : null,

      el("h2", {}, "6. الفحص الأمني (محاكاة الهجمات)"),
      R.security && R.security.checks ? el("p", {}, `الدرجة ${R.security.score}/100 — صمد ${R.security.passed} من ${R.security.total} اختبار (${R.security.probes} محاولة هجوم).`) : el("p", { class: "muted" }, "لم يُشغّل بعد — من صفحة «الفحص الأمني»."),
      R.security && R.security.checks ? table(["الاختبار", "الفئة", "الخطورة", "النتيجة", "الدليل"], R.security.checks.map((c) => [c.title_ar, c.category, c.severity, yes(c.passed, "صمد", "ثغرة"), c.evidence.join(" · ")])) : null,

      el("h2", {}, "7. حوادث الوكيل الذكي"),
      el("p", {}, `مستوى الاستقلالية: ${ag.autonomy} · العقل: ${ag.brain === "claude" ? "Claude API" : "محرك القواعد المحلي"}. الوكيل لا يملك أي صلاحية على التحقق التشفيري (الدليل §6.8).`),
      ag.incidents.length ? table(["المعرّف", "الحادثة", "الخطورة", "الحالة", "العدد", "آخر خطوة"], ag.incidents.map((i) => [i.id, i.title_ar, i.severity, i.status, i.count, (i.timeline.at(-1) || {}).ar || "–"]))
        : el("p", { class: "muted" }, "لا توجد حوادث."),
      ag.actions.length ? table(["الوقت", "الإجراء", "الخطورة", "بواسطة", "الحالة"], ag.actions.map((a) => [t(a.ts), a.title_ar, a.risk, a.approved_by ? `${a.actor} (موافقة ${a.approved_by})` : a.actor, a.status])) : null,

      el("h2", {}, "8. رأس شجرة الشفافية الموقّع (STH)"),
      table(["الحقل", "القيمة"], ["tree_size", "root_hash", "timestamp", "log_id", "signature", "public_key"].map((k) => [k, el("span", { class: "mono" }, R.sth[k])])),
      el("p", { class: "muted" }, "يمكن لأي طرف التحقق من هذا التوقيع ومن إثباتات التضمين عبر /aegis/log/sth و /aegis/log/proof/{i}."),
    ].filter(Boolean));
  }).catch((e) => { if (e.message !== "auth") doc.textContent = `تعذر تحميل التقرير: ${e.message}`; });
})();
