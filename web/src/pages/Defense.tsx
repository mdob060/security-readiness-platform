import { useState } from "react";
import { Link } from "react-router-dom";
import { ChevronDown, GraduationCap } from "lucide-react";
import { usePoll, useI18n } from "../lib/hooks";
import { Card, PageHeader } from "../components/ui";
import { fmtMetric } from "./Experiments";

type QA = { q_ar: string; q_en: string; a_ar: string; a_en: string; link?: string; demo_ar?: string; demo_en?: string };

const QAS: QA[] = [
  {
    q_ar: "ما المشكلة الأساسية التي يحلها AEGIS، ولماذا لا يكفي الاعتماد على مزوّد CDN واحد؟",
    q_en: "What core problem does AEGIS solve, and why is one CDN provider not enough?",
    a_ar: "مزوّد CDN واحد هو نقطة فشل واحدة (تعطّل عالمي يُسقط الموقع) ونقطة ثقة واحدة (أي حافة مخترقة أو خطأ إعدادات يمكنه تعديل المحتوى دون أن يلاحظ أحد). AEGIS يزيل الاثنين: محتوى موقّع من الأصل يُتحقَّق منه عند البوابة (ثقة صفرية بالحواف)، وحافتان مستقلتان مع تحويل تلقائي، وثلاث بوابات بدل واحدة — إضافة إلى حماية تطبيقات وشبكات كل مؤسسة (WAF، ماسح ثغرات مع ترقيع افتراضي، وكيل SOC).",
    a_en: "A single CDN is a single point of failure (a global outage takes the site down) and a single point of trust (a compromised edge or bad config can alter content unnoticed). AEGIS removes both: origin-signed content verified at the gateway (zero trust in edges), two independent edges with automatic failover, and three gateways instead of one — plus per-tenant application and network protection (WAF, scanner with virtual patching, SOC agent).",
    link: "/cdn",
  },
  {
    q_ar: "ما الفرق بين Multi-CDN و Multi-Gateway في تصميمك؟",
    q_en: "What is the difference between Multi-CDN and Multi-Gateway in your design?",
    a_ar: "Multi-CDN يحمي مسار المحتوى من الأصل إلى البوابة (الحواف edge-a و edge-b غير موثوقة ويُتحقَّق من كل استجابة منها). Multi-Gateway يحمي نقطة الدخول نفسها: HAProxy أمام gw-1 (نشطة) و gw-2 و gw-3 (احتياطيتان)، تتشارك الحالة في PostgreSQL. الأول يعالج النزاهة والتوفر لدى المزوّد، والثاني يعالج توفر نظامنا نحن.",
    a_en: "Multi-CDN protects the content path origin → gateway (edge-a and edge-b are untrusted and every response is verified). Multi-Gateway protects our own entry point: HAProxy in front of gw-1 (active) and gw-2/gw-3 (standbys) sharing state in PostgreSQL. The first handles provider integrity/availability, the second handles our own availability.",
    link: "/cluster",
  },
  {
    q_ar: "كيف يقرر الـ Gateway أي Edge يستخدم؟",
    q_en: "How does the gateway decide which edge to use?",
    a_ar: "ترتيب أولوية ثابت (edge-a ثم edge-b) مع قاطع دائرة (Circuit Breaker) لكل حافة: closed ← open بعد فشل متكرر أو فوراً عند خرق أمني (تلاعب/توقيع خاطئ) ← half-open بعد مهلة لتجربة طلب واحد. الحافة المفتوحة تُتخطى، والمعزولة بقرار BFT أو الوكيل لا تُستخدم حتى يُفرج عنها يدوياً. يمكن تفعيل hedging لإرسال طلب ثانٍ بعد مهلة.",
    a_en: "A fixed priority order (edge-a then edge-b) plus a circuit breaker per edge: closed → open after repeated failures or immediately on a security violation (tamper/bad signature) → half-open after a cool-down to try one request. Open edges are skipped; edges isolated by the BFT monitor or the agent stay out until released. Optional hedging sends a second request after a delay.",
  },
  {
    q_ar: "كيف يكتشف النظام أن Edge أرسل محتوى تم التلاعب به؟",
    q_en: "How does the system detect that an edge sent tampered content?",
    a_ar: "الأصل يحسب Content-Digest (SHA-256، RFC 9530) للجسم ويوقّع الترويسات المهمة (المسار، الملخص، الإصدار، وقت الإنشاء/الانتهاء، nonce) بـ Ed25519 وفق RFC 9421. البوابة تعيد حساب الملخص وتتحقق من التوقيع بمفتاح من مخزن الثقة. تغيير بايت واحد ← digest_mismatch؛ تغيير ترويسة موقّعة أو مسار ← bad_signature؛ مفتاح غير معروف ← unknown_key. النتيجة: رفض الاستجابة، فتح القاطع، والتحويل للحافة الأخرى. نسبة الكشف في التجربة E2 = 100%.",
    a_en: "The origin computes Content-Digest (SHA-256, RFC 9530) and signs the important fields (path, digest, version, created/expires, nonce) with Ed25519 per RFC 9421. The gateway recomputes the digest and verifies the signature against the trust store. One changed byte → digest_mismatch; a changed signed header or path → bad_signature; an unknown key → unknown_key. The response is rejected, the breaker opens and traffic fails over. Detection rate in E2 = 100%.",
    link: "/experiments",
  },
  {
    q_ar: "لماذا Ed25519 و SHA-256؟ وما وظيفة كل منهما؟",
    q_en: "Why Ed25519 and SHA-256? What does each do?",
    a_ar: "SHA-256 للنزاهة: بصمة 256 بت للجسم (مقاومة للتصادم، معيار RFC 9530، ويُستخدم أيضاً لأوراق وعقد شجرة Merkle). Ed25519 للأصالة: توقيع رقمي سريع جداً (تحقق ~0.1–0.2 ms)، مفاتيح وتوقيعات صغيرة (32/64 بايت)، حتمي فلا يحتاج مولّد عشوائي عند التوقيع، ومقاوم لهجمات التوقيت. SHA-256 يثبت أن المحتوى لم يتغير، و Ed25519 يثبت أن الأصل هو من أنتجه.",
    a_en: "SHA-256 for integrity: a 256-bit fingerprint of the body (collision-resistant, RFC 9530, also used for Merkle leaves/nodes). Ed25519 for authenticity: very fast signatures (~0.1–0.2 ms verify), small keys/signatures (32/64 bytes), deterministic (no RNG at signing time) and constant-time. SHA-256 proves the content did not change; Ed25519 proves the origin produced it.",
  },
  {
    q_ar: "كيف يتم توزيع المفاتيح العامة والتحقق من موثوقيتها؟",
    q_en: "How are public keys distributed and trusted?",
    a_ar: "المفتاح الخاص لا يغادر حاوية الأصل (ملف بصلاحيات 0600 مُركّب للقراءة فقط). المفاتيح العامة تُوزَّع خارج النطاق (out-of-band) عبر ملف trust-store مُركّب في البوابات وقت النشر — لا تُجلب أبداً من الحافة. لكل مفتاح kid وحالة (active / retired / revoked). التدوير: إضافة المفتاح الجديد كـ active مع إبقاء القديم retired (يُقبل للتحقق فقط) حتى تنتهي صلاحية المحتوى القديم، ثم revoked (scripts/rotate_keys.py). الوكيل الذكي ممنوع من تعديل مخزن الثقة.",
    a_en: "The private key never leaves the origin container (0600 file mounted read-only). Public keys are distributed out-of-band in a trust-store file mounted into the gateways at deploy time — never fetched from an edge. Each key has a kid and a status (active / retired / revoked). Rotation: add the new key as active, keep the old as retired (verify-only) until old content expires, then revoke (scripts/rotate_keys.py). The AI agent is forbidden from touching the trust store.",
  },
  {
    q_ar: "كيف تمنع Replay Attacks؟",
    q_en: "How do you prevent replay attacks?",
    a_ar: "ثلاث طبقات: (1) نافذة صلاحية موقّعة created/expires — الاستجابة المنتهية تُرفض (expired)؛ (2) nonce موقّع مرتبط بالطلب يجب أن يطابق ما أرسلته البوابة (nonce_mismatch)؛ (3) حارس استرجاع (Rollback guard) يحفظ أعلى رقم إصدار رآه لكل مسار ويرفض أي إصدار أقدم (rollback) حتى لو كان توقيعه صحيحاً. التجربة E4 تثبت الرفض بنسبة 100%.",
    a_en: "Three layers: (1) a signed validity window created/expires — stale responses are rejected (expired); (2) a signed request-bound nonce that must match what the gateway sent (nonce_mismatch); (3) a rollback guard storing the highest version seen per path and rejecting older ones (rollback) even with a valid signature. Experiment E4 shows 100% rejection.",
    link: "/experiments",
  },
  {
    q_ar: "كيف تضمن أن سقوط Gateway 1 يؤدي إلى انتقال موثوق إلى Gateway 2 ثم 3؟",
    q_en: "How do you guarantee that Gateway 1 failing moves traffic reliably to Gateway 2, then 3?",
    a_ar: "HAProxy يفحص /healthz لكل بوابة كل ثانية (inter 1s, fall 2, rise 2). gw-1 خادم أساسي و gw-2 و gw-3 معرّفان كـ backup بالترتيب، فتُوجَّه الحركة دائماً لأول بوابة سليمة. /healthz يُرجع 503 إذا تعطلت قاعدة البيانات أو البوابة. retry-on 503/conn-failure + option redispatch تعيد محاولة الطلب الجاري على البوابة التالية فلا يلاحظ المستخدم الانقطاع. البوابات بلا حالة (stateless) — الجلسات والقواعد والسجل كلها في PostgreSQL — لذا أي بوابة تكمل العمل فوراً. التجربتان E5 و E6 تقيسان زمن الكشف والتحويل.",
    a_en: "HAProxy checks /healthz on each gateway every second (inter 1s, fall 2, rise 2). gw-1 is the primary server and gw-2, gw-3 are ordered backups, so traffic always goes to the first healthy gateway. /healthz returns 503 if the DB or node is unhealthy. retry-on 503/conn-failure + option redispatch retry in-flight requests on the next gateway so users don't notice. Gateways are stateless — sessions, rules and the log live in PostgreSQL — so any gateway continues instantly. E5 and E6 measure detection and failover time.",
    link: "/cluster",
  },
  {
    q_ar: "كيف تمنع Split-Brain؟",
    q_en: "How do you prevent split-brain?",
    a_ar: "المهام المفردة (playbooks الوكيل، توقيع نقاط التفتيش، كشف الأعطال) يقوم بها قائد واحد فقط يحمل عقد إيجار (Lease) في قاعدة البيانات مدته 4 ثوانٍ ويُجدَّد كل ثانية بعملية ذرّية. كل قائد جديد يزيد رقم الدورة term (رمز تسييج — Fencing token)، وكل كتابة حساسة تُنفَّذ بشرط term = الحالي، فالقائد القديم الذي استيقظ بعد توقف تُرفض كتاباته. أما مسار البيانات فلا يحتاج قائداً لأن قاعدة البيانات هي مصدر الحقيقة الوحيد. E7 تشغّل 20 جولة تنافس وتتحقق من وجود قائد واحد في كل جولة.",
    a_en: "Singleton jobs (agent playbooks, checkpoint signing, failure detection) run only on a leader holding a 4-second DB lease renewed every second with an atomic update. Each new leader increments the term (fencing token) and every sensitive write is conditional on term = current, so a stale leader that wakes up after a pause has its writes rejected. The data plane needs no leader because the database is the single source of truth. E7 runs 20 contention rounds and checks exactly one leader each round.",
    link: "/experiments",
  },
  {
    q_ar: "ما الذي يضيفه BFT Monitoring مقارنة بفحوصات الصحة العادية؟",
    q_en: "What does BFT monitoring add over normal health checks?",
    a_ar: "فحص الصحة العادي يسأل «هل الحافة تردّ؟» — والحافة المخترقة تردّ بنجاح (200) بمحتوى خبيث. مراقب BFT يستخدم n = 7 مراقبين مستقلين يجلب كل منهم المحتوى ويتحقق منه ويوقّع صوته؛ لا يُقبل حكم إلا بشهادة نِصاب 2f+1 = 5 أصوات متطابقة (يتحمل f = 2 مراقبين خبيثين أو كاذبين). أي نصابين يتقاطعان في مراقب صادق واحد على الأقل، فلا يمكن لأقلية خبيثة عزل حافة سليمة أو تبرئة حافة مخترقة. بدون نِصاب تكون النتيجة no_quorum (لا إجراء — افتراض آمن).",
    a_en: "A normal health check asks “does the edge answer?” — a compromised edge answers 200 with malicious content. The BFT monitor uses n = 7 independent observers that each fetch, verify and sign a vote; a verdict is accepted only with a 2f+1 = 5 matching-vote quorum certificate (tolerating f = 2 lying observers). Any two quorums share at least one honest observer, so a malicious minority can neither isolate a healthy edge nor clear a compromised one. Without quorum the result is no_quorum (no action — the safe default).",
    link: "/cdn",
  },
  {
    q_ar: "كيف يثبت Merkle Audit Log أن سجل الأحداث لم يتم تغييره؟",
    q_en: "How does the Merkle audit log prove events were not changed?",
    a_ar: "كل حدث ورقة في شجرة Merkle وفق RFC 9162 (ورقة = SHA-256(0x00‖data)، عقدة = SHA-256(0x01‖left‖right)). القائد يوقّع رأس الشجرة (حجم + جذر + وقت) بـ Ed25519 كل 20 ثانية ويخزنه كنقطة تفتيش. التحقق يعيد بناء الجذر من كل الأوراق ويقارنه بكل نقطة تفتيش موقّعة: تعديل حدث يغيّر الجذر، حذف/اقتطاع يُنقص الحجم عن نقطة تفتيش سابقة، وإعادة كتابة السجل كاملاً تفشل لأن المهاجم لا يملك مفتاح التوقيع. المرجع الموثوق = آخر STH موقّع يمكن تصديره ونشره خارج النظام. إثبات التضمين يثبت وجود حدث بعينه بـ log₂(n) تجزئة فقط.",
    a_en: "Each event is a Merkle leaf per RFC 9162 (leaf = SHA-256(0x00‖data), node = SHA-256(0x01‖left‖right)). The leader signs the tree head (size + root + time) with Ed25519 every 20s as a checkpoint. Verification rebuilds the root from all leaves and compares against every signed checkpoint: editing an event changes the root, deleting/truncating shrinks below an earlier checkpoint, and rewriting the whole log fails because the attacker lacks the signing key. The trusted reference is the latest signed STH, which can be exported and published outside the system. An inclusion proof proves one event with only log₂(n) hashes.",
    link: "/log",
  },
  {
    q_ar: "ما حدود المشروع مقارنة بخدمات Cloudflare؟",
    q_en: "What are the project's limits compared with Cloudflare?",
    a_ar: "AEGIS نموذج أكاديمي قابل للتشغيل وليس شبكة عالمية: لا يملك شبكة Anycast ولا سعة لامتصاص هجمات DDoS حجمية (على مستوى الشبكة L3/L4) — الحماية هنا على مستوى التطبيق (تحديد المعدل، WAF، حظر IP). توقيعات WAF مستوحاة من OWASP CRS وليست بحجمها، والماسح يغطي فئات OWASP الرئيسية وليس بديلاً عن اختبار اختراق كامل. في المقابل يقدّم ما لا تقدمه CDN تقليدية: ثقة صفرية بالمزوّد نفسه عبر توقيع المحتوى، استقلالية عن مزوّد واحد، سجل شفافية قابل للتحقق، وعزل متعدد المؤسسات مع وكيل SOC.",
    a_en: "AEGIS is a runnable academic prototype, not a global network: no Anycast and no capacity to absorb volumetric (L3/L4) DDoS — protection here is at the application layer (rate limiting, WAF, IP blocking). WAF signatures are CRS-inspired, not CRS-sized, and the scanner covers the main OWASP classes, not a full pentest. In return it provides what a classic CDN does not: zero trust in the provider itself via content signing, provider independence, a verifiable transparency log, and multi-tenant isolation with a SOC agent.",
  },
  {
    q_ar: "ما نتائج الاختبارات الرقمية التي تثبت فاعلية النظام؟",
    q_en: "What numeric test results prove the system works?",
    a_ar: "صفحة «التجارب» تشغّل التجارب العشر آلياً وتنتج جدول مؤشرات الفصل الثامن. الجدول أدناه يعرض آخر تشغيل فعلي على هذا النظام.",
    a_en: "The Experiments page runs all ten experiments automatically and produces the chapter-8 metrics table. The table below shows the latest real run on this system.",
    link: "/experiments",
  },
];

export default function Defense() {
  const { tr, lang } = useI18n();
  const [open, setOpen] = useState<number | null>(0);
  const exp = usePoll<{ last: any }>("/api/experiments", 0);
  const s = exp.data?.last?.summary;

  return (
    <div>
      <PageHeader icon={<GraduationCap size={24} />} title={tr("التحضير للمناقشة", "Defense preparation")}
        subtitle={tr("إجابات مباشرة على أسئلة القسم 9 من وثيقة المناقشة — كل إجابة مرتبطة بالمكوّن الحي الذي يثبتها.", "Direct answers to section 9 of the discussion document — each answer links to the live component that proves it.")} />
      <div className="space-y-3">
        {QAS.map((x, i) => (
          <Card key={i} bodyClass="p-0">
            <button className="flex w-full items-center gap-4 px-5 py-4 text-start" onClick={() => setOpen(open === i ? null : i)}>
              <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-cyan-400/10 font-mono text-sm text-cyan-300">{i + 1}</span>
              <span className="flex-1 font-semibold text-white">{lang === "ar" ? x.q_ar : x.q_en}</span>
              <ChevronDown size={18} className={`text-slate-400 transition ${open === i ? "rotate-180" : ""}`} />
            </button>
            {open === i && (
              <div className="border-t border-white/5 px-5 py-4 text-sm leading-8 text-slate-300">
                <p>{lang === "ar" ? x.a_ar : x.a_en}</p>
                {i === QAS.length - 1 && s && (
                  <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3" dir="ltr">
                    {[["gateway_failover_ms", "Gateway failover", "ms"], ["gateway_failure_detection_ms", "Failure detection", "ms"], ["cdn_failover_ms_median", "CDN failover", "ms"],
                      ["tamper_detection_rate", "Tamper detection", "%"], ["invalid_signature_rejection_rate", "Bad-signature rejection", "%"], ["false_positive_rate", "False positives", "%"],
                      ["throughput_rps", "Throughput", "req/s"], ["verification_overhead_ms", "Verify overhead", "ms"], ["continuity_multi_failure", "Continuity (multi-failure)", "%"]].map(([k, l, u]) => (
                      <div key={k} className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
                        <div className="text-[11px] text-slate-500">{l}</div>
                        <div className="text-xl font-bold text-white">{fmtMetric(s[k], u === "%")} <span className="text-xs text-slate-500">{u !== "%" ? u : ""}</span></div>
                      </div>
                    ))}
                  </div>
                )}
                {x.link && <Link to={x.link} className="mt-2 inline-block text-xs text-cyan-300 hover:underline">{tr("عرض الدليل الحي ←", "See the live proof →")}</Link>}
              </div>
            )}
          </Card>
        ))}
      </div>
    </div>
  );
}
