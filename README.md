# AEGIS: Zero-Trust Multi-CDN Security Architecture

> مشروع تخرج 2027 · نموذج أولي كامل قابل للتشغيل والاختبار
> Graduation Project 2027 · complete, runnable, measurable prototype

**الفكرة في جملة:** لا نثق بمزوّد التوزيع (CDN) لمجرد أنه يمرّر المحتوى. نتحقق تشفيرياً من أن ما وصل هو نفسه ما وقّعه الخادم الأصلي. إذا فشل التحقق ننتقل إلى مسار مستقل آخر. وإذا فشلت كل المسارات نرفض العرض (fail-closed)، ولا يُعرض محتوى غير موثّق أبداً.

```
Browser ──► Verification Gateway ──► Edge A ──► Origin (Ed25519 signer)
 (SW + WebCrypto)   │  verify · failover └──► Edge B ──┘
                    ├─► Merkle transparency log (signed tree heads)
                    ├─► BFT monitor (7 nodes, quorum certificates)
                    ├─► Config Vaccine (validate → fuzz → canary → rollback)
                    └─► AI advisory (Isolation Forest, no authority)
```

---

## 1. ما الذي يعمل فعلاً (Implemented, tested)

| الطبقة | ما هو منفّذ | أين |
|---|---|---|
| **Origin signing** | Ed25519 + `Content-Digest` (RFC 9530) + توقيع رسائل HTTP بأسلوب RFC 9421. يغطي التوقيع: الحالة، التجزئة، نوع المحتوى، رقم الإصدار، طريقة الطلب ومساره. حتى صفحات 404 موقّعة | `aegis/core/signatures.py`, `aegis/origin/` |
| **Key management** | key ids، تدوير المفاتيح (active / retired / revoked)، إلغاء فوري، تحميل تلقائي لملف الثقة دون إعادة تشغيل | `scripts/rotate_keys.py`, `aegis/core/crypto.py` |
| **Blind CDN** | مزوّدان محليان مع **9 أنماط هجوم** + تعطّل (503) + ثقب أسود (timeout) + تأخير، تُفعَّل وقت التشغيل | `aegis/edge/app.py` |
| **Verification Gateway** | تحقق كامل، failover، circuit breaker لكل مزوّد، hedged requests اختيارية، fail-closed 502 | `aegis/gateway/core.py` |
| **Replay / downgrade** | nonce تحدٍّ مرتبط بكل طلب ديناميكي، صلاحية زمنية (created/expires)، حارس anti-rollback لأرقام الإصدارات | `RollbackGuard` |
| **E2E field encryption** | X25519 → HKDF-SHA256 → AES-256-GCM للحقول الحساسة فقط. الوسطاء يرون نصاً مشفراً، وفكّ التشفير يتم في المتصفح | `aegis/core/e2e.py` |
| **Browser self-healing** | Service Worker يتحقق بنفسه (WebCrypto Ed25519)، يجرّب مزوداً آخر، ولا يعود إلا لنسخة تحقق منها سابقاً، ويمنع downgrade | `static/sw.js` |
| **Transparency log** | شجرة Merkle حسب RFC 9162، inclusion + consistency proofs، رؤوس شجرة موقّعة (STH)، كشف تعديل الملف عند الإقلاع | `aegis/core/merkle.py` |
| **BFT monitoring** | 7 عقد بمفاتيح مستقلة، f=2، quorum = 2f+1 = 5، كشف equivocation، رفض أصوات مزوّرة، `no_quorum` عند الانقسام | `aegis/core/bft.py`, `aegis/monitor/` |
| **Config Vaccine** | حجم → JSON صارم → schema صارم → قواعد دلالية → fuzzing → canary → promote / rollback تلقائي | `aegis/core/config_vaccine.py` |
| **AI Security Intelligence** | Isolation Forest + قواعد قابلة للتفسير، ملخص وتوصيات. **استشاري فقط ولا سلطة له على القرار** | `aegis/core/anomaly.py` |
| **AI SOC Agent** | وكيل ذكاء اصطناعي **مسؤول عن التشغيل**: يراقب كل 3 ثوانٍ، يفتح الحوادث، يعزل المزوّد المهاجِم، يفحص، يعيده للخدمة عند سلامته، ويكتب التقرير. محادثة بالعربي والإنجليزي. أدوات محددة بمستويات خطورة + موافقة بشرية للإجراءات العالية + تسجيل كل إجراء. **لا يملك أي أداة تمس التحقق التشفيري أو المفاتيح** (الوثيقة §6.8). عقلان: محرك قواعد محلي دائماً، و Claude API اختيارياً | `aegis/gateway/agent.py` |
| **Security self-scan** | محاكاة هجمات على التطبيق نفسه (بأسلوب أدوات مثل Strix): تجاوز الدخول، حقن SQL، XSS، CSRF، تخمين كلمات المرور، اجتياز المسارات، ترويسات الأمان، تسريب الأسرار، تقديم محتوى غير موثّق. درجة من 100، وتقرير بالأدلة وطريقة الإصلاح. يبلّغ ولا يعدّل الكود تلقائياً. متاح من اللوحة، ومن الوكيل («افحص الثغرات»)، وعبر `make scan` | `aegis/gateway/security_scan.py` |
| **Identity & access** | شاشة افتتاحية (20 ثانية) باسم الطالب والجامعة والمشرف، تسجيل دخول (scrypt، جلسات HttpOnly/SameSite=Strict، قفل بعد المحاولات الفاشلة)، صلاحيات admin / viewer، حماية CSRF، تدقيق كل دخول وإجراء إداري في السجل الموقّع | `aegis/gateway/auth.py`, `config/branding.json` |
| **Observability** | Prometheus metrics + لوحة Grafana + لوحة تحكم ويب منظمة (قائمة جانبية، عربي/إنجليزي، تنبيهات فورية، تقرير قابل للطباعة PDF، تصدير CSV/JSON) | `/metrics`, `monitoring/`, `/report` |
| **Tests** | 103 اختبارات: وحدات + property-based (Hypothesis) + تكامل لكل سيناريوهات الوثيقة + الدخول والصلاحيات + الوكيل وضوابطه + الفحص الأمني + **5 اختبارات متصفح حقيقي بـ Playwright** (الشاشة الافتتاحية ← الدخول ← اللوحة ← الوكيل ← الفحص ← التقرير) | `tests/` |

## 2. التشغيل السريع على Kali Linux

```bash
sudo apt install -y python3-venv docker.io docker-compose   # راجع docs/KALI_SETUP.md
cd aegis
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/generate_keys.py            # keys + .env + أول مستخدم admin (تُطبع كلمة مروره)

# الخيار A: Docker (موصى به للعرض)
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) docker compose up --build -d
#   (Compose v1: docker-compose up --build -d)

# الخيار B: بدون Docker
python scripts/run_local.py

curl -i http://127.0.0.1:8080/fetch        # يجب أن يظهر X-AEGIS-Verified: true
```

افتح: **http://127.0.0.1:8080/** ← شاشة افتتاحية 20 ثانية (اسمك، جامعتك، المشرف) ← تسجيل الدخول ← اللوحة.

* **الدخول أول مرة:** المستخدم `admin` وكلمة المرور في `data/initial_admin_password.txt` (تُطبع أيضاً عند تشغيل `generate_keys.py`). غيّرها من «الحساب والمستخدمون».
* **بياناتك في الشاشة الافتتاحية والتقرير:** عدّل `config/branding.json` (والشعار اختياري: `config/logo.png`). مدة الشاشة: `splash_seconds`.
* **مستخدمون من الطرفية:** `python scripts/manage_users.py add student --role viewer`.
* **عقل Claude للوكيل (اختياري):** ضع `ANTHROPIC_API_KEY=...` في ملف `.env` ثم `docker compose up -d`. بدونه يعمل الوكيل بمحرك القواعد المحلي.
* **الأتمتة (curl):** أرسل الترويسة `x-aegis-admin-token: $(cat keys/admin_token)`.

| الصفحة | ماذا تعرض |
|---|---|
| الوكيل الذكي (AI) | محادثة مع الوكيل، الحوادث وخطواتها، الموافقات المعلقة، سجل إجراءاته، مستوى الاستقلالية (مراقبة / مساعد / مستقل) |
| الفحص الأمني | محاكاة الهجمات على التطبيق ودرجة الأمان من 100 مع الأدلة |
| التقارير والتصدير | تقرير كامل قابل للطباعة/PDF، تصدير السجل والسيناريوهات والأداء |
| الإعدادات | المهلة، الطلبات الاحتياطية، مدد القواطع، الحداثة الصارمة |
| الحساب والمستخدمون | تغيير كلمة المرور، إضافة/حذف مستخدمين، الجلسات النشطة |
| عن المشروع | بيانات الطالب والجامعة والمشرف وملخص النظام |
| Overview | المخطط الحي، زمن الاستجابة، التحكم بالمزوّدين (tamper / offline / black-hole / latency)، القرارات الأخيرة |
| Request console | إرسال طلب، ثم **تحقق مستقل داخل المتصفح**، وعرض signature base، وفك تشفير E2E في المتصفح |
| Committee demo | 15 سيناريو آلياً مع PASS/FAIL |
| Benchmark | Detection rate و FPR و latency (المتوسط والوسيط و P95 و n) و failover latency، مع مقارنة بمسار بلا تحقق |
| Transparency log | STH والتحقق من توقيعه، و inclusion proof يُعاد حسابه في المتصفح |
| BFT monitor | أصوات العقد السبع، شهادة النصاب، العقد البيزنطية المحاكاة |
| Config Vaccine | قوالب جاهزة: صالح، ملف ميزات متضخم، ترويسة محمية، حقل مجهول، إعداد يكسر الـ canary |
| AI advisory | النتائج والملخص والتوصيات |
| Service Worker | تسجيل الـ SW وتجربة التحقق في المتصفح وحده عبر `/raw/<edge>/…` |

مراقبة إضافية: `docker compose --profile monitoring up -d` تشغّل Prometheus على `:9090` و Grafana على `:3000` (لوحة "AEGIS Gateway").

## 3. سيناريوهات الاختبار (الوثيقة، القسم 10 و 14)

```bash
curl -s -X POST http://127.0.0.1:8080/aegis/lab/scenarios | python3 -m json.tool
python scripts/benchmark.py -n 200     # يحفظ JSON + Markdown في results/
```

| # | السيناريو | الإعداد | النتيجة المتوقعة (وتم التحقق منها) |
|---|---|---|---|
| 1 | استجابة سليمة | كل شيء سليم | 200 عبر edge-a |
| 2 | تعديل الجسم | `tamper=body` | رفض `digest_mismatch` ثم edge-b |
| 3 | حقن سكربت مع إعادة حساب التجزئة | `inject_script` | `bad_signature` ثم edge-b |
| 4 | تعديل ترويسة موقّعة | `header` | `bad_signature` ثم edge-b |
| 5 | إزالة التوقيع | `strip_signature` | `missing_signature` ثم edge-b |
| 6 | استبدال بصفحة موقّعة أخرى | `swap_path` | `bad_signature` (المسار مربوط بالتوقيع) |
| 7 | توقيع مزوّر يدّعي kid الأصل | `forged_key` | `bad_signature` |
| 8 | مفتاح غير موثوق | `unknown_key` | `unknown_key` |
| 9 | إعادة تشغيل استجابة ديناميكية | `replay` + `/api/time` | `nonce_mismatch` |
| 10 | الرجوع لنسخة أقدم | `replay` بعد نشر v2 | `rollback` |
| 11 | تعطّل المزوّد | `offline` | `upstream_503` ثم edge-b |
| 12 | مزوّد لا يستجيب | `blackhole` | `timeout` ثم edge-b |
| 13 | تعطّل المزوّدَين | A و B offline | **502** بلا محتوى |
| 14 | تلاعب المزوّدَين | A و B tamper | **502** بلا محتوى |
| 15 | تشفير E2E | `/api/secure-note` | الوسطاء يرون نصاً مشفراً فقط |

يمكن أيضاً تفعيل الأعطال عند الإقلاع كما في الوثيقة:
`EDGE_A_TAMPER=true docker compose up -d edge-a` أو `EDGE_A_OFFLINE=true …` أو `EDGE_A_TAMPER_MODE=inject_script …`.

## 4. القياسات

لا تُكتب أي أرقام قبل قياسها. شغّل `python scripts/benchmark.py -n 200` على جهازك. التقرير يحتوي n والمتوسط والوسيط و P95 والانحراف المعياري ووصف البيئة (نظام التشغيل، بايثون، الوقت)، ويُحفظ في `results/`. هذا يحقق متطلبات القسم 11. التعريفات:

* **Detection rate** = الاستجابات المعدّلة المكتشفة ÷ الاستجابات المعدّلة المختبرة
* **False positive rate** = السليمة المرفوضة ÷ السليمة
* **Verification latency** = زمن `verify_response` (التجزئة + Ed25519) لكل استجابة
* **Failover latency** = من انتهاء المحاولة الفاشلة الأولى حتى استلام استجابة موثّقة
* **Overhead** = الوسيط مع التحقق مطروحاً منه الوسيط لمسار مباشر بلا تحقق

## 5. الاختبارات

```bash
pytest -q        # 73 tests: unit, Hypothesis property tests, end-to-end scenarios
ruff check aegis tests scripts
```

أمثلة على الخصائص المثبتة بـ Hypothesis: أي جسم عشوائي يمر بنجاح ذهاباً وإياباً؛ **أي** قلب لبت واحد في الجسم يُرفض؛ المحلل لا ينهار مع أي مدخل؛ inclusion/consistency proofs صحيحة لكل أحجام الشجرة؛ مدقق الإعدادات لا ينهار مع أي بايتات أو JSON عشوائي.

## 6. هيكل المشروع

```
aegis/
  core/            crypto, signatures (RFC 9421-style), merkle (RFC 9162), e2e,
                   bft, config_vaccine, anomaly, breaker, transport
  origin/          signing origin server
  edge/            simulated CDN edge with hostile modes
  gateway/         verification gateway, lab automation, auth (login/RBAC), branding,
                   AI SOC agent (agent.py), dashboard + splash + login + report (static/)
  monitor/         7-node BFT monitoring service
config/            branding.json (student / university / supervisor), optional logo
scripts/           generate_keys, rotate_keys, run_local, benchmark, manage_users
tests/             103 tests (incl. Playwright browser e2e) + in-process topology
docker/ docker-compose.yml monitoring/   deployment and observability
docs/              architecture, threat model, testing, demo script, Kali setup, roadmap
```

## 7. وثائق

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): المعمارية، مسار الطلب، صيغة التوقيع، الـ API
* [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): نموذج التهديد والافتراضات والحدود (القسم 13)
* [docs/AI_AGENT.md](docs/AI_AGENT.md): تصميم الوكيل الذكي، ضوابطه، وسيناريو عرضه أمام اللجنة
* [docs/TESTING.md](docs/TESTING.md): الاختبارات ومنهجية القياس
* [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md): سيناريو العرض أمام اللجنة خطوة بخطوة (القسم 14)
* [docs/KALI_SETUP.md](docs/KALI_SETUP.md): تجهيز Kali داخل VMware (القسم 8)
* [docs/ROADMAP.md](docs/ROADMAP.md): ما هو منفّذ وما هو عمل مستقبلي، وخطة 12 أسبوعاً

## 8. تنبيه

هذا نموذج تعليمي يعمل في مختبر محلي. لا يدّعي أن أي موقع يصبح غير قابل للاختراق أو الانقطاع؛ بل يقدّم ضمانات محددة قابلة للاختبار ضمن نموذج تهديد معلن. يلزم مراجعة أمنية مستقلة واختبارات تشغيلية قبل أي استخدام إنتاجي. نقاط التحكم المختبرية (`/aegis/lab/*`, `/raw/*`) للعرض فقط، وتُعطَّل بـ `AEGIS_LAB_MODE=false`.
