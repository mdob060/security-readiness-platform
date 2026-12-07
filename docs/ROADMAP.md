# Scope & Roadmap: ما هو منفّذ وما هو مستقبلي

| المكوّن | الحالة في هذا الإصدار (1.0) | العمل المستقبلي للإنتاج |
|---|---|---|
| Origin + Ed25519 | ✅ منفّذ: key ids، تدوير، إلغاء، hot reload | HSM / KMS، توقيع عن بُعد، تدوير مجدول |
| Digest + التحقق | ✅ RFC 9530 + توقيع بأسلوب RFC 9421 (مجموعة فرعية) | تطبيق كامل لـ RFC 9421 (structured fields، تواقيع متعددة) |
| Edge A / Edge B | ✅ محاكاة محلية بـ 9 أنماط هجوم + أعطال | ربط مزوّدين حقيقيين (Workers / Lambda@Edge) في بيئة تجريبية |
| Failover | ✅ ترتيب، breaker، hedging، fail-closed | سياسة صحة موزعة، DNS آمن (DNSSEC) وأوزان ديناميكية |
| Replay / downgrade | ✅ nonce تحدٍّ، expiry، anti-rollback | سجل إصدارات موقّع (manifest) لكل الموقع |
| Service Worker | ✅ تحقق في المتصفح، retry، cache موثّق، منع downgrade | تثبيت موثوق للزيارة الأولى (preload / SRI)، تحديثات SW موقّعة |
| E2E encryption | ✅ حقول حساسة (X25519 + AES-GCM) | مصادقة الأطراف، إدارة مفاتيح المستخدمين، forward secrecy للجلسات |
| 7 عقد BFT | ✅ quorum certificates، equivocation، محاكاة بيزنطية | عقد في شبكات/حسابات/مناطق مختلفة، بروتوكول كامل (HotStuff)، برهان رسمي |
| Config Vaccine | ✅ schema، fuzzing، canary، rollback | canary تدريجي بالنسب، مقاييس صحة حقيقية، شهود موافقة |
| Merkle transparency | ✅ RFC 9162 inclusion + consistency، STH موقّع | شهود خارجيون (witnesses)، تخزين WORM، gossip |
| AI Security Intelligence | ✅ Isolation Forest + قواعد (استشاري) | مجموعة بيانات موثقة، تقييم precision/recall، LLM لتلخيص الحوادث |
| Database | ⏳ ملف JSONL | PostgreSQL منفصل بصلاحيات append-only + فصل إداري |
| Monitoring | ✅ Prometheus + Grafana | تنبيهات (Alertmanager)، SLOs |

## خطة 12 أسبوعاً (مطابقة للوثيقة)

| الأسابيع | المهام | الحالة |
|---|---|---|
| 1–2 | Kali، Docker، المتطلبات، threat model | `docs/KALI_SETUP.md`، `docs/THREAT_MODEL.md` |
| 3–4 | Origin signing، Gateway verification، اختبارات الوحدة | ✅ |
| 5–6 | Edge A/B، tampering/outage، failover | ✅ |
| 7–8 | Service Worker، cache موثّق، replay/downgrade | ✅ |
| 9–10 | BFT، Config Vaccine، إثباتات أولية | ✅ |
| 11 | لوحة مراقبة، قياسات أداء، توثيق | ✅ لوحة + Grafana + `benchmark.py` |
| 12 | اختبار شامل، تقرير، عرض اللجنة | `docs/DEMO_SCRIPT.md`، 15 سيناريو آلياً |

ما تبقّى لك كطالب: تشغيل القياسات على جهازك وحفظها، وكتابة فصل النتائج من ملفات `results/`، ومراجعة الحدود في نموذج التهديد.
