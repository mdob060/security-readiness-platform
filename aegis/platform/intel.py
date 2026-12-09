"""Security knowledge base: MITRE ATT&CK techniques, CWE ids and CVSS v3.1 base scores."""
from __future__ import annotations

ATTACK = {
    "T1190": "Exploit Public-Facing Application",
    "T1595": "Active Scanning",
    "T1595.002": "Vulnerability Scanning",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1078": "Valid Accounts (default credentials)",
    "T1499": "Endpoint Denial of Service",
    "T1557": "Adversary-in-the-Middle",
    "T1565.002": "Transmitted Data Manipulation",
    "T1083": "File and Directory Discovery",
    "T1552.001": "Credentials In Files",
    "T1552.005": "Cloud Instance Metadata API",
    "T1203": "Exploitation for Client Execution",
    "T1059": "Command and Scripting Interpreter",
    "T1046": "Network Service Discovery",
    "T1021": "Remote Services",
    "T1204": "User Execution (phishing redirect)",
    "T1185": "Browser Session Hijacking",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_of(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0:
        return "low"
    return "info"


# check id -> metadata. fix_* is the permanent fix for the developers; the
# virtual patch is only the shield that holds until that fix ships.
CHECKS: dict[str, dict] = {
    "sqli": {
        "title_en": "SQL injection", "title_ar": "حقن SQL", "cvss": 9.8, "cwe": "CWE-89", "attack": "T1190",
        "patch": "sqli",
        "fix_en": "Use parameterized queries / prepared statements; never build SQL by string concatenation.",
        "fix_ar": "استخدم الاستعلامات المُعامَلة (Prepared Statements) ولا تبنِ SQL بدمج النصوص.",
    },
    "sqli_auth": {
        "title_en": "Authentication bypass via SQL injection", "title_ar": "تجاوز تسجيل الدخول بحقن SQL",
        "cvss": 9.8, "cwe": "CWE-89", "attack": "T1190", "patch": "sqli",
        "fix_en": "Parameterize the login query and compare password hashes in code (scrypt/argon2).",
        "fix_ar": "اجعل استعلام الدخول مُعامَلاً وقارن تجزئة كلمة المرور في الكود (scrypt/argon2).",
    },
    "xss": {
        "title_en": "Reflected cross-site scripting (XSS)", "title_ar": "حقن سكربت منعكس (XSS)",
        "cvss": 6.1, "cwe": "CWE-79", "attack": "T1185", "patch": "xss",
        "fix_en": "HTML-encode every user value on output and send a strict Content-Security-Policy.",
        "fix_ar": "رمّز كل قيمة من المستخدم عند الإخراج (HTML encoding) وأرسل سياسة CSP صارمة.",
    },
    "traversal": {
        "title_en": "Path traversal / arbitrary file read", "title_ar": "اجتياز المسارات وقراءة الملفات",
        "cvss": 7.5, "cwe": "CWE-22", "attack": "T1083", "patch": "traversal",
        "fix_en": "Resolve the requested name against an allow-list of files; reject '..' and absolute paths.",
        "fix_ar": "طابق اسم الملف مع قائمة مسموحة وارفض '..' والمسارات المطلقة.",
    },
    "cmdi": {
        "title_en": "OS command injection", "title_ar": "حقن أوامر نظام التشغيل",
        "cvss": 9.8, "cwe": "CWE-78", "attack": "T1059", "patch": "cmdi",
        "fix_en": "Never pass user input to a shell; call the program with an argument list and validate the host.",
        "fix_ar": "لا تمرّر مدخلات المستخدم إلى الـShell؛ استدعِ البرنامج بقائمة وسائط وتحقق من المدخل.",
    },
    "sensitive_file": {
        "title_en": "Sensitive file exposed", "title_ar": "ملف حساس مكشوف",
        "cvss": 7.5, "cwe": "CWE-538", "attack": "T1552.001", "patch": "path_block",
        "fix_en": "Remove secrets/backups/VCS folders from the web root and rotate any exposed credential.",
        "fix_ar": "احذف الأسرار والنسخ الاحتياطية ومجلدات git من مجلد الويب وغيّر أي مفتاح انكشف.",
    },
    "default_creds": {
        "title_en": "Default administrator credentials", "title_ar": "بيانات دخول افتراضية للمدير",
        "cvss": 9.8, "cwe": "CWE-1392", "attack": "T1078", "patch": "creds",
        "fix_en": "Change the default password, enforce a password policy and enable MFA.",
        "fix_ar": "غيّر كلمة المرور الافتراضية وفعّل سياسة كلمات مرور قوية والتحقق الثنائي.",
    },
    "open_redirect": {
        "title_en": "Open redirect", "title_ar": "إعادة توجيه مفتوحة",
        "cvss": 6.1, "cwe": "CWE-601", "attack": "T1204", "patch": "redirect",
        "fix_en": "Only redirect to relative paths or an allow-list of hosts.",
        "fix_ar": "اسمح بإعادة التوجيه إلى مسارات داخلية أو قائمة نطاقات مسموحة فقط.",
    },
    "headers": {
        "title_en": "Missing security headers", "title_ar": "ترويسات أمان مفقودة",
        "cvss": 4.3, "cwe": "CWE-693", "attack": "T1185", "patch": "headers",
        "fix_en": "Send CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy on every response.",
        "fix_ar": "أرسل CSP وX-Frame-Options وX-Content-Type-Options وReferrer-Policy في كل استجابة.",
    },
    "banner": {
        "title_en": "Server version disclosure", "title_ar": "كشف إصدار الخادم",
        "cvss": 3.7, "cwe": "CWE-200", "attack": "T1595.002", "patch": "headers",
        "fix_en": "Hide Server / X-Powered-By version banners.",
        "fix_ar": "أخفِ ترويسات Server وX-Powered-By التي تكشف الإصدارات.",
    },
    "cookie_flags": {
        "title_en": "Session cookie without HttpOnly/SameSite", "title_ar": "كوكي الجلسة بلا HttpOnly/SameSite",
        "cvss": 4.3, "cwe": "CWE-1004", "attack": "T1185", "patch": "headers",
        "fix_en": "Set HttpOnly, Secure and SameSite on session cookies.",
        "fix_ar": "اضبط HttpOnly وSecure وSameSite على كوكي الجلسة.",
    },
    "cors": {
        "title_en": "Permissive CORS policy", "title_ar": "سياسة CORS متساهلة",
        "cvss": 5.3, "cwe": "CWE-942", "attack": "T1185", "patch": "headers",
        "fix_en": "Return Access-Control-Allow-Origin only for trusted origins.",
        "fix_ar": "أعد Access-Control-Allow-Origin للنطاقات الموثوقة فقط.",
    },
    # ------------------------------------------------------------------ network
    "risky_port": {
        "title_en": "Risky service exposed", "title_ar": "خدمة خطرة مكشوفة على الشبكة",
        "cvss": 7.5, "cwe": "CWE-284", "attack": "T1046", "patch": "firewall",
        "fix_en": "Close the service or restrict it to the admin network with a firewall rule; prefer encrypted protocols.",
        "fix_ar": "أغلق الخدمة أو اقصرها على شبكة الإدارة بقاعدة جدار ناري، واستخدم بروتوكولات مشفّرة.",
    },
    "db_exposed": {
        "title_en": "Database port reachable from the network", "title_ar": "منفذ قاعدة بيانات مكشوف للشبكة",
        "cvss": 8.6, "cwe": "CWE-284", "attack": "T1021", "patch": "firewall",
        "fix_en": "Allow the database port only from the application servers (micro-segmentation).",
        "fix_ar": "اسمح بمنفذ قاعدة البيانات من خوادم التطبيق فقط (تجزئة دقيقة للشبكة).",
    },
}

# port -> (service, check, cvss)
RISKY_PORTS = {
    21: ("FTP (cleartext)", "risky_port", 7.5),
    23: ("Telnet (cleartext)", "risky_port", 9.1),
    445: ("SMB", "risky_port", 8.1),
    3389: ("RDP", "risky_port", 8.1),
    5900: ("VNC", "risky_port", 8.1),
    2375: ("Docker API (no TLS)", "risky_port", 9.8),
    6379: ("Redis", "db_exposed", 8.6),
    27017: ("MongoDB", "db_exposed", 8.6),
    9200: ("Elasticsearch", "db_exposed", 8.6),
    3306: ("MySQL", "db_exposed", 7.5),
    5432: ("PostgreSQL", "db_exposed", 7.5),
    1433: ("MS-SQL", "db_exposed", 7.5),
    11211: ("Memcached", "db_exposed", 7.5),
}
SCAN_PORTS = sorted({22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 8000, 8080, 8443, 8888, 9000,
                     *RISKY_PORTS})
SERVICE_NAMES = {22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
                 465: "SMTPS", 587: "SMTP-submission", 993: "IMAPS", 995: "POP3S", 8000: "HTTP-alt",
                 8080: "HTTP-proxy", 8443: "HTTPS-alt", 8888: "HTTP-alt", 9000: "HTTP-alt",
                 **{p: v[0] for p, v in RISKY_PORTS.items()}}


def describe(check: str) -> dict:
    meta = dict(CHECKS.get(check, {}))
    meta.setdefault("cvss", 5.0)
    meta["severity"] = severity_of(meta["cvss"])
    meta["attack_name"] = ATTACK.get(meta.get("attack", ""), "")
    return meta
