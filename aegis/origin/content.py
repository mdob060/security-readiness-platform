"""Seed content served (and signed) by the origin."""

INDEX_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS - Protected Content</title>
<link rel="stylesheet" href="/c/styles.css">
</head>
<body>
<main class="card">
  <h1>AEGIS</h1>
  <p class="en">Zero-Trust Multi-CDN Security Architecture</p>
  <p>هذه الصفحة وقّعها الخادم الأصلي بمفتاح Ed25519. لم تصل إليك إلا بعد أن تحققت
  بوابة AEGIS من تطابق التجزئة SHA-256 ومن صحة التوقيع، مهما كان المزوّد الذي نقلها.</p>
  <p class="en">This page was signed by the origin. It reached you only after the
  AEGIS gateway verified its SHA-256 digest and Ed25519 signature, regardless of which
  CDN edge delivered it.</p>
  <ul>
    <li>Content-Digest (RFC 9530) + HTTP Message Signatures (RFC 9421 style)</li>
    <li>Multi-edge failover with fail-closed behaviour</li>
    <li>Append-only Merkle transparency log</li>
  </ul>
  <p class="foot">Release: {version}</p>
</main>
</body>
</html>
"""

STYLES_CSS = """body{margin:0;min-height:100vh;display:grid;place-items:center;
font-family:system-ui,'Segoe UI',Tahoma,sans-serif;background:#0d1117;color:#e6edf3}
.card{max-width:640px;padding:32px 36px;border:1px solid #30363d;border-radius:14px;background:#161b22}
h1{margin:0 0 4px;letter-spacing:.2em;color:#58a6ff}
.en{direction:ltr;text-align:left;color:#9ba7b4}
.foot{font-size:.85em;color:#7d8590}
"""

PROMO_HTML = """<!DOCTYPE html><html><body><h1>Limited offer</h1>
<p>A different, also-signed page. An edge that serves this in place of
/content/index.html is detected because the signature binds the request path.</p></body></html>
"""

MANIFEST = {
    "service": "aegis-demo",
    "assets": ["index.html", "styles.css", "data/manifest.json"],
    "policy": {"fail_closed": True, "verification": "ed25519+sha-256"},
}
