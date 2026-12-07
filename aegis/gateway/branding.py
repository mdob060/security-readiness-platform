"""Project identity shown on the splash screen, login page, About page and report.

Edit ``config/branding.json`` (no code changes needed). An optional university
logo can be placed next to it as ``logo.png`` / ``logo.svg`` / ``logo.jpg``.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger("aegis.branding")

DEFAULTS = {
    "student_name_ar": "اسم الطالب", "student_name_en": "Student Name", "student_id": "",
    "university_ar": "اسم الجامعة", "university_en": "University Name",
    "college_ar": "", "department_ar": "",
    "supervisor_ar": "د. اسم المشرف", "supervisor_en": "Dr. Supervisor Name",
    "project_title_ar": "AEGIS: معمارية أمنية صفرية الثقة متعددة مزوّدي المحتوى",
    "project_title_en": "AEGIS: Zero-Trust Multi-CDN Security Architecture",
    "year": "2027", "splash_seconds": 20,
}
LOGO_NAMES = ("logo.png", "logo.svg", "logo.jpg", "logo.jpeg", "logo.webp")


class Branding:
    def __init__(self, path: Path | None):
        self.path = Path(path) if path else None

    def data(self) -> dict:
        out = dict(DEFAULTS)
        if self.path and self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                out.update({k: v for k, v in loaded.items() if k in DEFAULTS})
            except (ValueError, OSError) as exc:
                log.warning("cannot read %s: %s", self.path, exc)
        try:
            out["splash_seconds"] = max(0, min(int(out["splash_seconds"]), 120))
        except (TypeError, ValueError):
            out["splash_seconds"] = 20
        for k, v in list(out.items()):
            if k != "splash_seconds":
                out[k] = str(v)[:200]
        out["has_logo"] = self.logo() is not None
        return out

    def logo(self) -> Path | None:
        if not self.path:
            return None
        for name in LOGO_NAMES:
            p = self.path.parent / name
            if p.exists() and p.stat().st_size < 2_000_000:
                return p
        return None
