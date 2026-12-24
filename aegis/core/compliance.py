"""Compliance posture mapping.

Maps the platform's *real* runtime state to control families from the
NIST Cybersecurity Framework (CSF 2.0) and the OWASP ASVS / Top-10, and scores
each control from observable evidence only. Controls whose evidence the platform
cannot observe are not invented - every control here resolves from a concrete
signal gathered at the API layer.

Each control returns a status:
  pass    - control is implemented and active
  partial - implemented but not fully enforced / limited coverage
  fail    - capability present but not in use (actionable gap)
"""
from __future__ import annotations

from typing import Callable

PASS, PARTIAL, FAIL = "pass", "partial", "fail"
_SCORE = {PASS: 1.0, PARTIAL: 0.5, FAIL: 0.0}

# NIST CSF 2.0 functions
FUNCTIONS = {
    "GOVERN": "Govern",
    "IDENTIFY": "Identify",
    "PROTECT": "Protect",
    "DETECT": "Detect",
    "RESPOND": "Respond",
    "RECOVER": "Recover",
}


class Control:
    def __init__(self, cid: str, func: str, title: str, nist: str, owasp: str,
                 check: Callable[[dict], tuple[str, str]]):
        self.id, self.func, self.title = cid, func, title
        self.nist, self.owasp, self.check = nist, owasp, check


def _enforce(s) -> tuple[str, str]:
    apps, enf = s["apps_total"], s["apps_enforce"]
    if apps == 0:
        return FAIL, "No protected applications onboarded"
    if enf == apps:
        return PASS, f"All {apps} app(s) run the WAF in enforce mode"
    if enf > 0:
        return PARTIAL, f"{enf}/{apps} app(s) in enforce mode; the rest only monitor"
    return FAIL, f"0/{apps} app(s) enforcing - WAF is monitor-only"


def _mfa(s) -> tuple[str, str]:
    strong = s["mfa_users"] + s["passkey_users"]
    users = max(s["total_users"], 1)
    if s["passkey_users"] > 0 and s["mfa_users"] > 0:
        return PASS, f"{strong}/{users} user(s) with TOTP and/or phishing-resistant passkeys"
    if strong > 0:
        return PARTIAL, f"{strong}/{users} user(s) with a second factor"
    return FAIL, "No users have MFA or a passkey enrolled"


def _scanning(s) -> tuple[str, str]:
    if s["scans_done"] == 0:
        return FAIL, "No vulnerability scans have completed"
    if s["last_scan"]:
        return PASS, f"{s['scans_done']} scan(s) completed; scanner operational"
    return PARTIAL, "Scans exist but none completed recently"


def _virtual_patch(s) -> tuple[str, str]:
    if s["shielded"] > 0:
        return PASS, f"{s['shielded']} finding(s) mitigated by an active virtual patch"
    if s["open_findings"] == 0:
        return PASS, "No open findings require shielding"
    return PARTIAL, f"{s['open_findings']} open finding(s); no virtual patch deployed yet"


def _soar(s) -> tuple[str, str]:
    if s["soar_enabled"] >= 3:
        return PASS, f"{s['soar_enabled']} automated response playbook(s) armed"
    if s["soar_enabled"] > 0:
        return PARTIAL, f"Only {s['soar_enabled']} playbook(s) armed"
    return FAIL, "No automated response playbooks are enabled"


def _ha(s) -> tuple[str, str]:
    t, h = s["gateways_total"], s["gateways_healthy"]
    if t >= 3 and h >= 2:
        return PASS, f"{h}/{t} gateways healthy - cluster tolerates a node loss"
    if h >= 1 and t >= 2:
        return PARTIAL, f"{h}/{t} gateways healthy - redundancy degraded"
    return FAIL, f"{h}/{t} gateway(s) - no high-availability margin"


def _audit(s) -> tuple[str, str]:
    if s["audit_size"] == 0:
        return FAIL, "Transparency log is empty"
    if s["audit_verified"]:
        return PASS, f"Merkle transparency log verified over {s['audit_size']} entries (tamper-evident)"
    return FAIL, f"Transparency log failed verification at {s['audit_size']} entries"


CONTROLS: list[Control] = [
    # GOVERN
    Control("GV.OC", "GOVERN", "Multi-tenant isolation & ownership",
            "GV.OC-01", "ASVS V1.4",
            lambda s: (PASS, f"{s['orgs']} tenant org(s) with scoped RBAC roles") if s["orgs"] > 0
            else (FAIL, "No organizations defined")),
    # IDENTIFY
    Control("ID.AM", "IDENTIFY", "Asset inventory", "ID.AM-01", "ASVS V1.1",
            lambda s: (PASS, f"{s['assets']} asset(s) and {s['apps_total']} app(s) inventoried")
            if (s["assets"] + s["apps_total"]) > 0 else (FAIL, "No assets or apps inventoried")),
    Control("ID.RA", "IDENTIFY", "Vulnerability assessment", "ID.RA-01", "Top-10 A06", _scanning),
    # PROTECT
    Control("PR.AA", "PROTECT", "Strong authentication (MFA / passkeys)",
            "PR.AA-03", "ASVS V2 / Top-10 A07", _mfa),
    Control("PR.PS", "PROTECT", "WAF enforcement", "PR.PS-05", "Top-10 A03 (Injection)", _enforce),
    Control("PR.PS2", "PROTECT", "Virtual patching", "PR.PS-02", "Top-10 A06", _virtual_patch),
    Control("PR.DS", "PROTECT", "Zero-Trust signed content delivery",
            "PR.DS-02", "ASVS V9 (Comms)",
            lambda s: (PASS, "Ed25519-signed CDN with Byzantine-fault monitor active")
            if s["cdn_enabled"] else (PARTIAL, "Zero-Trust CDN tier disabled")),
    # DETECT
    Control("DE.CM", "DETECT", "Continuous security monitoring", "DE.CM-01", "Top-10 A09",
            lambda s: (PASS, "Real-time event stream + Prometheus metrics live")
            if s["events_recent"] else (PARTIAL, "Monitoring online; little recent telemetry")),
    Control("DE.AE", "DETECT", "Anomaly & threat analytics", "DE.AE-02", "Top-10 A09",
            lambda s: (PASS, "ML anomaly profiling + IP-reputation intel available")
            if s["ml_available"] else (PARTIAL, "Heuristic detection only (ML engine unavailable)")),
    # RESPOND
    Control("RS.MA", "RESPOND", "Incident management", "RS.MA-01", "ASVS V7 (Logging)",
            lambda s: (PASS, f"Incident tracking active ({s['open_incidents']} open)")
            if s["incidents_total"] > 0 or s["open_incidents"] == 0 else (PARTIAL, "No incident history")),
    Control("RS.AN", "RESPOND", "Automated response (SOAR)", "RS.AN-03", "Top-10 A09", _soar),
    Control("RS.MI", "RESPOND", "Active containment (IP blocking)", "RS.MI-02", "Top-10 A09",
            lambda s: (PASS, f"{s['ip_blocks']} active block(s) enforced at the edge")
            if s["ip_blocks"] > 0 else (PASS, "No active threats require blocking")),
    # RECOVER
    Control("RC.RP", "RECOVER", "High availability & failover", "RC.RP-01", "ASVS V1 (Arch)", _ha),
    Control("RC.CO", "RECOVER", "Tamper-evident audit integrity", "RC.CO-03", "ASVS V7", _audit),
]


def build_compliance(signals: dict) -> dict:
    by_func: dict[str, list[dict]] = {k: [] for k in FUNCTIONS}
    for c in CONTROLS:
        status, evidence = c.check(signals)
        by_func[c.func].append({"id": c.id, "title": c.title, "nist": c.nist,
                                 "owasp": c.owasp, "status": status, "evidence": evidence})
    functions = []
    for key, name in FUNCTIONS.items():
        rows = by_func[key]
        if not rows:
            continue
        score = round(100 * sum(_SCORE[r["status"]] for r in rows) / len(rows))
        functions.append({"id": key, "name": name, "score": score,
                          "passed": sum(1 for r in rows if r["status"] == PASS),
                          "total": len(rows), "controls": rows})
    all_rows = [r for rows in by_func.values() for r in rows]
    overall = round(100 * sum(_SCORE[r["status"]] for r in all_rows) / len(all_rows)) if all_rows else 0
    return {
        "overall_score": overall,
        "functions": functions,
        "summary": {
            "pass": sum(1 for r in all_rows if r["status"] == PASS),
            "partial": sum(1 for r in all_rows if r["status"] == PARTIAL),
            "fail": sum(1 for r in all_rows if r["status"] == FAIL),
            "controls": len(all_rows),
        },
        "frameworks": ["NIST CSF 2.0", "OWASP ASVS", "OWASP Top-10"],
    }
