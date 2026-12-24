#!/usr/bin/env python3
"""Validate the AEGIS Kubernetes manifests and the rendered Helm chart against the
Kubernetes API schema (offline, via kubernetes-validate). Used locally and in CI.

Usage: python scripts/validate_k8s.py [--k8s 1.30]
Exits non-zero if any manifest is invalid.
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import sys

import yaml

try:
    import kubernetes_validate
except ImportError:
    sys.exit("kubernetes-validate is not installed (pip install kubernetes-validate)")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHART = os.path.join(ROOT, "deploy", "helm", "aegis")
LABELS = ["app.kubernetes.io/part-of: aegis-sentinel", "app.kubernetes.io/managed-by: Helm"]


def validate_docs(docs, where, version, skip_crd=True):
    ok = bad = skipped = 0
    errs = []
    for doc in docs:
        if not doc:
            continue
        if skip_crd and str(doc.get("apiVersion", "")).startswith("monitoring.coreos.com"):
            skipped += 1
            continue
        kind = doc.get("kind")
        try:
            kubernetes_validate.validate(doc, version, strict=True)
            ok += 1
        except Exception as e:  # noqa: BLE001
            bad += 1
            errs.append(f"{where} [{kind}]: {type(e).__name__}: {e}")
    return ok, bad, skipped, errs


# --- minimal Helm renderer (the subset of template actions the chart uses) ---
def _render_chart():
    values = yaml.safe_load(open(os.path.join(CHART, "values.yaml")))

    def getpath(p):
        cur = values
        for k in p.split("."):
            cur = cur[k]
        return cur

    inc = re.compile(r'^(\s*){{-?\s*include "aegis.labels" \. \| nindent (\d+)\s*}}\s*$')
    val = re.compile(r'{{\s*\.Values\.([a-zA-Z0-9_.]+)\s*}}')
    out_docs = []
    for f in sorted(glob.glob(os.path.join(CHART, "templates", "*.yaml"))):
        lines, stack = [], []
        for line in open(f).read().splitlines():
            s = line.strip()
            mif = re.match(r'^{{-?\s*if (.+?)\s*}}$', s)
            mend = re.match(r'^{{-?\s*end\s*}}$', s)
            if mif:
                cond = mif.group(1).strip()
                stack.append(bool(getpath(cond[len(".Values."):])) if cond.startswith(".Values.") else True)
                continue
            if mend:
                stack.pop()
                continue
            if not all(stack):
                continue
            m = inc.match(line)
            if m:
                pad = " " * int(m.group(2))
                lines.extend(pad + lbl for lbl in LABELS)
                continue
            lines.append(val.sub(lambda mm: str(getpath(mm.group(1))), line))
        out_docs.extend(yaml.safe_load_all("\n".join(lines)))
    return out_docs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--k8s", default="1.30")
    args = ap.parse_args()

    total_ok = total_bad = total_skip = 0
    all_errs = []
    for f in sorted(glob.glob(os.path.join(ROOT, "deploy", "k8s", "*.yaml"))):
        ok, bad, skip, errs = validate_docs(yaml.safe_load_all(open(f)), os.path.basename(f), args.k8s)
        total_ok += ok; total_bad += bad; total_skip += skip; all_errs += errs
    print(f"plain manifests:  VALID {total_ok}  INVALID {total_bad}  CRD-skipped {total_skip}")

    cok, cbad, cskip, cerrs = validate_docs(_render_chart(), "helm", args.k8s)
    all_errs += cerrs
    print(f"helm (defaults):  VALID {cok}  INVALID {cbad}  CRD-skipped {cskip}")

    for e in all_errs:
        print("  -", e)
    if total_bad or cbad:
        sys.exit(1)
    print("all manifests valid")


if __name__ == "__main__":
    main()
