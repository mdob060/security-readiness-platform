#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Two-pass page-map builder.
Pass 1: build the DOCX with blank TOC numbers, render to PDF.
Then read each PDF page's printed footer label (roman in front matter, arabic in
the body) and map every TOC heading to the label of the page it starts on.
Pass 2 (done by the caller): rebuild the DOCX with this accurate page map.
The TOC paragraph count is identical whether the numbers are present or blank, so
pagination is stable between the two passes.
"""
import json, re, subprocess, os, sys
import pypdf
import build_report as B
import chapters as CH

SCR = "/tmp/claude-0/s/569881612377/scratchpad"
DOCX = f"{SCR}/AEGIS_FYP_NEW.docx"
PDF = f"{SCR}/pdfout/AEGIS_FYP_NEW.pdf"
BUILD = B.BUILD

def zip_docx():
    if os.path.exists(DOCX):
        os.remove(DOCX)
    subprocess.run(["zip", "-r", "-X", "-q", DOCX, "[Content_Types].xml", "_rels", "docProps", "word"],
                   cwd=BUILD, check=True)

def render_pdf():
    os.makedirs(f"{SCR}/pdfout", exist_ok=True)
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", f"{SCR}/pdfout", DOCX],
                   check=True, capture_output=True, timeout=240)

def norm(s):
    return re.sub(r"\s+", " ", s).strip()

ROMAN = re.compile(r"^[ivxlcdm]+$", re.I)
NUM = re.compile(r"^\d+$")

def page_label(txt):
    """The printed footer label = last standalone roman/number token on the page."""
    toks = [t.strip() for t in re.split(r"\s+", txt) if t.strip()]
    for t in reversed(toks):
        if NUM.match(t) or ROMAN.match(t.lower()):
            return t
    return ""

def main():
    # Pass 1: build with an empty page map (blank numbers) so pagination is final.
    B.main(pagemap={})
    zip_docx()
    render_pdf()
    reader = pypdf.PdfReader(PDF)
    pages = [norm(p.extract_text() or "") for p in reader.pages]
    labels = [page_label(p.extract_text() or "") for p in reader.pages]

    # locate the first body page (section 1.1)
    body0 = next(i for i, t in enumerate(pages) if "Background of the Project" in t and "CONTENTS" not in t.upper())

    def find(substr, after=0, before=None):
        before = before if before is not None else len(pages)
        key = norm(substr)
        for i in range(after, before):
            if key in pages[i]:
                return i
        return None

    pm = {}
    def put(head, idx):
        if idx is not None and labels[idx]:
            pm[head] = labels[idx]

    # front matter (before body); the title page carries no numeric footer
    pm["Title page"] = "i"
    for h, token in [("Certification", "CERTIFICATION"), ("Declaration", "DECLARATION"),
                     ("Acknowledgement", "ACKNOWLEDGEMENT"), ("Synopsis", "SYNOPSIS"),
                     ("Table of Contents", "TABLE OF CONTENTS")]:
        put(h, find(token, 0, body0))

    # chapters (search by their title text, in the body)
    chapters = [(f"Chapter {b[1]}: {b[2]}", b[2]) for b in CH.BODY if b[0] == "CH"]
    for head, title in chapters:
        put(head, find(title, body0))

    # one-decimal sections
    for b in CH.BODY:
        if b[0] == "S" and re.match(r"^\d+\.\d+ ", b[1]) and not re.match(r"^\d+\.\d+\.\d+", b[1]):
            put(b[1], find(b[1], body0))

    # references: the page holding reference [1]
    put("References", find("Zero Trust Architecture", body0))

    # appendices
    for b in CH.APPENDICES:
        if b[0] == "APP":
            put(b[1], find(b[1], body0))

    json.dump(pm, open(f"{SCR}/fyp/pagemap.json", "w"), ensure_ascii=False)
    print(f"body starts at PDF page {body0} (label {labels[body0]}); mapped {len(pm)} headings")
    missing = []
    for b in CH.BODY:
        if b[0] == "S" and re.match(r"^\d+\.\d+ ", b[1]) and not re.match(r"^\d+\.\d+\.\d+", b[1]) and b[1] not in pm:
            missing.append(b[1])
    if missing:
        print("WARNING unmapped sections:", missing)
    return pm

if __name__ == "__main__":
    main()
