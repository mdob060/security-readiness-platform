# AEGIS — Final Year Project Report

This directory holds the Final Year Project report for AEGIS and the source that
builds it.

- **`AEGIS_Final_Year_Project_Report.docx`** — the report (editable Word document),
  built on the approved faculty template. This is the deliverable.
- **`AEGIS_Final_Year_Project_Report.pdf`** — a rendered PDF of the same document,
  for reading and printing.
- **`src/`** — the generator that assembles the report:
  - `content.py` — front-matter content (title, author, acknowledgement, synopsis).
  - `chapters.py` — the body chapters, references and appendices as structured
    blocks (chapter / section / paragraph / list / figure / table / code / reference).
  - `build_report.py` — assembles the blocks onto the approved template, matching its
    styles, and writes `document.xml`, image relationships and footers.
  - `pagemap_build.py` — two-pass page-map builder: renders the document to PDF, reads
    the printed page label of each heading, and writes `pagemap.json` so the table of
    contents carries accurate page numbers.
  - `pagemap.json` — the generated heading → page-number map.
- **`figures/`** — the diagrams and screenshots referenced by the report (architecture,
  ERD, DFD, use-case, sequence diagrams, Merkle log, and live console screenshots).

## Contents

The report covers, in the approved five-chapter faculty structure: Introduction
(background, threat landscape, problem statement, aim and objectives, scope,
limitations and residual risks, specifications); System Methodology and Analysis
(methodology; an extended literature review spanning zero-trust, WAFs, signed CDNs,
tamper-evident logging, consensus, SOAR, passkeys, cloud-native operation, DDoS,
bot management, machine-learning anomaly detection, API security, deception and
alerting; a competitive comparison with Cloudflare, Akamai, Fastly, CloudFront,
Imperva and the open-source WAF stack; proposed system; requirements; feasibility;
risk analysis with a STRIDE threat model and attack-surface analysis; design);
System Architecture and Implementation (core implementation, advanced security
capabilities including the deception honeypot, real-time alerting, the security
response-header/CSP engine, SIEM export, scoped API keys, the persisted anomaly
model, bot detection, stateless JWT tokens, signed backup/restore and the
policy-as-code engine, a test suite
broken down by area, a resilience-experiment table, performance notes, and future
work); Project Management; Project Outcome and Benefits (including a feature-by-feature
comparative evaluation against Cloudflare with each capability classified as
implemented, partial or planned); 41 IEEE-style references; and Appendices A–H
(screenshots, database schema, API, requirements, evaluation, advanced-technology
code excerpts, a glossary of terms and abbreviations, and genuine captured API
evidence for the eight advanced capabilities).

Every capability is described honestly: features are marked implemented, partial or
planned, no measurement is invented, and no credential or secret appears anywhere in
the document.

## Rebuilding

The generator was run in the project's build environment, where the approved template
and a LibreOffice/`soffice` renderer were available; the paths in `build_report.py` and
`pagemap_build.py` point at that build location. To rebuild elsewhere, adjust those
paths to the approved template and run `python src/pagemap_build.py` (pass 1 + page map)
followed by `python src/build_report.py` (final assembly), then zip the build directory
into a `.docx`. All report content is truthful to the AEGIS system in this repository.
