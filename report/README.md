# AEGIS — Final Year Project Report

This directory holds the Final Year Project report for AEGIS and the source that
builds it.

- **`AEGIS_Final_Year_Project_Report.docx`** — the report (editable Word document),
  built on the approved faculty template. This is the deliverable.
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

The report covers, in the approved structure: Introduction (background, problem
statement, aim and objectives, scope, specifications); System Methodology and Analysis
(methodology, a literature review with references, existing systems, proposed system,
requirements, feasibility, risk, design); System Architecture and Implementation (core
implementation, advanced security capabilities, testing and verification, future work);
Project Management; Project Outcome and Benefits; References; and Appendices A–F.

## Rebuilding

The generator was run in the project's build environment, where the approved template
and a LibreOffice/`soffice` renderer were available; the paths in `build_report.py` and
`pagemap_build.py` point at that build location. To rebuild elsewhere, adjust those
paths to the approved template and run `python src/pagemap_build.py` (pass 1 + page map)
followed by `python src/build_report.py` (final assembly), then zip the build directory
into a `.docx`. All report content is truthful to the AEGIS system in this repository.
