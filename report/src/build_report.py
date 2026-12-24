#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Assemble the AEGIS FYP report onto the approved (Hafez) template."""
import re, os, shutil, html
from PIL import Image
import content as C
import chapters as CH

BUILD="/tmp/claude-0/s/569881612377/scratchpad/build"
DIA="/tmp/claude-0/s/569881612377/scratchpad/fyp/dia"
DOC=f"{BUILD}/word/document.xml"
EMU=914400

def esc(s): return html.escape(s, quote=False)

# ---------- paragraph emitters (match Hafez styles) ----------
def p_body(text):
    return ('<w:p><w:pPr><w:spacing w:line="360" w:lineRule="auto"/><w:jc w:val="both"/></w:pPr>'
            f'<w:r><w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p>')
def p_section(text):
    return ('<w:p><w:pPr><w:spacing w:before="240" w:line="360" w:lineRule="auto"/></w:pPr>'
            f'<w:r><w:rPr><w:b/><w:bCs/></w:rPr><w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p>')
def p_chapter(num, title):
    return ('<w:p><w:pPr><w:pageBreakBefore/><w:spacing w:after="240" w:line="480" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>'
            f'<w:r><w:rPr><w:b/><w:bCs/></w:rPr><w:t>Chapter {num}</w:t></w:r>'
            f'<w:r><w:rPr><w:b/><w:bCs/></w:rPr><w:br/><w:t>{esc(title)}</w:t></w:r></w:p>')
def p_appendix(title):
    return ('<w:p><w:pPr><w:pageBreakBefore/><w:spacing w:after="240" w:line="480" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>'
            f'<w:r><w:rPr><w:b/><w:bCs/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr><w:t>{esc(title)}</w:t></w:r></w:p>')
def p_list(items):
    out=[]
    for it in items:
        out.append('<w:p><w:pPr><w:pStyle w:val="ListParagraph"/><w:numPr><w:ilvl w:val="0"/>'
                   '<w:numId w:val="1"/></w:numPr><w:spacing w:line="360" w:lineRule="auto"/><w:jc w:val="both"/></w:pPr>'
                   f'<w:r><w:t xml:space="preserve">{esc(it)}</w:t></w:r></w:p>')
    return ''.join(out)
def p_caption(text):
    return ('<w:p><w:pPr><w:spacing w:after="240"/><w:jc w:val="center"/></w:pPr>'
            f'<w:r><w:rPr><w:i/><w:iCs/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr>'
            f'<w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p>')
def p_reference(num, text):
    # IEEE-style numbered reference with hanging indent and a tab after [n]
    return ('<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="560"/></w:tabs>'
            '<w:spacing w:after="80" w:line="276" w:lineRule="auto"/>'
            '<w:ind w:left="560" w:hanging="560"/><w:jc w:val="both"/></w:pPr>'
            f'<w:r><w:t xml:space="preserve">[{num}]</w:t><w:tab/>'
            f'<w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p>')
def p_code(text):
    # monospaced, left, single spacing, small; preserve line breaks via <w:br/>
    lines=text.split("\n")
    runs=[]
    for i,ln in enumerate(lines):
        if i>0: runs.append('<w:br/>')
        runs.append(f'<w:t xml:space="preserve">{esc(ln) if ln else ""}</w:t>')
    return ('<w:p><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/>'
            '<w:ind w:left="360"/></w:pPr>'
            f'<w:r><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:cs="Courier New"/>'
            f'<w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr>{"".join(runs)}</w:r></w:p>')

# ---------- image handling ----------
IMG_REG=[]  # (rid, media_name)
def find_img(key):
    for ext in ("png","jpg","jpeg"):
        p=f"{DIA}/{key}.{ext}"
        if os.path.exists(p): return p, ext
    raise FileNotFoundError(key)

def emu_fit(path, max_w_in=6.0, max_h_in=6.4):
    im=Image.open(path); w,h=im.size
    wi=max_w_in; hi=wi*h/w
    if hi>max_h_in:
        hi=max_h_in; wi=hi*w/h
    return int(wi*EMU), int(hi*EMU)

_imgcounter=[0]
def p_figure(key):
    _imgcounter[0]+=1; idx=_imgcounter[0]
    path,ext=find_img(key)
    media=f"image{100+idx}.{ext}"
    shutil.copy(path, f"{BUILD}/word/media/{media}")
    rid=f"rId{900+idx}"
    IMG_REG.append((rid, media))
    cx,cy=emu_fit(path)
    did=5000+idx
    draw=(f'<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">'
          f'<wp:extent cx="{cx}" cy="{cy}"/><wp:effectExtent l="0" t="0" r="0" b="0"/>'
          f'<wp:docPr id="{did}" name="Picture {did}"/>'
          f'<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr>'
          f'<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
          f'<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
          f'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
          f'<pic:nvPicPr><pic:cNvPr id="{did}" name="Picture {did}"/><pic:cNvPicPr><a:picLocks noChangeAspect="1" noChangeArrowheads="1"/></pic:cNvPicPr></pic:nvPicPr>'
          f'<pic:blipFill><a:blip r:embed="{rid}"/><a:srcRect/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
          f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
          f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:noFill/><a:ln><a:noFill/></a:ln></pic:spPr>'
          f'</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>')
    return ('<w:p><w:pPr><w:spacing w:before="120" w:line="360" w:lineRule="auto"/><w:jc w:val="center"/>'
            '<w:rPr><w:noProof/></w:rPr></w:pPr>'
            f'<w:r><w:rPr><w:noProof/></w:rPr>{draw}</w:r></w:p>')

# ---------- table ----------
def p_table(headers, rows, caption):
    ncol=len(headers); total=9360; cw=total//ncol
    grid=''.join(f'<w:gridCol w:w="{cw}"/>' for _ in range(ncol))
    def cell(text,hdr=False):
        shd='<w:shd w:val="clear" w:color="auto" w:fill="1F2A44"/>' if hdr else ''
        rpr='<w:rPr><w:b/><w:bCs/><w:color w:val="FFFFFF"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr>' if hdr else '<w:rPr><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr>'
        return (f'<w:tc><w:tcPr><w:tcW w:w="{cw}" w:type="dxa"/>{shd}'
                '<w:tcMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tcMar>'
                '<w:vAlign w:val="center"/></w:tcPr>'
                f'<w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/></w:pPr>'
                f'<w:r>{rpr}<w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p></w:tc>')
    trs=['<w:tr><w:trPr><w:tblHeader/></w:trPr>'+''.join(cell(h,True) for h in headers)+'</w:tr>']
    for r in rows:
        trs.append('<w:tr>'+''.join(cell(c) for c in r)+'</w:tr>')
    tbl=('<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/>'
         '<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:left w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
         '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:right w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
         '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="auto"/></w:tblBorders>'
         '<w:tblLayout w:type="fixed"/><w:tblLook w:val="04A0" w:firstRow="1" w:lastRow="0" w:firstColumn="1" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/></w:tblPr>'
         f'<w:tblGrid>{grid}</w:tblGrid>{"".join(trs)}</w:tbl>')
    # caption after table
    return tbl + p_caption(caption)

# ---------- build body from blocks ----------
REQS=open("/home/user/security-readiness-platform/requirements.txt").read().strip()
def emit_blocks(blocks):
    out=[]
    for b in blocks:
        k=b[0]
        if k=="CH": out.append(p_chapter(b[1],b[2]))
        elif k=="APP": out.append(p_appendix(b[1]))
        elif k=="S": out.append(p_section(b[1]))
        elif k=="P": out.append(p_body(b[1]))
        elif k=="LIST": out.append(p_list(b[1]))
        elif k=="FIG": out.append(p_figure(b[1])+p_caption(b[2]))
        elif k=="TBL": out.append(p_table(b[1],b[2],b[3]))
        elif k=="CODE":
            txt=REQS if b[1]=="__REQUIREMENTS__" else b[1]
            out.append(p_code(txt))
        elif k=="REFHEAD": out.append(p_appendix(b[1]))
        elif k=="REF": out.append(p_reference(b[1], b[2]))
    return ''.join(out)

# ---------- TOC ----------
def toc_entry(title, page, bold=False, indent=0):
    b='<w:b/><w:bCs/>' if bold else ''
    ind=f'<w:ind w:left="{indent}"/>' if indent else ''
    rpr=f'<w:rPr>{b}</w:rPr>' if b else ''
    return (f'<w:p><w:pPr><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="9026"/></w:tabs>'
            f'<w:spacing w:after="100" w:line="300" w:lineRule="auto"/>{ind}</w:pPr>'
            f'<w:r>{rpr}<w:t xml:space="preserve">{esc(title)}</w:t></w:r>'
            f'<w:r>{rpr}<w:tab/><w:t>{page}</w:t></w:r></w:p>')

def build_toc(pagemap):
    e=[]
    # front matter
    e.append(toc_entry("Title page", pagemap.get("Title page","i"), bold=True))
    for t in ["Certification","Declaration","Acknowledgement","Synopsis","Table of Contents"]:
        e.append(toc_entry(t, pagemap.get(t,""), bold=True))
    # chapters/sections
    structure=[
      ("Chapter 1: Introduction",["1.1 Background of the Project","1.2 Project Goal","1.3 Project Scope","1.4 Software Specification","1.5 Hardware Configuration","1.6 Software Description","1.7 Network Requirements","1.8 Security Considerations"]),
      ("Chapter 2: System Methodology and Analysis",["2.1 Methodology","2.2 Literature Review","2.3 Existing Systems and Commercial Solutions","2.4 Proposed System","2.5 Requirement Analysis","2.6 Feasibility Study","2.7 Risk Analysis","2.8 System Design"]),
      ("Chapter 3: System Architecture and Implementation",["3.1 System Architecture","3.2 Core Implementation","3.3 Advanced Security Capabilities","3.4 Testing and Verification","3.5 Scope for Future Enhancements"]),
      ("Chapter 4: Project Management",["4.1 Project Plan","4.2 Gantt Chart","4.3 Budget and Cost Estimation","4.4 Legal and Ethical Considerations"]),
      ("Chapter 5: Project Outcome and Benefits",["5.1 Key Achievements","5.2 Benefits to Stakeholders","5.3 ROI Analysis","5.4 Comparative Evaluation against Cloudflare","5.5 Recommendations for Future Projects","5.6 Conclusion"]),
    ]
    for ch,secs in structure:
        e.append(toc_entry(ch, pagemap.get(ch,""), bold=True))
        for s in secs:
            e.append(toc_entry(s, pagemap.get(s,""), indent=360))
    e.append(toc_entry("References", pagemap.get("References",""), bold=True))
    for ap in ["Appendix A: Application Screenshots","Appendix B: Database Schema","Appendix C: API Endpoint (Simplified)","Appendix D: Requirements File (requirements.txt)","Appendix E: Evaluation Summary","Appendix F: Advanced Technology Excerpts","Appendix G: Glossary and Abbreviations","Appendix H: Verification Evidence for the Advanced Capabilities"]:
        e.append(toc_entry(ap, pagemap.get(ap,""), bold=True))
    return ''.join(e)

# ---------- front matter transform ----------
def transform_front(front):
    HAFEZ_TITLE="USB SECURITY SCANNER: A FORENSIC ANALYSIS AND THREAT-PREVENTION SYSTEM FOR REMOVABLE USB STORAGE MEDIA"
    front=front.replace(HAFEZ_TITLE, C.TITLE_UPPER)
    front=front.replace("Hafez Faisal Hesham Mohammed", C.NAME)
    front=front.replace("0121240324483", C.SID)
    front=front.replace("(Cybersecurity)", C.PROGRAM_PAREN)
    # replace certification body paragraph
    cert_new=('<w:p><w:pPr><w:spacing w:line="360" w:lineRule="auto"/><w:jc w:val="both"/></w:pPr><w:r>'
      f'<w:t xml:space="preserve">This is to certify that this project work entitled "{C.TITLE_MIXED}" is a bonafide work done by {C.NAME} ({C.SID}) in partial fulfillment of the requirements for the award of Degree of Bachelor of Computer Science (Hons) {C.PROGRAM_PAREN} of Lincoln University College.</w:t></w:r></w:p>')
    front=re.sub(r'<w:p\b[^>]*>(?:(?!</w:p>).)*?This is to certify that this project work entitled.*?</w:p>', cert_new, front, count=1, flags=re.S)
    # replace declaration first paragraph
    decl_new=('<w:p><w:pPr><w:spacing w:line="360" w:lineRule="auto"/><w:jc w:val="both"/></w:pPr><w:r>'
      f'<w:t xml:space="preserve">I, {C.NAME} ({C.SID}), hereby declare that this Final Year Project work entitled "{C.TITLE_MIXED}", submitted to Lincoln University College, in partial fulfilment for the award of Bachelor of Computer Science (Hons) {C.PROGRAM_PAREN} is a record of original work done by me under the supervision and guidance of DR. MUNIR KOLAPO YAHYA-IMAM, Deputy Pro-Dean, School of AI Computing and Multimedia, Lincoln University College, Malaysia.</w:t></w:r></w:p>')
    front=re.sub(r'<w:p\b[^>]*>(?:(?!</w:p>).)*?hereby declare that this Final Year Project.*?</w:p>', decl_new, front, count=1, flags=re.S)
    # replace ACK body (between ACKNOWLEDGEMENT heading and SYNOPSIS heading)
    front=replace_between(front, "ACKNOWLEDGEMENT", "SYNOPSIS", ''.join(p_body(t) for t in C.ACK))
    # replace SYNOPSIS body (between SYNOPSIS heading and TABLE OF CONTENTS heading)
    front=replace_between(front, "SYNOPSIS", "TABLE OF CONTENTS", ''.join(p_body(t) for t in C.SYNOPSIS))
    return front

def replace_between(front, head_a, head_b, new_body):
    # find end of heading paragraph containing head_a, and start of paragraph containing head_b
    ma=re.search(rf'<w:p\b[^>]*>(?:(?!</w:p>).)*?{head_a}</w:t>.*?</w:p>', front, re.S)
    end_a=ma.end()
    mb=re.search(rf'<w:p\b[^>]*>(?:(?!</w:p>).)*?{head_b}</w:t>', front, re.S)
    start_b=mb.start()
    return front[:end_a] + new_body + front[start_b:]

# ---------- main assembly ----------
PRISTINE="/tmp/claude-0/s/569881612377/scratchpad/ref_hafez/unz"
def main(pagemap=None):
    # reset build dir from the pristine approved template (idempotent)
    if os.path.exists(BUILD): shutil.rmtree(BUILD)
    shutil.copytree(PRISTINE, BUILD)
    if pagemap is None:
        pj="/tmp/claude-0/s/569881612377/scratchpad/fyp/pagemap.json"
        if os.path.exists(pj):
            import json; pagemap=json.load(open(pj))
    pagemap=pagemap or {}
    _imgcounter[0]=0; IMG_REG.clear()
    xml=open(DOC,encoding='utf-8').read()
    pre=xml[:xml.index('<w:body>')+len('<w:body>')]
    post='</w:body></w:document>'
    bodyc=xml[xml.index('<w:body>')+len('<w:body>'):xml.rindex('</w:body>')]
    # locate Chapter 1 paragraph start
    mch1=re.search(r'<w:p\b[^>]*>(?:(?!</w:p>).)*?<w:t>Chapter 1</w:t>', bodyc, re.S)
    front=bodyc[:mch1.start()]
    # final sectPr (body-level, last one)
    msect=re.search(r'<w:sectPr\b(?:(?!</w:sectPr>).)*?</w:sectPr>\s*$', bodyc.rstrip(), re.S)
    final_sect=msect.group(0)
    # transform front
    front=transform_front(front)
    # replace TOC body (between TABLE OF CONTENTS heading and the trailing sectPr paragraph)
    toc_xml=build_toc(pagemap)
    # find TOC heading end
    mt=re.search(r'<w:p\b[^>]*>(?:(?!</w:p>).)*?TABLE OF CONTENTS</w:t>.*?</w:p>', front, re.S)
    end_toc_head=mt.end()
    # trailing sectPr paragraph in front (the last <w:p> that contains <w:sectPr)
    msecp=list(re.finditer(r'<w:p\b[^>]*>(?:(?!</w:p>).)*?<w:sectPr\b.*?</w:p>', front, re.S))
    sect_para_start=msecp[-1].start()
    front=front[:end_toc_head] + toc_xml + front[sect_para_start:]
    # body
    body_xml=emit_blocks(CH.BODY) + emit_blocks(CH.REFERENCES) + emit_blocks(CH.APPENDICES)
    newbody = pre + front + body_xml + final_sect + post
    open(DOC,'w',encoding='utf-8').write(newbody)
    # add image rels
    ensure_ct()
    add_rels()
    # fix footers for dynamic page numbers
    fix_footers()
    print("document assembled; images:",len(IMG_REG))
    return len(IMG_REG)

def ensure_ct():
    p=f"{BUILD}/[Content_Types].xml"
    s=open(p,encoding='utf-8').read()
    if 'Extension="jpg"' not in s:
        s=s.replace('<Default Extension="png"','<Default Extension="jpg" ContentType="image/jpeg"/><Default Extension="png"')
        open(p,'w',encoding='utf-8').write(s)

def add_rels():
    rp=f"{BUILD}/word/_rels/document.xml.rels"
    r=open(rp,encoding='utf-8').read()
    adds=''.join(f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{media}"/>' for rid,media in IMG_REG)
    r=r.replace('</Relationships>', adds+'</Relationships>')
    open(rp,'w',encoding='utf-8').write(r)

def fix_footers():
    # footer2 (front matter) -> roman PAGE field ; footer3 (body) -> arabic PAGE field
    fld=('<w:p><w:pPr><w:jc w:val="center"/></w:pPr>'
         '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
         '<w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
         '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    for fn in ("footer2.xml","footer3.xml"):
        p=f"{BUILD}/word/{fn}"
        s=open(p,encoding='utf-8').read()
        s=re.sub(r'<w:p\b.*</w:p>', fld, s, flags=re.S)
        open(p,'w',encoding='utf-8').write(s)

if __name__=="__main__":
    main()
