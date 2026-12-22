"""Builds the IEEE Access Word version from the IEEE Access LaTeX build.

    python paper/ieee_access/build.py        # first: LaTeX build (writes the .tex and .aux)
    python paper/ieee_access/build_docx.py   # then:  Word build -> pq_shield_access.docx

Container: IEEE's official IEEE Access Word template (template/Access-Template-2024.docx),
so its styles, page setup, headers, footers and title-block layout are kept.
Body: pandoc converts a prepared copy of pq_shield_access.tex (equations become
native Word equations). Every number -- sections, tables, figures, equations,
citations, cross-references -- is taken from the LaTeX build's .aux and written
as literal text, so the Word file matches the PDF exactly; the template styles'
automatic list numbering is switched off where it would renumber. Wide
(two-column) figures and tables sit in short single-column sections, as in the
template.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAPER = HERE.parent
TEMPLATE_DOCX = HERE / "template" / "Access-Template-2024.docx"
TEX = HERE / "pq_shield_access.tex"
AUX = HERE / "pq_shield_access.aux"
OUT = HERE / "pq_shield_access.docx"
PANDOC = os.environ.get("PANDOC", "pandoc")

RUNNING_HEAD_AUTHOR = "K et al."
RUNNING_HEAD_TITLE = "Post-Quantum Signature Schedules for Streaming LLM Inference"

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


# ----------------------------------------------------------------------------- LaTeX helpers

def balanced(s: str, i: int) -> tuple[str, int]:
    """s[i] == '{'; return (content, index after the closing brace)."""
    assert s[i] == "{", s[i:i + 30]
    depth, j = 0, i
    while True:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return s[i + 1:j], j + 1
        j += 1


def read_labels() -> dict[str, str]:
    aux = AUX.read_text()
    labels = {}
    for m in re.finditer(r"\\newlabel\{([^}]*)\}\{", aux):
        group, _ = balanced(aux, m.end() - 1)
        num, _ = balanced(group, 0)
        num = re.sub(r"\\mbox\s*", "", num).replace("{", "").replace("}", "").strip()
        labels[m.group(1)] = num
    return labels


def cite_text(nums: list[int]) -> str:
    nums = sorted(set(nums))
    out, i = [], 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        if j - i >= 2:
            out.append(f"[{nums[i]}]–[{nums[j]}]")
        else:
            out.extend(f"[{n}]" for n in nums[i:j + 1])
        i = j + 1
    return ", ".join(out)


def roman(n: int) -> str:
    vals = [(10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]
    out = ""
    for v, r in vals:
        while n >= v:
            out, n = out + r, n - v
    return out


def prepare_tex(labels: dict[str, str]) -> tuple[str, dict]:
    src = TEX.read_text()
    front = {
        "title": balanced(src, src.index("\\title{") + 6)[0],
        "abstract": src[src.index("\\begin{abstract}") + 16:src.index("\\end{abstract}")].strip(),
        "keywords": src[src.index("\\begin{keywords}") + 16:src.index("\\end{keywords}")].strip(),
        "address": balanced(src, src.index("\\address[1]{") + 11)[0],
        "tfootnote": balanced(src, src.index("\\tfootnote{") + 10)[0],
        "corresp": balanced(src, src.index("\\corresp{") + 8)[0],
    }
    body = src[src.index("\\section{Introduction}"):src.index("\\EOD")]
    body = re.sub(r"(?m)(?<!\\)%.*$", "", body)  # comments

    # inline \input{tables/...}
    body = re.sub(r"\\input\{(tables/[^}]+)\}",
                  lambda m: (HERE / (m.group(1) + ("" if m.group(1).endswith(".tex") else ".tex"))).read_text(), body)

    # bibliography -> numbered paragraphs
    bib_start = body.index("\\begin{thebibliography}")
    bib_end = body.index("\\end{thebibliography}") + len("\\end{thebibliography}")
    bib = body[bib_start:bib_end]
    items = re.findall(r"\\bibitem\{([^}]+)\}(.*?)(?=\\bibitem\{|\\end\{thebibliography\})", bib, flags=re.S)
    keynum = {k: i + 1 for i, (k, _) in enumerate(items)}
    refs = "\\section*{References}\n\n" + "\n\n".join(
        f"QQREFQQ[{keynum[k]}]QQTABQQ {' '.join(t.split())}" for k, t in items) + "\n\n"
    body = body[:bib_start] + refs + body[bib_end:]

    # citations, cross-references
    body = re.sub(r"~?\\cite\{([^}]+)\}",
                  lambda m: "~" + cite_text([keynum[k.strip()] for k in m.group(1).split(",")]), body)
    body = re.sub(r"\\eqref\{([^}]+)\}", lambda m: f"({labels[m.group(1)]})", body)
    body = re.sub(r"\\ref\{([^}]+)\}", lambda m: labels.get(m.group(1), "??"), body)

    # biographies
    body = re.sub(r"\\begin\{IEEEbiographynophoto\}\{([^}]+)\}(.*?)\\end\{IEEEbiographynophoto\}",
                  lambda m: f"QQBIOQQ\\textbf{{{m.group(1)}}} {' '.join(m.group(2).split())}\n\n", body, flags=re.S)

    # section numbers as literal text (IEEE style: I., II., ...; A., B., ... within a section)
    out, sec, sub, pos = [], 0, 0, 0
    for m in re.finditer(r"\\(section|subsection)(\*?)\{", body):
        title, end = balanced(body, m.end() - 1)
        out.append(body[pos:m.start()])
        if m.group(2):
            out.append(f"\\{m.group(1)}*{{{title}}}")
        elif m.group(1) == "section":
            sec, sub = sec + 1, 0
            out.append(f"\\section{{{roman(sec)}. {title}}}")
        else:
            sub += 1
            out.append(f"\\subsection{{{chr(64 + sub)}. {title}}}")
        pos = end
    out.append(body[pos:])
    body = "".join(out)

    # floats: literal caption numbers, PNG images at column/text width, wide-float markers
    def float_repl(m):
        env, inner = m.group(1), m.group(2)
        wide = env.endswith("*")
        kind = "table" if env.startswith("table") else "figure"
        lab = re.search(r"\\label\{([^}]+)\}", inner)
        num = labels.get(lab.group(1), "?") if lab else "?"
        ci = inner.find("\\caption{")
        if ci >= 0:
            cap, cend = balanced(inner, ci + 8)
            prefix = f"TABLE {num}. " if kind == "table" else f"FIGURE {num}. "
            inner = inner[:ci] + "\\caption{" + prefix + cap + "}" + inner[cend:]
        width = "6.9in" if wide else "3.35in"
        inner = re.sub(r"\\includegraphics(\[[^\]]*\])?\{([^}]+)\}",
                       lambda g: f"\\includegraphics[width={width}]{{{Path(g.group(2)).stem}.png}}", inner)
        block = f"\\begin{{{env.rstrip('*')}}}{inner}\\end{{{env.rstrip('*')}}}"
        return f"\n\nQQWIDESTARTQQ\n\n{block}\n\nQQWIDEENDQQ\n\n" if wide else block

    body = re.sub(r"\\begin\{(table\*?|figure\*?)\}(?:\[[^\]]*\])?(.*?)\\end\{\1\}", float_repl, body, flags=re.S)

    # equations: number them like LaTeX does
    eq = [0]

    def eq_repl(m):
        eq[0] += 1
        content = re.sub(r"\\label\{[^}]+\}", "", m.group(1)).strip().rstrip(",")
        return f"\\[ {content} \\qquad ({eq[0]}) \\]"

    body = re.sub(r"\\begin\{equation\}(.*?)\\end\{equation\}", eq_repl, body, flags=re.S)

    # things pandoc does not need or know
    for pat in (r"\\FloatBarrier", r"\\centering", r"\\setlength\{\\tabcolsep\}\{[^}]*\}", r"\\addlinespace(\[[^\]]*\])?",
                r"\\cmidrule(\([^)]*\))?\{[^}]*\}", r"\\(footnotesize|scriptsize|small)\b", r"\\PARstart\{A\}\{I\}",
                r"\\label\{[^}]+\}"):
        body = re.sub(pat, "AI" if "PARstart" in pat else "", body)
    body = re.sub(r"L\{([^}]+)\}", r"p{\1}", body)
    body = body.replace("\\checkmark", "✓").replace("\\textmu", "µ").replace("\\,", "\u2009")
    body = body.replace("X25519\\-MLKEM768", "X25519MLKEM768")

    doc = ("\\documentclass{article}\n\\usepackage{amsmath,amssymb,booktabs,array,graphicx}\n"
           "\\begin{document}\n" + body + "\n\\end{document}\n")
    return doc, front


def latex_to_text(s: str) -> str:
    s = re.sub(r"\$([^$]*)\$", lambda m: m.group(1).replace("\\infty", "∞").replace("=", " = "), s)
    s = s.replace("\\%", "%").replace("--", "–").replace("~", " ").replace("\\,", " ")
    s = re.sub(r"\\[a-zA-Z]+\{([^}]*)\}", r"\1", s)
    return " ".join(s.split())


# ----------------------------------------------------------------------------- docx helpers

def esc(t: str) -> str:
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def first_rpr(p: str, need: str | None = None) -> str:
    for r in re.findall(r"<w:r[ >].*?</w:r>", p, flags=re.S):
        if need and need not in r:
            continue
        m = re.search(r"<w:rPr>.*?</w:rPr>", r, flags=re.S)
        if re.search(r"<w:t[ >]", r):
            return m.group(0) if m else ""
    return ""


def ppr(p: str) -> str:
    m = re.search(r"<w:pPr>.*?</w:pPr>", p, flags=re.S)
    return m.group(0) if m else ""


def run(text: str, rpr: str = "") -> str:
    return f'<w:r>{rpr}<w:t xml:space="preserve">{esc(text)}</w:t></w:r>'


def sect(header: str, footer_odd: str, footer_even: str, cols: int, continuous: bool = True,
         header_even: str | None = None) -> str:
    refs = (f'<w:headerReference w:type="default" r:id="{header}"/>'
            f'<w:headerReference w:type="even" r:id="{header_even or header}"/>'
            f'<w:footerReference w:type="default" r:id="{footer_odd}"/>'
            f'<w:footerReference w:type="even" r:id="{footer_even}"/>')
    col = '<w:cols w:num="2" w:space="400"/>' if cols == 2 else '<w:cols w:space="720"/>'
    return (f"<w:sectPr>{refs}{'<w:type w:val=\"continuous\"/>' if continuous else ''}"
            '<w:pgSz w:w="11520" w:h="15660" w:code="1"/>'
            '<w:pgMar w:top="1300" w:right="740" w:bottom="1040" w:left="740" w:header="360" w:footer="640" w:gutter="0"/>'
            f'{col}<w:docGrid w:linePitch="360"/></w:sectPr>')


PAGE_FIELD = ('<w:r>{rpr}<w:fldChar w:fldCharType="begin"/></w:r><w:r>{rpr}<w:instrText xml:space="preserve"> PAGE '
              '</w:instrText></w:r><w:r>{rpr}<w:fldChar w:fldCharType="separate"/></w:r><w:r>{rpr}<w:t>{n}</w:t></w:r>'
              '<w:r>{rpr}<w:fldChar w:fldCharType="end"/></w:r>')


def page_field(footer_xml: str, literal: str) -> str:
    """Replace the run holding the template's literal page number with a PAGE field."""
    for r in re.findall(r"<w:r[ >].*?</w:r>", footer_xml, flags=re.S):
        if re.search(rf"<w:t(?: [^>]*)?>{literal}</w:t>", r):
            m = re.search(r"<w:rPr>.*?</w:rPr>", r, flags=re.S)
            rpr = m.group(0) if m else ""
            field = PAGE_FIELD.format(rpr=rpr, n=literal)
            if "<w:tab/>" in r:  # footer1 keeps the right-aligning tab in the number's run
                field = f"<w:r>{rpr}<w:tab/></w:r>" + field
            return footer_xml.replace(r, field, 1)
    return footer_xml


EXTRA_STYLES = """
<w:style w:type="paragraph" w:customStyle="1" w:styleId="PQTableText"><w:name w:val="PQ Table Text"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:spacing w:before="0" w:after="0" w:line="200" w:lineRule="exact"/></w:pPr><w:rPr><w:sz w:val="14"/><w:szCs w:val="14"/></w:rPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="PQFigure"><w:name w:val="PQ Figure"/><w:basedOn w:val="Normal"/>
<w:pPr><w:keepNext/><w:spacing w:before="120" w:after="60"/><w:jc w:val="center"/></w:pPr></w:style>
<w:style w:type="character" w:customStyle="1" w:styleId="VerbatimChar"><w:name w:val="Verbatim Char"/>
<w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="17"/></w:rPr></w:style>
<w:style w:type="table" w:customStyle="1" w:styleId="Table"><w:name w:val="Table"/><w:basedOn w:val="TableNormal"/>
<w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/></w:pPr>
<w:tblPr><w:jc w:val="center"/><w:tblBorders><w:top w:val="single" w:sz="8" w:space="0" w:color="000000"/>
<w:bottom w:val="single" w:sz="8" w:space="0" w:color="000000"/></w:tblBorders>
<w:tblCellMar><w:left w:w="50" w:type="dxa"/><w:right w:w="50" w:type="dxa"/></w:tblCellMar></w:tblPr>
<w:tblStylePr w:type="firstRow"><w:rPr><w:b/></w:rPr><w:tcPr><w:tcBorders><w:bottom w:val="single" w:sz="4" w:space="0" w:color="000000"/></w:tcBorders></w:tcPr></w:tblStylePr>
</w:style>
"""

STYLE_MAP = {"Heading1": "H1", "Heading2": "H2First", "Heading3": "H3", "Heading4": "H4", "Heading5": "H4",
             "FirstParagraph": "PARA", "BodyText": "PARAIndent", "Compact": "PARA", "ImageCaption": "FigCaption",
             "TableCaption": "TableTitle", "CaptionedFigure": "PQFigure", "Figure": "PQFigure",
             "Bibliography": "References"}
NO_NUMBERING = {"H2First", "H3", "FigCaption", "References"}  # template list numbering would renumber these


def restyle_paragraph(p: str, in_table: bool) -> str:
    m = re.search(r'<w:pStyle w:val="([^"]+)"\s*/>', p)
    old = m.group(1) if m else None
    new = "PQTableText" if in_table else STYLE_MAP.get(old, old)
    text = "".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", p))
    if "QQREFQQ" in text:
        new = "References"
    elif "QQBIOQQ" in text:
        new = "AUBios"
    if new and new != old:
        if m:
            p = p.replace(m.group(0), f'<w:pStyle w:val="{new}"/>', 1)
        elif "<w:pPr>" in p:
            p = p.replace("<w:pPr>", f'<w:pPr><w:pStyle w:val="{new}"/>', 1)
        else:
            p = re.sub(r"^(<w:p[^>]*>)", rf'\1<w:pPr><w:pStyle w:val="{new}"/></w:pPr>', p, count=1)
    if new in NO_NUMBERING and "<w:numPr>" not in p:
        p = p.replace(f'<w:pStyle w:val="{new}"/>',
                      f'<w:pStyle w:val="{new}"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="0"/></w:numPr>', 1)
    p = p.replace("QQREFQQ", "").replace("QQBIOQQ", "")
    p = re.sub(r"QQTABQQ\s*", '</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t xml:space="preserve">', p)
    return p


def build_body(body_xml: str, body_sect: str, wide_sect_2col: str, wide_sect_1col: str) -> str:
    """Restyle pandoc's body paragraphs and turn wide-float markers into section breaks."""
    out = []
    for m in re.finditer(r"(<w:tbl>.*?</w:tbl>)|(<w:p[ >].*?</w:p>|<w:p/>)", body_xml, flags=re.S):
        if m.group(1):
            tbl = re.sub(r"<w:p[ >].*?</w:p>", lambda pm: restyle_paragraph(pm.group(0), True), m.group(1), flags=re.S)
            out.append(tbl)
            continue
        p = m.group(2)
        text = "".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", p))
        if text.strip() == "QQWIDESTARTQQ":
            out.append(f"<w:p><w:pPr>{wide_sect_2col}</w:pPr></w:p>")
        elif text.strip() == "QQWIDEENDQQ":
            out.append(f"<w:p><w:pPr>{wide_sect_1col}</w:pPr></w:p>")
        else:
            out.append(restyle_paragraph(p, False))
    return "".join(out) + body_sect


# ----------------------------------------------------------------------------- main

def main() -> None:
    labels = read_labels()
    doc_tex, front = prepare_tex(labels)
    work = Path(tempfile.mkdtemp(prefix="pq_docx_"))
    (work / "body.tex").write_text(doc_tex)
    res = subprocess.run([PANDOC, "body.tex", "-f", "latex", "-t", "docx", "--reference-doc", str(TEMPLATE_DOCX),
                          "--resource-path", f"{PAPER / 'figures'}:{PAPER / 'diagrams'}", "-o", "body.docx"],
                         cwd=work, capture_output=True, text=True)
    if res.returncode:
        raise SystemExit(res.stderr)
    for line in res.stderr.splitlines():
        print("pandoc:", line)

    tz = zipfile.ZipFile(TEMPLATE_DOCX)
    bz = zipfile.ZipFile(work / "body.docx")
    files = {n: tz.read(n) for n in tz.namelist()}
    tdoc = files["word/document.xml"].decode()
    head, tbody = tdoc[:tdoc.index("<w:body>") + 8], tdoc[tdoc.index("<w:body>") + 8:]
    tparas = re.findall(r"<w:p[ >].*?</w:p>", tbody, flags=re.S)

    # --- title block, rebuilt from the template's own paragraphs (formatting kept)
    p_dop, p_doi, p_title, p_au, p_pins, _, p_pi, p_ca, p_fn, p_abs, p_it, p_itsect = tparas[:12]
    sup = first_rpr(p_au, "superscript")
    authors = ["Nivitha K", "Manav Prakash", "Shashwat Kumar", "Yathaartha Srivastava"]
    au_runs = ""
    for i, a in enumerate(authors):
        sep = "" if i == 0 else (", and " if i == len(authors) - 1 else ", ")
        au_runs += run(sep, first_rpr(p_au)) + run(a, first_rpr(p_au)) + run("1", sup)
    abs_lead, abs_body = first_rpr(p_abs), first_rpr(re.sub(r"^.*?</w:r>", "", p_abs, count=1, flags=re.S))
    it_lead, it_body = first_rpr(p_it), first_rpr(re.sub(r"^.*?</w:r>", "", p_it, count=1, flags=re.S))
    title_block = "".join([
        f"<w:p>{ppr(p_dop)}{run('Date of publication xxxx 00, 0000, date of current version xxxx 00, 0000.', first_rpr(p_dop))}</w:p>",
        f"<w:p>{ppr(p_doi)}{run('Digital Object Identifier 10.1109/ACCESS.2026.Doi Number', first_rpr(p_doi))}</w:p>",
        f"<w:p>{ppr(p_title)}{run(latex_to_text(front['title']), first_rpr(p_title))}</w:p>",
        f"<w:p>{ppr(p_au)}{au_runs}</w:p>",
        f"<w:p>{ppr(p_pi)}{run('1', first_rpr(p_pins, 'superscript') or sup)}{run(latex_to_text(front['address']), first_rpr(p_pi))}</w:p>",
        f"<w:p>{ppr(p_ca)}{run(latex_to_text(front['corresp']), first_rpr(p_ca))}</w:p>",
        f"<w:p>{ppr(p_fn)}{run(latex_to_text(front['tfootnote']), first_rpr(p_fn))}</w:p>",
        f"<w:p>{ppr(p_abs)}{run('ABSTRACT ', abs_lead)}{run(latex_to_text(front['abstract']), abs_body)}</w:p>",
        f"<w:p>{ppr(p_it)}{run('INDEX TERMS ', it_lead)}{run(latex_to_text(front['keywords']), it_body)}</w:p>",
        p_itsect,  # carries the single-column title-page section (header1/footer1)
    ])

    # --- relationships: carry pandoc's images and hyperlinks over with fresh ids
    trels = files["word/_rels/document.xml.rels"].decode()
    brels = bz.read("word/_rels/document.xml.rels").decode()
    bdoc = bz.read("word/document.xml").decode()
    body_inner = bdoc[bdoc.index("<w:body>") + 8:bdoc.rindex("<w:sectPr")]
    new_rels = []
    for m in re.finditer(r"<Relationship ([^>]*)/>", brels):
        attrs = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
        rid, typ, tgt = attrs["Id"], attrs["Type"], attrs["Target"]
        if not (typ.endswith("/image") or typ.endswith("/hyperlink")):
            continue
        if f'"{rid}"' not in body_inner:
            continue
        nid = "rIdPQ" + rid[3:]
        if typ.endswith("/image"):
            name = "media/pq_" + Path(tgt).name
            files["word/" + name] = bz.read("word/" + tgt)
            new_rels.append(f'<Relationship Id="{nid}" Type="{typ}" Target="{name}"/>')
        else:
            new_rels.append(f'<Relationship Id="{nid}" Type="{typ}" Target="{esc(tgt)}" TargetMode="External"/>')
        body_inner = body_inner.replace(f'"{rid}"', f'"{nid}"')
    files["word/_rels/document.xml.rels"] = trels.replace("</Relationships>", "".join(new_rels) + "</Relationships>").encode()
    body_inner = re.sub(r'(<wp:docPr id=")(\d+)', lambda m: f"{m.group(1)}{int(m.group(2)) + 5000}", body_inner)
    # pandoc pairs m:nor with m:sty/m:scr in math runs; the schema allows only one of them
    body_inner = re.sub(r"(<m:nor\s*/>)(?:<m:scr[^>]*/>)?<m:sty[^>]*/>", r"\1", body_inner)

    # --- numbering: append pandoc's list definitions with offset ids
    tnum = files["word/numbering.xml"].decode()
    bnum = bz.read("word/numbering.xml").decode()
    used = set(re.findall(r'<w:numId w:val="(\d+)"/>', body_inner)) - {"0"}
    OFF = 300
    absmap = {}
    add_abs, add_num = [], []
    for nid in sorted(used, key=int):
        nm = re.search(rf'<w:num w:numId="{nid}"[^>]*>.*?</w:num>', bnum, flags=re.S)
        if not nm:
            continue
        aid = re.search(r'<w:abstractNumId w:val="(\d+)"/>', nm.group(0)).group(1)
        if aid not in absmap:
            absmap[aid] = str(int(aid) + OFF)
            am = re.search(rf'<w:abstractNum w:abstractNumId="{aid}"[^>]*>.*?</w:abstractNum>', bnum, flags=re.S)
            add_abs.append(am.group(0).replace(f'w:abstractNumId="{aid}"', f'w:abstractNumId="{absmap[aid]}"', 1))
        add_num.append(f'<w:num w:numId="{int(nid) + OFF}"><w:abstractNumId w:val="{absmap[aid]}"/></w:num>')
    body_inner = re.sub(r'<w:numId w:val="(\d+)"/>',
                        lambda m: m.group(0) if m.group(1) == "0" else f'<w:numId w:val="{int(m.group(1)) + OFF}"/>',
                        body_inner)
    first_num = tnum.index("<w:num ")
    tnum = tnum[:first_num] + "".join(add_abs) + tnum[first_num:]
    tnum = tnum.replace("</w:numbering>", "".join(add_num) + "</w:numbering>")
    files["word/numbering.xml"] = tnum.encode()

    # --- styles pandoc needs that the template lacks
    tsty = files["word/styles.xml"].decode()
    files["word/styles.xml"] = tsty.replace("</w:styles>", EXTRA_STYLES + "</w:styles>").encode()

    # --- headers/footers: running head, real page numbers, alternating footers
    h2 = files["word/header2.xml"].decode()
    h2 = h2.replace(">Author Name<", f">{esc(RUNNING_HEAD_AUTHOR)}<")
    h2 = h2.replace(">Preparation of Papers for IEEE Access (February 2017)<", f">{esc(RUNNING_HEAD_TITLE)}<")
    files["word/header2.xml"] = h2.encode()
    for f, lit in (("word/footer1.xml", "1"), ("word/footer2.xml", "2"), ("word/footer3.xml", "3")):
        files[f] = page_field(files[f].decode(), lit).encode()
    st = files["word/settings.xml"].decode()
    if "<w:evenAndOddHeaders/>" not in st:  # schema position: before characterSpacingControl
        anchor = "<w:characterSpacingControl" if "<w:characterSpacingControl" in st else "</w:settings>"
        st = st.replace(anchor, "<w:evenAndOddHeaders/>" + anchor, 1)
    files["word/settings.xml"] = st.encode()

    # header2 = rId12, footer2 (even) = rId13, footer3 (odd) = rId15 in the template
    body_sect = sect("rId12", "rId15", "rId13", cols=2)
    body = build_body(body_inner, body_sect, sect("rId12", "rId15", "rId13", cols=2), sect("rId12", "rId15", "rId13", cols=1))
    # pandoc's drawing markup uses namespaces the template root may not declare
    root_end = head.index(">", head.index("<w:document"))
    have = set(re.findall(r'xmlns:(\w+)=', head[:root_end]))
    bdecl = bdoc[bdoc.index("<w:document"):bdoc.index(">", bdoc.index("<w:document"))]
    extra = "".join(f' xmlns:{k}="{v}"' for k, v in re.findall(r'xmlns:(\w+)="([^"]+)"', bdecl) if k not in have)
    head = head[:root_end] + extra + head[root_end:]
    files["word/document.xml"] = (head + title_block + body + "</w:body></w:document>").encode()

    # content types: make sure image extensions are registered
    ct = files["[Content_Types].xml"].decode()
    for ext, mime in (("png", "image/png"), ("jpeg", "image/jpeg"), ("jpg", "image/jpeg")):
        if f'Extension="{ext}"' not in ct:
            ct = ct.replace("<Types ", "<Types ", 1).replace("</Types>", f'<Default Extension="{ext}" ContentType="{mime}"/></Types>')
    files["[Content_Types].xml"] = ct.encode()

    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    shutil.rmtree(work, ignore_errors=True)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
