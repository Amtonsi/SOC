"""Build the illustrated SOC article from the Markdown edition. Requires python-docx 1.2."""

import argparse
import re
from pathlib import Path

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

NAVY = "102F49"
INK = "172638"
LINK = "075976"
MUTED = "475F72"
PAPER = "F1F6FA"
WIDTH = 17.44
URL = "https://github.com/Amtonsi/SOC/blob/v0.1.6/"


def node(tag, **options):
    z = OxmlElement("w:" + tag)
    for key, val in options.items():
        z.set(qn("w:" + key), str(val))
    return z


def font(target, name, size, tone, bold=False):
    target.font.name = name
    target.font.size = Pt(size)
    target.font.color.rgb = RGBColor.from_string(tone)
    target.font.bold = bold


def styles(d):
    sec = d.sections[0]
    sec.page_height = Cm(29.7)
    sec.page_width = Cm(21)
    sec.left_margin = sec.right_margin = Cm(1.78)
    sec.top_margin = sec.bottom_margin = Cm(1.65)
    sec.header_distance = Cm(0.8)
    sec.footer_distance = Cm(0.78)
    core = d.core_properties
    core.title = "Единая система мониторинга IT и АСУ ТП на CentOS Stream 10"
    core.subject = "Лаборатория SOC 0.1.6"
    core.author = core.last_modified_by = "SOC"
    core.keywords = "SOC, Wazuh, Zabbix, Syslog, CentOS Stream"
    core.comments = ""
    for name, size, tone, pre, post, bold in [
        ("Normal", 11, INK, 0, 7, False),
        ("Title", 25, NAVY, 0, 12, True),
        ("Heading 1", 18, NAVY, 0, 10, True),
        ("Heading 2", 13, LINK, 6, 6, True),
        ("Caption", 9, MUTED, 1, 8, False),
        ("Code", 9.2, NAVY, 3, 7, False),
        ("Cell", 10, INK, 4, 4, False),
        ("Footer", 9, MUTED, 0, 0, False),
    ]:
        style = d.styles[name] if name in d.styles else d.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
        font(style, "Consolas" if name == "Code" else "Arial", size, tone, bold)
        style.font.italic = False
        style.font.all_caps = False
        pf = style.paragraph_format
        pf.space_before = Pt(pre)
        pf.space_after = Pt(post)
        pf.line_spacing = 1.12 if name == "Normal" else 1.06
        pf.widow_control = True
        pf.keep_with_next = name in ("Title", "Heading 1", "Heading 2")
        if name == "Code":
            pf.left_indent = pf.right_indent = Cm(0.1)
            pf.keep_together = True
        pr = style._element.get_or_add_pPr()
        for el in pr.findall(qn("w:pBdr")):
            pr.remove(el)
        pr = style._element.get_or_add_rPr()
        for fam in pr.findall(qn("w:rFonts")):
            for k in ["asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"]:
                fam.attrib.pop(qn("w:" + k), None)
        pr.append(node("lang", val="ru-RU"))
    foot = sec.footer.paragraphs[0]
    foot.style = "Footer"
    foot.paragraph_format.tab_stops.add_tab_stop(Cm(WIDTH - 0.1), WD_TAB_ALIGNMENT.RIGHT)
    foot.add_run("SOC   /   0.1.6      Мониторинг IT и АСУ ТП\t")
    for j, key in enumerate(["PAGE", "NUMPAGES"]):
        if j:
            foot.add_run("  /  ")
        foot._p.append(node("fldSimple", instr=key))


def inline(p, text, color=INK, size=11, bold=False):
    def add(txt, kind="plain"):
        run = p.add_run(txt)
        font(
            run,
            "Consolas" if kind == "code" else "Arial",
            size - 0.5 if kind == "code" else size,
            LINK if kind == "code" else color,
            bold or kind == "bold",
        )
        return run

    offset = 0
    for m in re.finditer(r"\*\*(.+?)\*\*|`([^`]+)`|\[([^\]]+)\]\(([^)]+)\)", text):
        if m.start() > offset:
            add(text[offset : m.start()])
        strong, source, label, url = m.groups()
        if strong:
            add(strong, "bold")
        if source:
            add(source, "code")
        if url:
            if not url.startswith("https://"):
                url = URL + url
            if not url.startswith("https://github.com/Amtonsi/"):
                raise ValueError(url)
            r = add(label)
            r.font.color.rgb = RGBColor.from_string(LINK)
            r.font.underline = True
            link = node("hyperlink")
            link.set(qn("r:id"), p.part.relate_to(url, RT.HYPERLINK, is_external=True))
            link.append(r._r)
            p._p.append(link)
        offset = m.end()
    if offset < len(text):
        add(text[offset:])


def figure(doc, root, block):
    files = re.findall(r"!\[([^\]]+)\]\(([^)]+)\)", block)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.paragraph_format.line_spacing = 1
    p.paragraph_format.space_after = Pt(2)
    for i, (alt, name) in enumerate(files):
        file = (root / name).resolve(strict=True)
        if not file.is_relative_to(root / "assets") and not (
            name in {
                "laboratory/advisor/screens/evidence.png",
                "laboratory/advisor/screens/syslog.png",
                "laboratory/advisor/screens/comparison.png",
            }
            and file == root / name
        ):
            raise ValueError(name)
        if i:
            p.add_run("   ")
        width = 5.12 if len(files) == 3 else (15.7 if name.endswith("flow.png") else 17.3)
        if name.endswith("/syslog.png"):
            width = 15.4
        shape = p.add_run().add_picture(str(file), width=Cm(width))
        shape._inline.docPr.set("descr", alt)
    if files[0][1] == "assets/cover.png":
        p.paragraph_format.space_after = Pt(12)
        return
    caption = doc.add_paragraph("   ·   ".join(k for k, v in files), style="Caption")
    caption.alignment = WD_ALIGN_PARAGRAPH.CENTER


def table(d, block):
    rows = [[x.strip() for x in s.strip().strip("|").split("|")] for s in block.splitlines()]
    rows.pop(1)
    widths = {2: [0.34, 0.66], 3: [0.29, 0.36, 0.35]}[len(rows[0])]
    if rows[0][0] == "Платформа":
        widths = [0.48, 0.52]
    t = d.add_table(rows=len(rows), cols=len(widths))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, w in enumerate(widths):
        t.columns[i].width = Cm(WIDTH * w)
    for i, row in enumerate(rows):
        props = t.rows[i]._tr.get_or_add_trPr()
        props.append(node("cantSplit"))
        if not i:
            props.append(node("tblHeader", val="true"))
        for j, value in enumerate(row):
            cell = t.cell(i, j)
            cell.width = Cm(WIDTH * widths[j])
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            cell._tc.get_or_add_tcPr().append(
                node("shd", fill=NAVY if not i else PAPER if i % 2 else "E5EFF5")
            )
            p = cell.paragraphs[0]
            p.style = "Cell"
            inline(p, value, "FFFFFF" if not i else INK, 10, not i)
    spacer = d.add_paragraph()
    spacer.paragraph_format.line_spacing = Pt(4)
    spacer.paragraph_format.space_after = Pt(0)


def render(source, out, root):
    content = source.read_text("utf-8")
    if "@@" in content:
        raise ValueError("Complete the test results first")
    d = Document()
    styles(d)
    for page_idx, page in enumerate(content.split("<!-- page -->")):
        for idx, b in enumerate(re.split(r"\n\s*\n", page.strip())):
            if b.startswith("#"):
                marks, heading = b.split(" ", 1)
                p = d.add_paragraph(
                    heading, style={"#": "Title", "##": "Heading 1", "###": "Heading 2"}[marks]
                )
                if idx == 0 and page_idx:
                    p.paragraph_format.page_break_before = True
            elif b.startswith("!["):
                figure(d, root, b)
            elif b.startswith("|"):
                table(d, b)
            elif b.startswith("```"):
                lines = b.splitlines()
                assert lines[-1] == "```"
                p = d.add_paragraph(style="Code")
                p._p.get_or_add_pPr().append(node("shd", fill=PAPER))
                p.add_run("\n".join(lines[1:-1]))
            elif b.startswith("1. "):
                for k, line in enumerate(b.splitlines(), 1):
                    assert line.startswith(f"{k}. ")
                    p = d.add_paragraph(style="List Number")
                    p.paragraph_format.space_after = Pt(6)
                    p.paragraph_format.line_spacing = 1.12
                    inline(p, line.split(". ", 1)[1])
            else:
                inline(d.add_paragraph(), b)
    out.parent.mkdir(parents=True, exist_ok=True)
    d.save(out)
    print("Written", out.name, len(d.inline_shapes), "illustrations", len(d.tables), "tables")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, default=Path("article.md"))
    p.add_argument("--output", type=Path, default=Path("documents/article.docx"))
    a = p.parse_args()
    render(a.source, a.output, Path.cwd().resolve())
