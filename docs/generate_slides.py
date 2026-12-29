"""Standalone 8-slide deck generator (Cover + 6 Content + Goodbye).

Usage:
    pip install python-pptx
    python generate_slides.py [output.pptx]
"""
import sys
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.oxml.xmlchemy import OxmlElement
from pptx.util import Inches, Pt

# Palette (HUST-inspired crimson & gold, drawn in code — no template required)
RED, RED_DK, RED_BG, RED_BD = RGBColor(0xB9, 0x1C, 0x2E), RGBColor(0x8E, 0x14, 0x22), RGBColor(0xFE, 0xF2, 0xF2), RGBColor(0xE8, 0xA8, 0xB0)
GOLD, GOLD_BG, GOLD_BD = RGBColor(0xD9, 0x8C, 0x00), RGBColor(0xFF, 0xFB, 0xEB), RGBColor(0xF5, 0xC9, 0x6B)
BLUE, BLUE_BG, BLUE_BD = RGBColor(0x1D, 0x4E, 0xD8), RGBColor(0xEF, 0xF6, 0xFF), RGBColor(0xBF, 0xDB, 0xFE)
GRN, GRN_BG, GRN_BD = RGBColor(0x04, 0x78, 0x57), RGBColor(0xEC, 0xFD, 0xF5), RGBColor(0x6E, 0xE7, 0xB7)
DARK, SLATE, CARD, BD, WHITE = RGBColor(0x1F, 0x29, 0x37), RGBColor(0x4B, 0x55, 0x63), RGBColor(0xF8, 0xFA, 0xFC), RGBColor(0xCB, 0xD5, 0xE1), RGBColor(0xFF, 0xFF, 0xFF)
TERM, TERM_TX, TERM_Y = RGBColor(0x1E, 0x29, 0x3B), RGBColor(0xE2, 0xE8, 0xF0), RGBColor(0xFD, 0xE6, 0x8A)
SANS, MONO = "Calibri", "Consolas"


def rect(s, x, y, w, h, fill, bd=None, bw=1.0, shape=MSO_SHAPE.RECTANGLE, r=0.06):
    sh = s.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        sh.adjustments[0] = r
    sh.fill.solid()
    sh.fill.fore_color.rgb = fill
    if bd:
        sh.line.color.rgb, sh.line.width = bd, Pt(bw)
    else:
        sh.line.fill.background()
    sh.shadow.inherit = False
    return sh


def card(s, x, y, w, h, fill=CARD, bd=BD, bw=1.2, r=0.06):
    return rect(s, x, y, w, h, fill, bd, bw, MSO_SHAPE.ROUNDED_RECTANGLE, r)


def txt(s, x, y, w, h, text, size=12, bold=False, color=DARK, align=PP_ALIGN.LEFT,
        font=SANS, valign=MSO_ANCHOR.MIDDLE, space=2):
    tf = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h)).text_frame
    tf.word_wrap, tf.vertical_anchor = True, valign
    tf.margin_left = tf.margin_right = Inches(0.05)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    for i, line in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment, p.space_after = align, Pt(space)
        run = p.add_run()
        run.text, run.font.name, run.font.size = line, font, Pt(size)
        run.font.bold, run.font.color.rgb = bold, color


def pill(s, x, y, w, h, text, fill, fg=WHITE, size=10.5, font=SANS, bd=None):
    sh = rect(s, x, y, w, h, fill, bd, 1.0 if bd else 0, MSO_SHAPE.ROUNDED_RECTANGLE, 0.45)
    tf = sh.text_frame
    tf.word_wrap, tf.vertical_anchor = False, MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.04)
    tf.margin_top = tf.margin_bottom = Inches(0.01)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text, r.font.name, r.font.size, r.font.bold, r.font.color.rgb = text, font, Pt(size), True, fg


def arrow(s, x, y, w=0.26, h=0.25, color=GOLD, kind=MSO_SHAPE.RIGHT_ARROW):
    return rect(s, x, y, w, h, color, shape=kind)


def style_borders(cell, hex_color="CBD5E1"):
    tcPr = cell._tc.get_or_add_tcPr()
    for edge in ("lnL", "lnR", "lnT", "lnB"):
        old = tcPr.find(qn(f"a:{edge}"))
        if old is not None:
            tcPr.remove(old)
        ln = OxmlElement(f"a:{edge}")
        ln.set("w", "6350")
        sf = OxmlElement("a:solidFill")
        sc = OxmlElement("a:srgbClr")
        sc.set("val", hex_color)
        sf.append(sc)
        ln.append(sf)
        tcPr.append(ln)


def table(s, x, y, widths, rows, row_hs, aligns, mono_cols=(), color_fn=None):
    tb = s.shapes.add_table(len(rows), len(widths), Inches(x), Inches(y),
                            Inches(sum(widths)), Inches(sum(row_hs))).table
    for ci, w in enumerate(widths):
        tb.columns[ci].width = Inches(w)
    for ri, row in enumerate(rows):
        tb.rows[ri].height = Inches(row_hs[ri])
        for ci, val in enumerate(row):
            c = tb.cell(ri, ci)
            c.margin_left = c.margin_right = Inches(0.09)
            c.margin_top = c.margin_bottom = Inches(0.03)
            c.vertical_anchor = MSO_ANCHOR.MIDDLE
            style_borders(c)
            bg, fg, bold = (RED, WHITE, True) if ri == 0 else (CARD if ri % 2 == 0 else WHITE, DARK, ci == 0)
            if ri > 0 and color_fn:
                bg, fg, bold = color_fn(ri, ci, val, bg, fg, bold)
            c.fill.solid()
            c.fill.fore_color.rgb = bg
            p = c.text_frame.paragraphs[0]
            p.alignment = aligns[ci]
            r = p.add_run()
            r.text = val
            r.font.name = MONO if (ri > 0 and ci in mono_cols) else SANS
            r.font.size = Pt(12 if ri == 0 else 10.8)
            r.font.bold, r.font.color.rgb = bold, fg


def chrome(prs, title, num):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, 10, 0.68, RED)
    rect(s, 0, 0.72, 10, 0.06, GOLD)
    txt(s, 0.35, 0.08, 9.3, 0.52, title, 21, True, WHITE)
    rect(s, 0.35, 7.02, 9.3, 0.03, RED)
    txt(s, 0.35, 7.08, 7.0, 0.3, "Iterative DNS Resolver  \u00b7  RFC 1035 in Pure Python", 10, False, SLATE)
    txt(s, 8.8, 7.08, 0.85, 0.3, str(num), 11, True, RED, PP_ALIGN.RIGHT)
    return s


def split_chrome(prs, label="DNS"):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, 3.10, 7.5, RED)
    rect(s, 3.10, 0, 0.07, 7.5, GOLD)
    txt(s, 0.25, 2.75, 2.60, 0.9, label, 44, True, WHITE, PP_ALIGN.CENTER)
    txt(s, 0.25, 3.70, 2.60, 0.65, "ITERATIVE\nRESOLVER", 15, True, GOLD_BG, PP_ALIGN.CENTER, space=4)
    txt(s, 0.25, 6.72, 2.60, 0.4, "RFC 1035  \u00b7  Stdlib Only", 10.5, False, WHITE, PP_ALIGN.CENTER)
    return s


def build(out_path):
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(10), Inches(7.5)

    # Slide 1: Cover
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, 0.38, 7.5, RED)
    rect(s, 0.38, 0, 0.09, 7.5, GOLD)
    rect(s, 8.5, -0.8, 2.4, 2.4, RED_BG, RED_BD, 1.5, MSO_SHAPE.OVAL)
    rect(s, 7.9, 5.7, 2.8, 2.8, GOLD_BG, GOLD_BD, 1.5, MSO_SHAPE.OVAL)
    pill(s, 0.95, 1.65, 2.55, 0.36, "COMPUTER NETWORKS MIDTERM", RED_BG, RED, 9.5, bd=RED_BD)
    txt(s, 0.95, 2.40, 8.2, 1.0, "ITERATIVE DNS RESOLVER", 40, True, RED)
    rect(s, 0.95, 3.48, 2.2, 0.07, GOLD)
    txt(s, 0.95, 3.72, 8.0, 0.9, "RFC 1035 from Scratch  \u00b7  Pure Python Stdlib\nRoot \u2192 TLD \u2192 Authoritative", 18, True, SLATE, space=6)
    for i, (lbl, col) in enumerate([("RD = 0", RED), ("UDP 4096B + TCP", GOLD), ("Zero DNS Libs", DARK)]):
        pill(s, 0.95 + i * 1.92, 5.05, 1.76, 0.40, lbl, col, WHITE, 11.5)

    # Slide 2: Goal, Constraints & Iterative (RD=0)
    s = chrome(prs, "1. Goal, Constraints & Iterative (RD=0)", 2)
    kpis = [
        ("5 Stdlib Modules", "socket \u00b7 struct \u00b7 sys\nrandom \u00b7 time", RED, RED_BG, RED_BD),
        ("Zero DNS Libs", "No dnspython\nNo getaddrinfo()", GOLD, GOLD_BG, GOLD_BD),
        ("UDP 4096B + TCP", "3.0s timeout\nTC=1 \u2192 TCP :53", BLUE, BLUE_BG, BLUE_BD),
        ("13 Root Hints", "Starts at 198.41.0.4\nNon-recursive (RD=0)", GRN, GRN_BG, GRN_BD),
    ]
    for i, (t, d, acc, bg, bd) in enumerate(kpis):
        x = 0.35 + i * 2.37
        card(s, x, 1.02, 2.18, 1.14, bg, bd, 1.3)
        rect(s, x + 0.14, 1.02, 1.90, 0.07, acc)
        txt(s, x + 0.08, 1.15, 2.02, 0.34, t, 13.5, True, acc, PP_ALIGN.CENTER)
        txt(s, x + 0.08, 1.52, 2.02, 0.56, d, 10.8, False, DARK, PP_ALIGN.CENTER, space=1)

    card(s, 0.35, 2.40, 4.45, 4.18, WHITE, BD, 1.4, 0.05)
    rect(s, 0.35, 2.40, 4.45, 0.54, SLATE)
    txt(s, 0.45, 2.45, 4.25, 0.44, "Recursive  \u00b7  RD = 1  (e.g. 8.8.8.8)", 14, True, WHITE, PP_ALIGN.CENTER)
    card(s, 0.65, 3.24, 1.20, 0.62)
    txt(s, 0.65, 3.24, 1.20, 0.62, "Client", 12.5, True, DARK, PP_ALIGN.CENTER)
    arrow(s, 1.94, 3.43, 0.38, 0.24, SLATE)
    card(s, 2.40, 3.24, 2.10, 0.62, BLUE_BG, BLUE_BD, 1.4)
    txt(s, 2.40, 3.24, 2.10, 0.62, "ISP / 8.8.8.8\n(all hops)", 11, True, BLUE, PP_ALIGN.CENTER)
    txt(s, 0.55, 4.06, 4.05, 0.34, "\u25bc  Handles Root \u2192 TLD \u2192 Auth internally  \u25bc", 10.5, True, SLATE, PP_ALIGN.CENTER)
    card(s, 0.90, 4.52, 3.35, 0.52)
    txt(s, 0.90, 4.52, 3.35, 0.52, "Returns final IP to client", 12, True, DARK, PP_ALIGN.CENTER)
    txt(s, 0.65, 5.28, 3.9, 1.1, "\u2022  1 request; cached & fast\n\u2022  Black box to the client", 12.8, False, DARK, space=10)

    card(s, 5.10, 2.40, 4.55, 4.18, WHITE, RED, 2.0, 0.05)
    rect(s, 5.10, 2.40, 4.55, 0.54, RED)
    txt(s, 5.20, 2.45, 4.35, 0.44, "Iterative  \u00b7  RD = 0  (Our Resolver)", 14, True, WHITE, PP_ALIGN.CENTER)
    for i, (srv, res, bg, bd, acc) in enumerate([
        ("Root 198.41.0.4", ".vn NS referral", GOLD_BG, GOLD_BD, GOLD),
        ("TLD .vn server", "hust.edu.vn NS", BLUE_BG, BLUE_BD, BLUE),
        ("Auth HUST NS", "202.191.59.134", GRN_BG, GRN_BD, GRN),
    ]):
        y = 3.16 + i * 0.68
        pill(s, 5.34, y + 0.11, 0.32, 0.32, str(i + 1), RED, WHITE, 10.5)
        card(s, 5.76, y, 1.84, 0.54)
        txt(s, 5.76, y, 1.84, 0.54, srv, 11, True, DARK, PP_ALIGN.CENTER)
        arrow(s, 7.66, y + 0.16, 0.28, 0.22, acc)
        card(s, 8.00, y, 1.42, 0.54, bg, bd, 1.3)
        txt(s, 8.00, y, 1.42, 0.54, res, 10.5, True, acc, PP_ALIGN.CENTER)
    txt(s, 5.34, 5.28, 4.05, 1.1, "\u2022  Client drives every hop (RD=0)\n\u2022  Full visibility; cold resolution", 12.8, False, DARK, space=10)

    # Slide 3: RFC 1035 Packet & 0xC0 Compression
    s = chrome(prs, "2. RFC 1035 Packet & 0xC0 Compression", 3)
    txt(s, 0.35, 0.96, 9.3, 0.32, "Wire Format: Query for hust.edu.vn (29 bytes total)", 14, True, DARK)
    for x, w, title, body, bg, bd, acc in [
        (0.35, 3.65, "HEADER  \u00b7  12 Bytes", "ID (2B) | Flags = 0x0000 (RD=0)\nQDCOUNT = 1   AN/NS/AR = 0", RED_BG, RED, RED),
        (4.14, 3.36, "QNAME  \u00b7  13 Bytes", "04 hust  03 edu  02 vn  00\nlength-prefixed ASCII labels", GOLD_BG, GOLD, GOLD),
        (7.64, 2.01, "TAIL  \u00b7  4 Bytes", "QTYPE = 1 (A)\nQCLASS = 1 (IN)", BLUE_BG, BLUE, BLUE),
    ]:
        card(s, x, 1.40, w, 1.58, bg, bd, 1.7)
        rect(s, x, 1.40, w, 0.44, acc)
        txt(s, x + 0.08, 1.42, w - 0.16, 0.40, title, 12.8, True, WHITE, PP_ALIGN.CENTER)
        txt(s, x + 0.1, 1.98, w - 0.2, 0.85, body, 11.2, True, DARK, PP_ALIGN.CENTER, MONO, space=6)

    txt(s, 0.35, 3.30, 6.1, 0.34, "Name Compression Pointer (0xC0)", 14, True, RED)
    card(s, 0.35, 3.74, 6.15, 2.75, WHITE, BD, 1.3)
    pill(s, 0.58, 4.00, 1.25, 0.34, "Offset 12", BLUE, WHITE, 10.2, MONO)
    bx = 1.96
    for lbl, bw, bg in [("07", 0.50, BLUE_BG), ("example", 1.30, CARD), ("03", 0.50, BLUE_BG), ("com", 0.85, CARD), ("00", 0.50, CARD)]:
        card(s, bx, 3.95, bw, 0.44, bg)
        txt(s, bx, 3.95, bw, 0.44, lbl, 11.2, True, DARK, PP_ALIGN.CENTER, MONO)
        bx += bw + 0.08
    arrow(s, 4.06, 4.50, 0.28, 0.36, GOLD, MSO_SHAPE.UP_ARROW)
    txt(s, 4.40, 4.52, 1.90, 0.34, "jump back to byte 12", 10.5, True, GOLD)
    pill(s, 0.58, 5.02, 1.25, 0.34, "Offset 42", RED, WHITE, 10.2, MONO)
    bx = 1.96
    for lbl, bw, bg, bd, fg in [("03", 0.56, CARD, BD, DARK), ("www", 0.94, CARD, BD, DARK), ("C0 0C", 1.15, GOLD_BG, GOLD, GOLD)]:
        card(s, bx, 4.97, bw, 0.44, bg, bd, 1.5 if lbl == "C0 0C" else 1.0)
        txt(s, bx, 4.97, bw, 0.44, lbl, 11.2, True, fg, PP_ALIGN.CENTER, MONO)
        bx += bw + 0.08
    txt(s, 1.10, 5.52, 5.10, 0.28, "1100 0000 = pointer flag  |  0x0C = offset 12", 9.8, False, SLATE, PP_ALIGN.CENTER, MONO)
    pill(s, 1.25, 5.92, 4.30, 0.38, "Decoded Result  \u2192  www.example.com", GRN_BG, GRN, 11.5, bd=GRN_BD)

    txt(s, 6.72, 3.30, 2.93, 0.34, "Parser Safety Guards", 14, True, RED)
    card(s, 6.72, 3.74, 2.93, 2.75, RED_BG, RED_BD, 1.3)
    txt(s, 6.88, 3.98, 2.62, 2.30,
        "\u2022  visited offset set\n    blocks infinite loops\n"
        "\u2022  max_jumps = 20\n    caps pointer chains\n"
        "\u2022  Strict RDATA bounds\n    A = 4B | AAAA = 16B",
        12, True, RED_DK, space=7)

    # Slide 4: Iterative Resolution Loop
    s = chrome(prs, "3. Iterative Resolution Loop", 4)
    spine = [("Validate\nQNAME", CARD, BD, DARK), ("Root\n198.41.0.4", GOLD_BG, GOLD, GOLD),
             ("UDP 4096B\n(RD=0)", BLUE_BG, BLUE, BLUE), ("Inspect\nReply", RED_BG, RED, RED),
             ("Return\nA Record", GRN_BG, GRN, GRN)]
    for i, (lbl, bg, bd, fg) in enumerate(spine):
        x = 0.35 + i * 1.92
        card(s, x, 1.16, 1.62, 1.10, bg, bd, 1.8, 0.10)
        txt(s, x + 0.04, 1.16, 1.54, 1.10, lbl, 12.8, True, fg, PP_ALIGN.CENTER)
        if i < 4:
            arrow(s, x + 1.65, 1.58, 0.24, 0.25, DARK)
    arrow(s, 6.72, 2.40, 0.26, 0.30, RED, MSO_SHAPE.DOWN_ARROW)
    txt(s, 0.35, 2.42, 6.0, 0.28, "Decision Branches inside resolve():", 13, True, RED)
    branches = [
        (0.35, 2.90, "TC = 1   Truncated Reply", "Retry same server on TCP :53\n(2-byte length prefix, RFC 1035 \u00a74.2.2)", BLUE, BLUE_BG, BLUE_BD),
        (5.12, 2.90, "CNAME   Canonical Alias", "Save alias target & restart from Root\n(visited set stops CNAME loops)", GOLD, GOLD_BG, GOLD_BD),
        (0.35, 4.38, "NS + Glue   (AR > 0)", "Filter out-of-zone NS records\nPick glue IPv4 & hop deeper", GRN, GRN_BG, GRN_BD),
        (5.12, 4.38, "NS, No Glue   (AR = 0)", "Recursively resolve NS hostname first\n(max_glue_depth = 4)", RED, RED_BG, RED_BD),
    ]
    for bx, by, bt, bdesc, acc, bg, bd in branches:
        card(s, bx, by, 4.53, 1.24, bg, bd, 1.4)
        rect(s, bx, by, 0.12, 1.24, acc)
        txt(s, bx + 0.25, by + 0.14, 4.15, 0.35, bt, 13.8, True, acc)
        txt(s, bx + 0.25, by + 0.54, 4.15, 0.60, bdesc, 11.8, False, DARK, space=3)
    card(s, 0.35, 5.92, 9.30, 0.58, TERM, None, 0, 0.14)
    txt(s, 0.45, 5.92, 9.10, 0.58, "Stop on AA=1 NXDOMAIN / NODATA     |     3.0s Timeout \u2192 Next NS IP     |     Max 20 Hops", 12.2, True, TERM_Y, PP_ALIGN.CENTER)

    # Slide 5: Edge Cases & Security Guards
    s = chrome(prs, "4. Edge Cases & Security Guards", 5)
    cards6 = [
        (0.35, 1.12, "CNAME Chains", "www.microsoft.com", "\u2022  \u2192 ...edgekey.net \u2192 ...akamaiedge.net\n\u2022  \u2192 23.53.210.103  (11 hops)\n\u2022  Cycle guard blocks self-loops", GOLD, GOLD_BG, GOLD_BD),
        (5.12, 1.12, "Missing Glue (AR=0)", "mit.edu (bonus)", "\u2022  .edu returns Akamai NS, no IPv4 glue\n\u2022  Recursive lookup resolves NS IP first\n\u2022  \u2192 184.84.55.146  (2 glue, 9 hops)", RED, RED_BG, RED_BD),
        (0.35, 3.88, "TC=1 TCP Fallback", "RFC 1035 \u00a74.2.2", "\u2022  Triggered on truncated UDP replies\n\u2022  Seamless retry on same IP via TCP :53\n\u2022  e.g. 5 TCP fallbacks on mit.edu", BLUE, BLUE_BG, BLUE_BD),
        (5.12, 3.88, "Spoofing & Strict Checks", "Response Checks", "\u2022  Match Tx ID, source IP, and QR = 1\n\u2022  Drop out-of-zone NS delegations\n\u2022  Require AA = 1 for NXDOMAIN / NODATA", GRN, GRN_BG, GRN_BD),
    ]
    for cx, cy, ct, ctag, body, acc, bg, bd in cards6:
        card(s, cx, cy, 4.53, 2.48, WHITE, bd, 1.5)
        rect(s, cx, cy, 4.53, 0.56, bg)
        rect(s, cx, cy + 0.54, 4.53, 0.04, acc)
        txt(s, cx + 0.16, cy + 0.08, 2.58, 0.42, ct, 14.2, True, acc)
        pill(s, cx + 2.74, cy + 0.12, 1.64, 0.30, ctag, acc, WHITE, 9.2, MONO)
        txt(s, cx + 0.22, cy + 0.80, 4.10, 1.50, body, 12.6, False, DARK, space=12)

    # Slide 6: Verification: Wireshark & System dig
    s = chrome(prs, "5. Verification: Wireshark & System dig", 6)
    rows = [
        ["Domain", "RCODE", "Resolver IPv4", "Hops", "Status"],
        ["hust.edu.vn", "NOERROR", "202.191.59.134", "4", "EXACT"],
        ["google.com", "NOERROR", "74.125.200.102 (+5)", "3", "DIFF (CDN)"],
        ["www.microsoft.com", "NOERROR", "23.53.210.103", "11", "EXACT"],
        ["github.com", "NOERROR", "20.6.7.17", "4", "DIFF (CDN)"],
        ["nonexistent-test-123.com", "NXDOMAIN", "\u2014", "3", "EXACT (NX)"],
        ["mit.edu (bonus glueless)", "NOERROR", "184.84.55.146", "9", "DIFF (CDN)"],
    ]
    def col(ri, ci, val, bg, fg, b):
        if ci == 4:
            return (GRN_BG, GRN, True) if "EXACT" in val else (BLUE_BG, BLUE, True)
        if ri == 6:
            return GOLD_BG, DARK, b
        return bg, fg, b
    table(s, 0.35, 1.06, [2.65, 1.35, 2.35, 0.90, 2.05], rows, [0.50] + [0.535] * 6,
          [PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.CENTER], (0, 1, 2), col)
    card(s, 0.35, 5.04, 4.55, 1.50, GOLD_BG, GOLD, 1.4)
    txt(s, 0.52, 5.14, 4.20, 0.32, "Wireshark: trace_hust.pcapng (73 pkts)", 12.2, True, GOLD)
    txt(s, 0.52, 5.50, 4.20, 0.88, "f.root (3 ms) \u2192 b.dns-servers.vn\nBADCOOKIE (\u2260 TC=1) \u2192 TCP retry\nFrame 70: 202.191.59.134", 11.2, False, DARK, space=3)
    card(s, 5.10, 5.04, 4.55, 1.50, GRN_BG, GRN, 1.4)
    txt(s, 5.27, 5.14, 4.20, 0.32, "Key Takeaways", 12.2, True, GRN)
    txt(s, 5.27, 5.50, 4.20, 0.88, "6 / 6 RCODEs match dig (0 mismatches)\nCDN / anycast IPs rotate by geo-IP\ndig uses cache (~50 ms); ours runs cold", 11.2, False, DARK, space=3)

    # Slide 7: Code Map & Live Demo
    s = split_chrome(prs, "DNS")
    txt(s, 3.40, 0.28, 6.2, 0.50, "6. Code Map & Live Demo", 22, True, RED)
    rect(s, 3.40, 0.84, 6.20, 0.05, GOLD)
    for i, (fn, desc, acc) in enumerate([
        ("src/dns_packet.py", "RFC 1035 packet craft \u00b7 0xC0 parser \u00b7 offline tests", RED),
        ("src/resolver.py", "Iterative loop \u00b7 CNAME \u00b7 missing glue \u00b7 TCP fallback", GOLD),
        ("src/compare_dig.py", "Automated verification vs dig + trace logs", BLUE),
    ]):
        y = 1.12 + i * 0.74
        card(s, 3.40, y, 6.20, 0.62)
        rect(s, 3.40, y, 0.10, 0.62, acc)
        txt(s, 3.60, y + 0.04, 2.5, 0.28, fn, 11.8, True, acc, font=MONO)
        txt(s, 3.60, y + 0.30, 5.8, 0.26, desc, 10.8, False, SLATE)
    txt(s, 3.40, 3.46, 6.2, 0.30, "Quick Live Demo Commands", 13.5, True, RED)
    card(s, 3.40, 3.82, 6.20, 2.22, TERM, None, 0, 0.05)
    cmds = ["$ python src/dns_packet.py --step1 hust.edu.vn", "$ python src/resolver.py hust.edu.vn",
            "$ python src/resolver.py www.microsoft.com", "$ python src/resolver.py mit.edu", "$ python src/compare_dig.py"]
    txt(s, 3.58, 4.02, 5.85, 1.85, "\n".join(cmds), 11.0, False, TERM_TX, font=MONO, space=9)
    pill(s, 3.40, 6.24, 6.20, 0.44, "Visual Animation Map: docs/index.html (works offline)", GOLD_BG, DARK, 11.5, bd=GOLD)
    txt(s, 8.8, 7.08, 0.85, 0.3, "7", 11, True, RED, PP_ALIGN.RIGHT)

    # Slide 8: Thank You
    s = split_chrome(prs, "HUST")
    txt(s, 3.55, 2.75, 6.0, 0.90, "THANK YOU !", 44, True, RED, PP_ALIGN.CENTER)
    rect(s, 5.55, 3.74, 2.0, 0.06, GOLD)
    txt(s, 3.55, 4.05, 6.0, 0.50, "Questions & Live Demo", 20, True, DARK, PP_ALIGN.CENTER)
    txt(s, 3.55, 4.62, 6.0, 0.40, "github.com/Hinlcuwte/DNS-resolver-without-DNS-func", 11.5, False, SLATE, PP_ALIGN.CENTER, MONO)
    pill(s, 4.10, 5.36, 4.90, 0.42, "Future Work:  TTL Cache  \u00b7  EDNS0  \u00b7  DNSSEC", GOLD_BG, DARK, 11, bd=GOLD_BD)
    txt(s, 8.8, 7.08, 0.85, 0.3, "8", 11, True, RED, PP_ALIGN.RIGHT)

    prs.save(out_path)
    print(f"Saved {len(prs.slides)} slides to {out_path}")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "Iterative_DNS_Resolver_Presentation.pptx")
