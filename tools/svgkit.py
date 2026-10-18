#!/usr/bin/env python3
"""
svgkit — a tiny SVG drawing helper + SVG->PNG renderer.

Used by the design-asset builders for the DNS Filtering Service project
(wireframes and ER diagram).

Rendering path: SVG -> reportlab Drawing (svglib) -> PDF (renderPDF) -> PNG (PyMuPDF).
This path is used because no native cairo/rsvg library is available in the
build environment, so `cairosvg` and `reportlab.graphics.renderPM` cannot run.

Dependencies: svglib, reportlab, pymupdf  (see tools/requirements.txt)
"""
from __future__ import annotations

import os
from xml.sax.saxutils import escape

# ----------------------------------------------------------------------------
# Shared design tokens (aligned with the project's synopsis-deck palette)
# ----------------------------------------------------------------------------
BG      = "#F1F4F7"   # page background
CARD    = "#FFFFFF"   # card / panel surface
BORDER  = "#D8DEE6"   # hairline border
RULE    = "#E8ECF1"   # inner divider
INK     = "#1E2A3A"   # primary text
MUTED   = "#5A6472"   # secondary text
FAINT   = "#8A94A2"   # tertiary text / placeholder
CORAL   = "#F0523D"   # blocked / threat
GREEN   = "#2EA46A"   # allowed / healthy
TEAL    = "#0FA3A3"   # primary accent
YELLOW  = "#F4B400"   # warning
BLUE    = "#3D7BEA"   # informational / model
PURPLE  = "#7A5AF0"   # tunnelling
ZEBRA   = "#FAFBFC"   # alternating table row

SANS = "Helvetica"
MONO = "Courier"


class Svg:
    """Minimal immediate-mode SVG builder."""

    def __init__(self, width: int, height: int, bg: str | None = BG):
        self.w = width
        self.h = height
        self.parts: list[str] = []
        if bg:
            self.rect(0, 0, width, height, fill=bg)

    # -- primitives ----------------------------------------------------------
    def raw(self, markup: str):
        self.parts.append(markup)
        return self

    def rect(self, x, y, w, h, fill=None, stroke=None, sw=1.0, rx=None,
             opacity=None, dash=None):
        a = [f'x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}"']
        a.append(f'fill="{fill}"' if fill else 'fill="none"')
        if stroke:
            a.append(f'stroke="{stroke}" stroke-width="{sw}"')
        if rx is not None:
            a.append(f'rx="{rx}"')
        if opacity is not None:
            a.append(f'fill-opacity="{opacity}"')
        if dash:
            a.append(f'stroke-dasharray="{dash}"')
        self.parts.append(f'<rect {" ".join(a)}/>')
        return self

    def line(self, x1, y1, x2, y2, stroke=BORDER, sw=1.0, dash=None):
        a = [f'x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}"',
             f'stroke="{stroke}" stroke-width="{sw}"']
        if dash:
            a.append(f'stroke-dasharray="{dash}"')
        self.parts.append(f'<line {" ".join(a)}/>')
        return self

    def circle(self, cx, cy, r, fill=None, stroke=None, sw=1.0, opacity=None):
        a = [f'cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}"']
        a.append(f'fill="{fill}"' if fill else 'fill="none"')
        if stroke:
            a.append(f'stroke="{stroke}" stroke-width="{sw}"')
        if opacity is not None:
            a.append(f'fill-opacity="{opacity}"')
        self.parts.append(f'<circle {" ".join(a)}/>')
        return self

    def poly(self, pts, fill=None, stroke=None, sw=1.5, opacity=None, closed=False):
        tag = "polygon" if closed else "polyline"
        p = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        a = [f'points="{p}"']
        a.append(f'fill="{fill}"' if fill else 'fill="none"')
        if stroke:
            a.append(f'stroke="{stroke}" stroke-width="{sw}"')
        if opacity is not None:
            a.append(f'fill-opacity="{opacity}"')
        self.parts.append(f'<{tag} {" ".join(a)}/>')
        return self

    def text(self, x, y, s, size=12, fill=INK, bold=False, anchor="start",
             family=SANS, italic=False, opacity=None):
        a = [f'x="{x:.1f}" y="{y:.1f}"',
             f'font-family="{family}"', f'font-size="{size}"', f'fill="{fill}"']
        if bold:
            a.append('font-weight="bold"')
        if italic:
            a.append('font-style="italic"')
        if anchor != "start":
            a.append(f'text-anchor="{anchor}"')
        if opacity is not None:
            a.append(f'fill-opacity="{opacity}"')
        self.parts.append(f'<text {" ".join(a)}>{escape(str(s))}</text>')
        return self

    # -- composites ----------------------------------------------------------
    def card(self, x, y, w, h, fill=CARD, stroke=BORDER, rx=8):
        return self.rect(x, y, w, h, fill=fill, stroke=stroke, sw=1.0, rx=rx)

    def chip(self, x, y, label, color, size=10, pad=8, h=18, filled=True):
        """Pill-shaped status chip. Returns its width."""
        w = text_width(label, size) + pad * 2
        if filled:
            self.rect(x, y, w, h, fill=color, rx=h / 2, opacity=0.16)
        self.rect(x, y, w, h, stroke=color, sw=1.0, rx=h / 2)
        self.text(x + w / 2, y + h - 5.5, label, size=size, fill=color,
                  bold=True, anchor="middle")
        return w

    def field(self, x, y, w, h, label, value=None, placeholder=None, caret=False):
        """Form input box with a label above it."""
        self.text(x, y - 6, label, size=10, fill=MUTED, bold=True)
        self.rect(x, y, w, h, fill="#FFFFFF", stroke=BORDER, rx=5)
        txt = value if value is not None else (placeholder or "")
        col = INK if value is not None else FAINT
        self.text(x + 10, y + h / 2 + 4, txt, size=11, fill=col)
        if caret:
            self.line(x + w - 10, y + h / 2 - 1, x + w - 16, y + h / 2 - 1, MUTED, 1.2)
        return self

    def dropdown(self, x, y, w, h, label, value):
        self.text(x, y - 6, label, size=10, fill=MUTED, bold=True)
        self.rect(x, y, w, h, fill="#FFFFFF", stroke=BORDER, rx=5)
        self.text(x + 10, y + h / 2 + 4, value, size=11, fill=INK)
        cx, cy = x + w - 14, y + h / 2 - 1
        self.poly([(cx - 4, cy - 2), (cx, cy + 3), (cx + 4, cy - 2)],
                  stroke=MUTED, sw=1.3)
        return self

    def button(self, x, y, w, h, label, fill=TEAL, text_fill="#FFFFFF",
               outline=False, size=11):
        if outline:
            self.rect(x, y, w, h, fill="#FFFFFF", stroke=fill, rx=5)
            self.text(x + w / 2, y + h / 2 + 4, label, size=size, fill=fill,
                      bold=True, anchor="middle")
        else:
            self.rect(x, y, w, h, fill=fill, rx=5)
            self.text(x + w / 2, y + h / 2 + 4, label, size=size, fill=text_fill,
                      bold=True, anchor="middle")
        return self

    def section_title(self, x, y, title, sub=None):
        self.text(x, y, title, size=14, fill=INK, bold=True)
        if sub:
            self.text(x, y + 16, sub, size=10.5, fill=MUTED)
        return self

    def table(self, x, y, w, cols, rows, row_h=28, head_h=30, zebra=True,
              head_fill="#F5F7FA", size=10.5):
        """cols: list of (title, width, align). rows: list of list of
        (text, colour, bold) | str."""
        self.rect(x, y, w, head_h, fill=head_fill, rx=0)
        self.line(x, y + head_h, x + w, y + head_h, BORDER, 1.0)
        cx = x
        for title, cw, align in cols:
            tx = cx + 12 if align == "start" else (
                cx + cw - 12 if align == "end" else cx + cw / 2)
            self.text(tx, y + head_h - 10, title, size=9.5, fill=MUTED,
                      bold=True, anchor=align)
            cx += cw
        ry = y + head_h
        for i, row in enumerate(rows):
            if zebra and i % 2 == 1:
                self.rect(x, ry, w, row_h, fill=ZEBRA)
            cx = x
            for (title, cw, align), cell in zip(cols, row):
                if isinstance(cell, tuple):
                    val, col, bold = (list(cell) + [INK, False])[:3]
                else:
                    val, col, bold = cell, INK, False
                tx = cx + 12 if align == "start" else (
                    cx + cw - 12 if align == "end" else cx + cw / 2)
                fam = MONO if str(val).startswith("§") else SANS
                self.text(tx, ry + row_h / 2 + 3.5, str(val).lstrip("§"),
                          size=size, fill=col, bold=bold, anchor=align, family=fam)
                cx += cw
            if i < len(rows) - 1:
                self.line(x, ry + row_h, x + w, ry + row_h, RULE, 1.0)
            ry += row_h
        return ry

    # -- output --------------------------------------------------------------
    def tostring(self) -> str:
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" '
            f'height="{self.h}" viewBox="0 0 {self.w} {self.h}">\n'
            + "\n".join(self.parts)
            + "\n</svg>\n"
        )

    def save(self, path: str, png: bool = True, dpi: int = 160) -> str:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.tostring())
        if png:
            svg_to_png(path, path[:-4] + ".png", dpi=dpi)
        return path


def text_width(s: str, size: float, family: str = SANS) -> float:
    """Approximate rendered width of a Helvetica string."""
    narrow = set("iljtfrI.,:;'|!()[]{} ")
    wide = set("mwMW@%")
    u = 0.0
    for ch in str(s):
        if ch in narrow:
            u += 0.33
        elif ch in wide:
            u += 0.85
        elif ch.isupper():
            u += 0.68
        else:
            u += 0.53
    return u * size


def svg_to_png(svg_path: str, png_path: str, dpi: int = 160) -> str:
    """Rasterise an SVG via reportlab PDF + PyMuPDF."""
    from svglib.svglib import svg2rlg
    from reportlab.graphics import renderPDF
    import pymupdf

    drawing = svg2rlg(svg_path)
    if drawing is None:
        raise RuntimeError(f"svglib could not parse {svg_path}")
    tmp_pdf = png_path[:-4] + ".__tmp__.pdf"
    renderPDF.drawToFile(drawing, tmp_pdf)
    try:
        doc = pymupdf.open(tmp_pdf)
        pix = doc[0].get_pixmap(dpi=dpi, alpha=False)
        os.makedirs(os.path.dirname(png_path) or ".", exist_ok=True)
        pix.save(png_path)
        doc.close()
    finally:
        if os.path.exists(tmp_pdf):
            os.remove(tmp_pdf)
    return png_path
