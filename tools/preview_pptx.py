#!/usr/bin/env python3
"""
Render a .pptx to PNG slide previews.

There is no PowerPoint or LibreOffice in this build environment, so this is a
deliberately small renderer covering exactly the feature set deckkit.py emits:
solid backgrounds, rectangles / rounded rectangles / ovals / right triangles,
text frames with runs, pictures, and tables.

IMPORTANT — the preview is a WORST CASE for text fit, not a faithful render.
The decks specify Calibri, which is not installed; this renders DejaVu Sans,
roughly 15-17% wider per character. Text that fits here will fit in Calibri
with room to spare. Colours, geometry and image placement are exact.

Usage:
    python3 tools/preview_pptx.py docs/presentations/My_Deck.pptx [outdir] [dpi]
"""
from __future__ import annotations

import os
import sys

from PIL import Image, ImageDraw, ImageFont
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN

EMU_IN = 914400.0
REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
_cache: dict = {}


def font(size_px: int, bold: bool):
    key = (int(size_px), bold)
    if key not in _cache:
        _cache[key] = ImageFont.truetype(BLD if bold else REG, max(1, int(size_px)))
    return _cache[key]


def rgb(c, default=None):
    try:
        if c is None:
            return default
        v = c.rgb
        return (v[0], v[1], v[2])
    except Exception:
        return default


def shape_fill(shp):
    try:
        f = shp.fill
        if f.type is None or str(f.type) == "MSO_FILL_TYPE.BACKGROUND (5)":
            return None
        return rgb(f.fore_color)
    except Exception:
        return None


def shape_line(shp):
    try:
        if shp.line.fill.type is None:
            return None, 0
        c = rgb(shp.line.color)
        w = shp.line.width.pt if shp.line.width else 1.0
        return c, w
    except Exception:
        return None, 0


def draw_geom(dr, shp, box, fill, line, line_w, scale):
    x0, y0, x1, y1 = box
    name = (getattr(shp, "name", "") or "")
    kind = "rect"
    try:
        a = str(shp.auto_shape_type)
        if "ROUNDED_RECTANGLE" in a:
            kind = "round"
        elif "OVAL" in a:
            kind = "oval"
        elif "RIGHT_TRIANGLE" in a:
            kind = "tri"
    except Exception:
        if "Oval" in name:
            kind = "oval"
        elif "Rounded" in name:
            kind = "round"
    lw = max(1, int(line_w * scale / 72.0)) if line else 0
    if kind == "oval":
        dr.ellipse([x0, y0, x1, y1], fill=fill, outline=line, width=lw)
    elif kind == "round":
        r = int(min(x1 - x0, y1 - y0) * 0.10)
        dr.rounded_rectangle([x0, y0, x1, y1], radius=max(2, r), fill=fill,
                             outline=line, width=lw)
    elif kind == "tri":
        dr.polygon([(x0, y1), (x1, y1), (x0, y0)], fill=fill, outline=line)
    else:
        dr.rectangle([x0, y0, x1, y1], fill=fill, outline=line, width=lw)


def layout_text(tf, box_w_px, scale):
    """Return [(line_runs, line_h, align)] where line_runs = [(txt, font, colour)]."""
    out = []
    for p in tf.paragraphs:
        runs = [r for r in p.runs if r.text]
        ls = p.line_spacing if isinstance(p.line_spacing, (int, float)) else 1.0
        sa = p.space_after.pt if p.space_after is not None else 0
        sb = p.space_before.pt if p.space_before is not None else 0
        align = p.alignment or PP_ALIGN.LEFT
        if not runs:
            out.append(([], 8 * scale / 72.0, align, 0))
            continue
        toks = []
        size_max = 0.0
        for r in runs:
            sz = r.font.size.pt if r.font.size else 16
            size_max = max(size_max, sz)
            f = font(sz * scale / 72.0, bool(r.font.bold))
            col = rgb(r.font.color, (30, 42, 58)) or (30, 42, 58)
            parts = r.text.split(" ")
            for i, w in enumerate(parts):
                if i > 0:
                    toks.append((" ", f, col))
                if w:
                    toks.append((w, f, col))
        line_h = size_max * 1.22 * ls * scale / 72.0
        cur, cur_w = [], 0.0
        if sb:
            out.append(([], sb * scale / 72.0, align, 0))
        for tok, f, col in toks:
            tw = f.getlength(tok)
            if cur_w + tw > box_w_px and cur and tok != " ":
                out.append((cur, line_h, align, 0))
                cur, cur_w = [(tok, f, col)], tw
            else:
                if tok == " " and not cur:
                    continue
                cur.append((tok, f, col))
                cur_w += tw
        if cur:
            out.append((cur, line_h, align, sa * scale / 72.0))
        elif sa:
            out.append(([], sa * scale / 72.0, align, 0))
    return out


def draw_text_frame(dr, tf, box, scale, anchor=None):
    x0, y0, x1, y1 = box
    bw = x1 - x0
    lines = layout_text(tf, bw, scale)
    total = sum(h + extra for _, h, _, extra in lines)
    if anchor == MSO_ANCHOR.MIDDLE:
        y = y0 + max(0, ((y1 - y0) - total) / 2)
    elif anchor == MSO_ANCHOR.BOTTOM:
        y = y0 + max(0, (y1 - y0) - total)
    else:
        y = y0
    overflow = total > (y1 - y0) + 1
    for runs, h, align, extra in lines:
        if runs:
            w = sum(f.getlength(t) for t, f, _ in runs)
            if align == PP_ALIGN.CENTER:
                x = x0 + (bw - w) / 2
            elif align == PP_ALIGN.RIGHT:
                x = x0 + bw - w
            else:
                x = x0
            for t, f, col in runs:
                asc, _desc = f.getmetrics()
                dr.text((x, y + (h - (asc * 0.78)) / 2), t, font=f, fill=col)
                x += f.getlength(t)
        y += h + extra
    return overflow


def render(pptx_path, outdir, dpi=144):
    prs = Presentation(pptx_path)
    scale = dpi  # px per inch
    W = int(prs.slide_width / EMU_IN * scale)
    H = int(prs.slide_height / EMU_IN * scale)
    os.makedirs(outdir, exist_ok=True)
    paths, flags = [], []

    for i, slide in enumerate(prs.slides, start=1):
        bgc = (255, 255, 255)
        try:
            bgc = rgb(slide.background.fill.fore_color, bgc) or bgc
        except Exception:
            pass
        img = Image.new("RGB", (W, H), bgc)
        dr = ImageDraw.Draw(img)

        for shp in slide.shapes:
            try:
                x0 = int(shp.left / EMU_IN * scale)
                y0 = int(shp.top / EMU_IN * scale)
                x1 = x0 + int(shp.width / EMU_IN * scale)
                y1 = y0 + int(shp.height / EMU_IN * scale)
            except Exception:
                continue
            box = (x0, y0, x1, y1)

            if shp.shape_type == MSO_SHAPE_TYPE.PICTURE:
                try:
                    im = Image.open(
                        os.path.join(os.path.dirname(os.path.abspath(pptx_path)),
                                     "..", "..", "x"))
                except Exception:
                    pass
                try:
                    from io import BytesIO
                    im = Image.open(BytesIO(shp.image.blob)).convert("RGB")
                    im = im.resize((max(1, x1 - x0), max(1, y1 - y0)),
                                   Image.LANCZOS)
                    img.paste(im, (x0, y0))
                except Exception as e:
                    dr.rectangle(box, fill=(230, 230, 230), outline=(150, 150, 150))
                    dr.text((x0 + 8, y0 + 8), f"[image: {e}]", font=font(14, False),
                            fill=(90, 90, 90))
                continue

            if shp.has_table:
                tbl = shp.table
                cy = y0
                col_x = [x0]
                for c in tbl.columns:
                    col_x.append(col_x[-1] + int(c.width / EMU_IN * scale))
                for ri, r in enumerate(tbl.rows):
                    rh = int(r.height / EMU_IN * scale)
                    for ci, cell in enumerate(r.cells):
                        cf = None
                        try:
                            cf = rgb(cell.fill.fore_color)
                        except Exception:
                            pass
                        dr.rectangle([col_x[ci], cy, col_x[ci + 1], cy + rh],
                                     fill=cf, outline=(216, 222, 230))
                        ml = int((cell.margin_left or 0) / EMU_IN * scale)
                        mt = int((cell.margin_top or 0) / EMU_IN * scale)
                        if draw_text_frame(
                                dr, cell.text_frame,
                                (col_x[ci] + ml, cy + mt, col_x[ci + 1] - ml,
                                 cy + rh - mt), scale,
                                anchor=cell.vertical_anchor):
                            flags.append(f"slide {i}: table cell overflow "
                                         f"r{ri}c{ci}")
                    cy += rh
                continue

            fill = shape_fill(shp)
            line, lw = shape_line(shp)
            if shp.shape_type == MSO_SHAPE_TYPE.AUTO_SHAPE or fill or line:
                if shp.shape_type != MSO_SHAPE_TYPE.TEXT_BOX:
                    draw_geom(dr, shp, box, fill, line, lw, scale)

            if shp.has_text_frame and shp.text_frame.text.strip():
                anchor = shp.text_frame.vertical_anchor
                if draw_text_frame(dr, shp.text_frame, box, scale, anchor=anchor):
                    flags.append(
                        f"slide {i}: text overflows box "
                        f"[{shp.text_frame.text[:52]!r}]")

        p = os.path.join(outdir, f"slide_{i:02d}.png")
        img.save(p)
        paths.append(p)
    return paths, flags


if __name__ == "__main__":
    src = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/preview"
    dpi = int(sys.argv[3]) if len(sys.argv) > 3 else 144
    paths, flags = render(src, out, dpi)
    print(f"{len(paths)} slides -> {out}")
    if flags:
        print(f"\n{len(flags)} possible overflow(s) "
              f"(DejaVu is ~15% wider than Calibri, so these are worst case):")
        for f in flags:
            print("   ", f)
    else:
        print("no text overflow detected even at DejaVu widths")
