#!/usr/bin/env python3
"""
Shared deck toolkit for the DNS Filtering Service presentations.

The palette, helpers, header/footer geometry and animation injection in this
module are lifted VERBATIM from workspace/build_synopsis.py (the generator for
the approved synopsis deck, DNS_Filtering.pdf) so that every later deck matches
the established format exactly. Do not restyle anything here without approval.

Differences from the original, all additive:
  * new_deck() / FOOTER_TEXT make the module reusable across decks.
  * picture()  places an image inside a box preserving its aspect ratio.
  * finalize() applies the transitions + fades in one call.
  * lint()     static checks, since no PowerPoint renderer exists in the
               build environment.
"""
from __future__ import annotations

import os

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

# ================= PALETTE (light & bright) =================
CREAM = RGBColor(0xF8, 0xF6, 0xF0)   # soft cream background
ICE = RGBColor(0xEC, 0xF4, 0xF8)     # light ice blue
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
INK = RGBColor(0x1E, 0x2A, 0x3A)     # dark slate text
MUTED = RGBColor(0x5A, 0x64, 0x72)   # muted grey-blue
CORAL = RGBColor(0xF0, 0x52, 0x3D)   # vibrant coral
TEAL = RGBColor(0x0F, 0xA3, 0xA3)    # bright teal
YELLOW = RGBColor(0xF4, 0xB4, 0x00)  # energetic yellow
BLUE = RGBColor(0x3D, 0x7B, 0xEA)    # bright blue
GREEN = RGBColor(0x2E, 0xA4, 0x6A)
PURPLE = RGBColor(0x7A, 0x5A, 0xF0)

CORAL_T = RGBColor(0xFD, 0xE8, 0xE4)
TEAL_T = RGBColor(0xDD, 0xF4, 0xF2)
YELLOW_T = RGBColor(0xFF, 0xF3, 0xD3)
BLUE_T = RGBColor(0xE4, 0xEF, 0xFD)
GREEN_T = RGBColor(0xE0, 0xF4, 0xE8)
PURPLE_T = RGBColor(0xEC, 0xE7, 0xFD)
STRIPE = RGBColor(0xF3, 0xF0, 0xE9)  # table zebra, as in the synopsis deck

SW = Inches(13.333)
SH = Inches(7.5)
FOOTER_TEXT = "DNS Filtering Service  ·  Synopsis Presentation"


def new_deck(footer_text: str | None = None):
    """16:9 deck using the blank layout, exactly as the synopsis deck."""
    global FOOTER_TEXT
    if footer_text:
        FOOTER_TEXT = footer_text
    prs = Presentation()
    prs.slide_width = SW
    prs.slide_height = SH
    return prs


def blank(prs):
    return prs.slide_layouts[6]


# ================= helpers (verbatim) =================
def bg(slide, color):
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = color


def shape(slide, kind, x, y, w, h, fill=None, line=None, line_w=1.0, radius=None):
    s = slide.shapes.add_shape(kind, x, y, w, h)
    if fill is None:
        s.fill.background()
    else:
        s.fill.solid()
        s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(line_w)
    s.shadow.inherit = False
    if radius is not None and kind == MSO_SHAPE.ROUNDED_RECTANGLE:
        try:
            s.adjustments[0] = radius
        except Exception:
            pass
    return s


def rect(slide, x, y, w, h, fill=None, line=None, line_w=1.0):
    return shape(slide, MSO_SHAPE.RECTANGLE, x, y, w, h, fill, line, line_w)


def card(slide, x, y, w, h, fill=WHITE, line=None, radius=0.06):
    return shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill, line,
                 1.0, radius)


def text(slide, x, y, w, h, content, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         line_spacing=1.0, space_after=0, space_before=0):
    """content: str, or list of run-tuples (one paragraph), or list of paragraphs
       (each paragraph = str or list of (text,size,color,bold,italic) runs)."""
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    if isinstance(content, str):
        content = [content]
    elif content and isinstance(content[0], tuple):
        content = [content]   # single paragraph of runs
    first = True
    for para in content:
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.alignment = align
        p.line_spacing = line_spacing
        if space_after:
            p.space_after = Pt(space_after)
        if space_before:
            p.space_before = Pt(space_before)
        if isinstance(para, str):
            para = [(para, 16, INK, False, False)]
        for (t, sz, c, b, it) in para:
            r = p.add_run()
            r.text = t
            r.font.size = Pt(sz)
            r.font.color.rgb = c
            r.font.bold = b
            r.font.italic = it
            r.font.name = "Calibri"
    return tb


def P(t, sz=16, c=INK, b=False, it=False):
    return (t, sz, c, b, it)


def header(slide, num, kicker, title, accent, accent_tint):
    """top header band + slide number chip"""
    rect(slide, 0, 0, SW, Inches(1.28), accent)
    rect(slide, 0, Inches(1.28), SW, Inches(0.08), accent_tint)
    shape(slide, MSO_SHAPE.OVAL, Inches(12.35), Inches(0.28), Inches(0.72),
          Inches(0.72), WHITE)
    text(slide, Inches(12.35), Inches(0.34), Inches(0.72), Inches(0.6),
         [(num, 20, accent, True, False)], align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE)
    text(slide, Inches(0.65), Inches(0.18), Inches(11.5), Inches(0.32),
         [(kicker.upper(), 11.5, WHITE, True, False)])
    text(slide, Inches(0.65), Inches(0.48), Inches(11.5), Inches(0.7),
         [(title, 27, WHITE, True, False)])


def footer(slide, accent):
    rect(slide, 0, SH - Inches(0.34), SW, Inches(0.34), CREAM)
    rect(slide, 0, SH - Inches(0.34), Inches(0.16), Inches(0.34), accent)
    text(slide, Inches(0.4), SH - Inches(0.34), Inches(9), Inches(0.34),
         [(FOOTER_TEXT, 9.5, MUTED, False, True)], anchor=MSO_ANCHOR.MIDDLE)


def notes(slide, txt):
    slide.notes_slide.notes_text_frame.text = txt


# ================= additive helpers =================
def picture(slide, path, x, y, box_w, box_h, frame=True, frame_pad=Inches(0.07)):
    """Place an image centred inside the box, preserving its aspect ratio."""
    from PIL import Image
    iw, ih = Image.open(path).size
    ar = iw / ih
    w = box_w
    h = int(w / ar)
    if h > box_h:
        h = box_h
        w = int(h * ar)
    px = int(x + (box_w - w) / 2)
    py = int(y + (box_h - h) / 2)
    if frame:
        card(slide, px - frame_pad, py - frame_pad, w + 2 * frame_pad,
             h + 2 * frame_pad, WHITE, line=RGBColor(0xD8, 0xDE, 0xE6),
             radius=0.02)
    return slide.shapes.add_picture(path, px, py, width=w, height=h)


def req_rows(slide, items, x, y, w, row_h, gap=Inches(0.07), chip_w=Inches(1.18)):
    """One row per requirement: colour chip with the ID, bold title, description."""
    cy = y
    for rid, title, desc, accent in items:
        card(slide, x, cy, w, row_h, WHITE)
        rect(slide, x, cy, Inches(0.09), row_h, accent)
        chip = card(slide, x + Inches(0.26), cy + Inches(0.17), chip_w,
                    Inches(0.3), accent, radius=0.35)
        text(slide, x + Inches(0.26), cy + Inches(0.185), chip_w, Inches(0.28),
             [(rid, 10.5, WHITE, True, False)], align=PP_ALIGN.CENTER)
        text(slide, x + Inches(1.6), cy + Inches(0.13), w - Inches(1.85),
             Inches(0.3), [(title, 13.5, INK, True, False)])
        text(slide, x + Inches(1.6), cy + Inches(0.42), w - Inches(1.85),
             row_h - Inches(0.5), [(desc, 10.5, MUTED, False, False)],
             line_spacing=1.02)
        cy += row_h + gap
    return cy


# ================= animation injection (verbatim) =================
NS = 'http://schemas.openxmlformats.org/presentationml/2006/main'


def inject_fade(slide, shape_ids, dur_ms=80, budget_ms=500):
    """Fade-in shapes sequentially ('after previous') for an auto-build effect.
    Shapes are batched into at most ~10 parallel groups and the inter-group
    stagger is computed so the ENTIRE cascade finishes within `budget_ms`."""
    if not shape_ids:
        return
    n = len(shape_ids)
    groups = max(1, min(n, 10))
    group_size = (n + groups - 1) // groups
    n_groups = (n + group_size - 1) // group_size
    stagger_ms = max(30, int((budget_ms - dur_ms) / max(1, n_groups - 1)))
    items = []
    for idx, spid in enumerate(shape_ids):
        group_idx = idx // group_size
        delay = group_idx * stagger_ms
        items.append(f'''
        <p:par>
          <p:cTn id="{spid*10+1}" fill="hold">
            <p:stCondLst><p:cond delay="0"/></p:stCondLst>
            <p:childTnLst><p:par>
              <p:cTn id="{spid*10+2}" presetID="10" presetClass="entr" presetSubtype="0"
                     fill="hold" grpId="0" nodeType="afterEffect">
                <p:stCondLst><p:cond delay="{delay}"/></p:stCondLst>
                <p:childTnLst>
                  <p:set>
                    <p:cBhvr>
                      <p:cTn id="{spid*10+3}" dur="{dur_ms}" fill="hold">
                        <p:stCondLst><p:cond delay="0"/></p:stCondLst>
                      </p:cTn>
                      <p:tgtEl><p:spTgt spid="{spid}"/></p:tgtEl>
                      <p:attrNameLst><p:attrName>style.visibility</p:attrName></p:attrNameLst>
                    </p:cBhvr>
                    <p:to><p:strVal val="visible"/></p:to>
                  </p:set>
                </p:childTnLst>
              </p:cTn>
            </p:par></p:childTnLst>
          </p:cTn>
        </p:par>''')
    timing_xml = f'''<p:timing xmlns:p="{NS}">
      <p:tnLst><p:par>
        <p:cTn id="1" dur="indefinite" restart="never" nodeType="tmRoot">
          <p:childTnLst>
            <p:seq concurrent="1" nextAc="seek">
              <p:cTn id="2" dur="indefinite" nodeType="mainSeq">
                <p:childTnLst>{''.join(items)}</p:childTnLst>
              </p:cTn>
              <p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst>
              <p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst>
            </p:seq>
          </p:childTnLst>
        </p:cTn>
      </p:par></p:tnLst>
    </p:timing>'''
    slide._element.append(etree.fromstring(timing_xml))


def inject_push_transition(slide, direction="l"):
    tx = etree.fromstring(
        f'<p:transition xmlns:p="{NS}" spd="med"><p:push dir="{direction}"/></p:transition>')
    cSld = slide._element.find('{%s}cSld' % NS)
    slide._element.insert(list(slide._element).index(cSld) + 1, tx)


def finalize(prs):
    """Push transitions + 0.5 s fade cascade on every slide except the title."""
    for idx, slide in enumerate(prs.slides):
        if idx == 0:
            continue
        try:
            inject_push_transition(slide, ["r", "l", "r", "l"][idx % 4])
        except Exception as e:
            print("transition skip", idx, e)
        sp_ids = []
        for shp in slide.shapes:
            try:
                top, hgt = shp.top, shp.height
            except Exception:
                continue
            if top is None:
                continue
            if top < Inches(1.32):      # header band
                continue
            if top > Inches(7.0):       # footer band
                continue
            if hgt is not None and hgt < Inches(0.12):
                continue
            try:
                sp_ids.append(shp.shape_id)
            except Exception:
                pass
        if sp_ids:
            inject_fade(slide, sp_ids)


# ================= static verification =================
# Approximate Calibri advance width as a fraction of point size. Calibri is a
# narrow humanist sans; 0.47 em average for mixed-case prose is close enough to
# catch real overflow without crying wolf on every box.
_AVG = 0.47
_AVG_BOLD = 0.495


def _est_lines(runs, box_w_in, line_spacing):
    """Greedy word wrap using an average-advance estimate."""
    words, size_max = [], 0.0
    for (t, sz, _c, b, _it) in runs:
        size_max = max(size_max, sz)
        adv = (_AVG_BOLD if b else _AVG) * sz / 72.0
        for wtok in t.split(" "):
            words.append((wtok, len(wtok) * adv, adv))
    if not words:
        return 0, size_max
    lines, cur = 1, 0.0
    for wtok, wlen, adv in words:
        add = wlen + (adv if cur > 0 else 0)
        if cur + add > box_w_in and cur > 0:
            lines += 1
            cur = wlen
        else:
            cur += add
    return lines, size_max


def lint(prs, tolerance_in=0.02):
    """Static checks that stand in for a visual render.

    Returns (errors, warnings). Errors are hard geometry faults; warnings are
    estimated text overflow, which is approximate by nature.
    """
    errors, warnings = [], []
    sw_in, sh_in = SW / 914400, SH / 914400

    for i, slide in enumerate(prs.slides, start=1):
        # notes on every slide
        try:
            if not slide.notes_slide.notes_text_frame.text.strip():
                errors.append(f"slide {i}: empty speaker notes")
        except Exception:
            errors.append(f"slide {i}: no notes slide")

        for shp in slide.shapes:
            try:
                x, y = shp.left / 914400, shp.top / 914400
                w, h = shp.width / 914400, shp.height / 914400
            except Exception:
                continue
            name = getattr(shp, "name", "?")
            # bounds — allow deliberate decorative bleed only for ovals
            is_oval = "Oval" in name
            if not is_oval:
                if x < -tolerance_in or y < -tolerance_in:
                    errors.append(
                        f"slide {i}: '{name}' starts off-slide at "
                        f"({x:.2f},{y:.2f})in")
                if x + w > sw_in + tolerance_in:
                    errors.append(
                        f"slide {i}: '{name}' overflows right edge to "
                        f"{x + w:.2f}in (slide {sw_in:.2f}in)")
                if y + h > sh_in + tolerance_in:
                    errors.append(
                        f"slide {i}: '{name}' overflows bottom edge to "
                        f"{y + h:.2f}in (slide {sh_in:.2f}in)")

            # content must not run under the footer band (top of band = SH-0.34)
            band = sh_in - 0.34
            if not is_oval and y < band - 0.01 and y + h > band + 0.01:
                errors.append(
                    f"slide {i}: '{name}' runs under the footer band — "
                    f"bottom {y + h:.3f}in vs band top {band:.2f}in")

            # estimated text overflow
            if shp.has_text_frame and shp.text_frame.text.strip():
                total = 0.0
                for p in shp.text_frame.paragraphs:
                    runs = [(r.text,
                             (r.font.size.pt if r.font.size else 16),
                             None,
                             bool(r.font.bold), False) for r in p.runs]
                    if not runs:
                        continue
                    ls = p.line_spacing if isinstance(p.line_spacing, float) else 1.0
                    n_lines, size_max = _est_lines(runs, w, ls)
                    total += n_lines * (size_max * 1.22 * ls) / 72.0
                    if p.space_after is not None:
                        total += p.space_after.pt / 72.0
                if total > h * 1.25 + 0.06:
                    warnings.append(
                        f"slide {i}: '{name}' text ~{total:.2f}in may exceed "
                        f"box {h:.2f}in  [{shp.text_frame.text[:46]!r}]")
    return errors, warnings


def report(prs, title="deck"):
    errors, warnings = lint(prs)
    print(f"\n--- {title}: {len(prs.slides.__iter__.__self__._sldIdLst)} slides, "
          f"{len(errors)} errors, {len(warnings)} overflow warnings")
    for e in errors:
        print("  ERROR  ", e)
    for w in warnings:
        print("  warn   ", w)
    return errors, warnings
