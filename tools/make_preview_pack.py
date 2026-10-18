#!/usr/bin/env python3
"""
Produce viewable previews of a .pptx: a multi-page PDF and a contact sheet.

The .pptx itself is the deliverable. These are review aids, because .pptx does
not preview in most file viewers and there is no PowerPoint or LibreOffice in
this build environment to export a true PDF.

READ THIS BEFORE TRUSTING THE OUTPUT: the previews come from the small
renderer in preview_pptx.py, not from PowerPoint. Geometry, colour and image
placement are exact. Text is drawn in DejaVu Sans because the deck's Calibri
is not installed here, and DejaVu is roughly 15% wider per character, so text
appears more cramped and wraps earlier than it will in PowerPoint. Animations
and slide transitions are not represented at all.

Usage:
    python3 tools/make_preview_pack.py docs/presentations/Deck.pptx
"""
from __future__ import annotations

import os
import sys

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import preview_pptx  # noqa: E402

REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

INK = (30, 42, 58)
MUTED = (90, 100, 114)
CORAL = (240, 82, 61)
BGC = (248, 246, 240)


def contact_sheet(paths, out, title, cols=3, thumb_w=520, pad=26):
    n = len(paths)
    rows = (n + cols - 1) // cols
    im0 = Image.open(paths[0])
    thumb_h = int(thumb_w * im0.height / im0.width)
    lab_h = 30
    head_h = 112
    W = cols * thumb_w + (cols + 1) * pad
    H = head_h + rows * (thumb_h + lab_h + pad) + pad
    sheet = Image.new("RGB", (W, H), BGC)
    dr = ImageDraw.Draw(sheet)

    dr.rectangle([0, 0, W, 8], fill=CORAL)
    dr.text((pad, 30), title, font=ImageFont.truetype(BLD, 30), fill=INK)
    dr.text((pad, 72),
            "Preview rendered from the .pptx. Text is DejaVu Sans (~15% wider "
            "than the deck's Calibri), so wrapping is a worst case. "
            "Animations are not shown.",
            font=ImageFont.truetype(REG, 15), fill=MUTED)

    fnum = ImageFont.truetype(BLD, 17)
    for i, p in enumerate(paths):
        c, r = i % cols, i // cols
        x = pad + c * (thumb_w + pad)
        y = head_h + r * (thumb_h + lab_h + pad)
        im = Image.open(p).resize((thumb_w, thumb_h), Image.LANCZOS)
        dr.rectangle([x - 1, y - 1, x + thumb_w + 1, y + thumb_h + 1],
                     outline=(205, 212, 222))
        sheet.paste(im, (x, y))
        dr.text((x, y + thumb_h + 7), f"Slide {i + 1}", font=fnum, fill=MUTED)
    sheet.save(out)
    return out


def main(src):
    root = os.path.dirname(os.path.abspath(src))
    outdir = os.path.join(root, "preview")
    paths, flags = preview_pptx.render(src, outdir, dpi=144)

    base = os.path.splitext(os.path.basename(src))[0]
    pdf = os.path.join(outdir, base + "_preview.pdf")
    ims = [Image.open(p).convert("RGB") for p in paths]
    ims[0].save(pdf, save_all=True, append_images=ims[1:], resolution=144.0)

    sheet = os.path.join(outdir, base + "_contact_sheet.png")
    contact_sheet(paths, sheet,
                  f"DNS Filtering Service — Presentation II  ·  {len(paths)} slides")

    print(f"  {len(paths)} slide PNGs      -> {os.path.relpath(outdir)}")
    print(f"  multi-page PDF      -> {os.path.relpath(pdf)}")
    print(f"  contact sheet       -> {os.path.relpath(sheet)}")
    if flags:
        print(f"\n  {len(flags)} worst-case text-fit notes (DejaVu widths):")
        for f in flags:
            print("    ", f)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1
         else "docs/presentations/DNS_Filtering_Presentation_II.pptx")
