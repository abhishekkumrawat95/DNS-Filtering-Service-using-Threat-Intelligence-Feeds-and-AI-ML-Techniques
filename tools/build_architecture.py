#!/usr/bin/env python3
"""
Build the system context / conceptual architecture diagram for the
DNS Filtering Service, with component ownership marked.

Task:  DNSF-2 / PLAN-W09-G — conceptual design deliverable.
Owner: Gayatri Patil — Threat Intelligence & Dashboard Lead.

Output: docs/design/context_diagram.svg / .png

Usage:  python3 tools/build_architecture.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from svgkit import (  # noqa: E402
    Svg, text_width, BORDER, RULE, INK, MUTED, FAINT,
    CORAL, GREEN, TEAL, BLUE, PURPLE,
)

OUT = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "docs", "design"))

W, H = 1520, 760

GP = TEAL      # Gayatri Patil — feed + dashboard  (this SRS)
SP = BLUE      # Saksham Pathak — resolver, transports, cache
AK = PURPLE    # Abhishek Kumrawat — detection models
EXT = "#8A94A2"  # external / third party


def tint(s: Svg, x, y, w, h, colour, rx=10, op=0.08, dash=None):
    s.rect(x, y, w, h, fill=colour, rx=rx, opacity=op)
    s.rect(x, y, w, h, stroke=colour, sw=1.6, rx=rx, dash=dash)


def owner_tag(s: Svg, x, y, label, colour):
    w = text_width(label, 8) + 14
    s.rect(x, y, w, 15, fill=colour, rx=7.5)
    s.text(x + w / 2, y + 11, label, size=8, fill="#FFFFFF", bold=True,
           anchor="middle")
    return w


def arrow(s: Svg, x1, y1, x2, y2, colour=MUTED, sw=1.8, dash=None, head=7):
    s.line(x1, y1, x2, y2, colour, sw, dash=dash)
    import math
    ang = math.atan2(y2 - y1, x2 - x1)
    for d in (2.5, -2.5):
        s.line(x2, y2,
               x2 - head * math.cos(ang - d * 0.25),
               y2 - head * math.sin(ang - d * 0.25), colour, sw)


def build():
    s = Svg(W, H, bg="#FAFBFC")

    s.text(40, 44, "System Context and Conceptual Architecture", size=18,
           fill=INK, bold=True)
    s.text(40, 66, "DNS Filtering Service  ·  DNSF-2 / PLAN-W09-G  ·  "
                   "components shaded by owner  ·  v1.0 (draft for guide review)",
           size=10.5, fill=MUTED)

    # =====================================================================
    # Row 1 — the query path
    # =====================================================================
    s.text(40, 108, "QUERY PATH", size=9, fill=FAINT, bold=True)

    # clients
    cx, cy, cw, ch = 40, 120, 150, 112
    tint(s, cx, cy, cw, ch, EXT, dash="5 4")
    s.text(cx + cw / 2, cy + 34, "Clients", size=13, fill=INK, bold=True,
           anchor="middle")
    s.text(cx + cw / 2, cy + 54, "laptops · phones", size=9.5, fill=MUTED,
           anchor="middle")
    s.text(cx + cw / 2, cy + 70, "IoT · servers", size=9.5, fill=MUTED,
           anchor="middle")
    s.text(cx + cw / 2, cy + 92, "UDP · DoH · DTLS", size=9, fill=FAINT,
           anchor="middle", italic=True)

    # resolver pipeline container
    px, py, pw, ph = 240, 120, 1080, 112
    tint(s, px, py, pw, ph, SP, op=0.05)
    s.text(px + 14, py + 20, "DNS resolver — query pipeline", size=10.5,
           fill=INK, bold=True)
    owner_tag(s, px + pw - 118, py + 8, "Saksham Pathak", SP)

    stages = [
        ("1  Cache", "answer if seen recently", SP),
        ("2  Allowlist + feed lookup", "known-good / known-bad", GP),
        ("3  DGA + tunnel models", "unknown threats", AK),
        ("4  Forward & cache", "resolve clean names", SP),
    ]
    sx, sy, sh = px + 16, py + 34, 62
    sw = (pw - 32 - 3 * 12) / 4
    centres = []
    for i, (title, sub, col) in enumerate(stages):
        x = sx + i * (sw + 12)
        s.rect(x, sy, sw, sh, fill="#FFFFFF", rx=7)
        s.rect(x, sy, sw, sh, stroke=col, sw=1.8 if col == GP else 1.2, rx=7)
        s.rect(x, sy, 4, sh, fill=col, rx=2)
        s.text(x + 14, sy + 25, title, size=10.5, fill=INK, bold=True)
        s.text(x + 14, sy + 43, sub, size=9, fill=MUTED)
        centres.append((x + sw / 2, x, x + sw))
        if i < 3:
            arrow(s, x + sw + 1, sy + sh / 2, x + sw + 10, sy + sh / 2, MUTED, 1.4)

    # upstream
    ux, uy, uw = 1370, 120, 110
    tint(s, ux, uy, uw, ch, EXT, dash="5 4")
    s.text(ux + uw / 2, uy + 44, "Upstream", size=12, fill=INK, bold=True,
           anchor="middle")
    s.text(ux + uw / 2, uy + 62, "resolver", size=12, fill=INK, bold=True,
           anchor="middle")

    arrow(s, cx + cw, cy + ch / 2, px - 4, cy + ch / 2)
    arrow(s, px + pw, cy + ch / 2, ux - 4, cy + ch / 2)
    s.text((cx + cw + px) / 2, cy + ch / 2 - 10, "query", size=9,
           fill=MUTED, anchor="middle")
    s.text((px + pw + ux) / 2, cy + ch / 2 - 10, "if clean", size=9,
           fill=MUTED, anchor="middle")

    # =====================================================================
    # Row 2 — the subsystems specified by this SRS
    # =====================================================================
    s.text(40, 288, "SPECIFIED BY THIS SRS", size=9, fill=GP, bold=True)

    # feed subsystem
    fx, fy, fw, fh = 240, 300, 430, 168
    tint(s, fx, fy, fw, fh, GP, op=0.10)
    s.text(fx + 14, fy + 24, "Threat Intelligence Feed subsystem", size=12,
           fill=INK, bold=True)
    owner_tag(s, fx + fw - 108, fy + 11, "Gayatri Patil", GP)
    items = [
        ("Scheduler + conditional fetch", "FEED-08, FEED-10"),
        ("Parsers: list · hosts · CSV · STIX", "FEED-02"),
        ("Normalise → dedupe → provenance", "FEED-03, FEED-04"),
        ("TAXII 2.1 client (added_after, paging)", "FEED-09"),
        ("Expiry + allowlist precedence", "FEED-06, FEED-07"),
    ]
    iy = fy + 42
    for label, reqs in items:
        s.rect(fx + 14, iy, fw - 28, 22, fill="#FFFFFF", rx=4)
        s.text(fx + 22, iy + 15, label, size=9.5, fill=INK)
        s.text(fx + fw - 22, iy + 15, reqs, size=8.5, fill=GP, anchor="end",
               bold=True)
        iy += 25

    # store
    stx, sty, stw, sth = 710, 300, 250, 168
    tint(s, stx, sty, stw, sth, GP, op=0.10)
    s.text(stx + stw / 2, sty + 24, "Store", size=12, fill=INK, bold=True,
           anchor="middle")
    tables = [("indicator  +  provenance", GP), ("allowlist_entry", GREEN),
              ("query_log", BLUE), ("feed_sync_run", GP),
              ("passive_run / finding", PURPLE)]
    ty = sty + 40
    for label, col in tables:
        s.rect(stx + 14, ty, stw - 28, 21, fill="#FFFFFF", rx=4)
        s.rect(stx + 14, ty, 3.5, 21, fill=col, rx=2)
        s.text(stx + 24, ty + 14.5, label, size=9, fill=INK)
        ty += 24

    # dashboard
    dx, dy, dw, dh = 1000, 300, 320, 168
    tint(s, dx, dy, dw, dh, GP, op=0.10)
    s.text(dx + 14, dy + 24, "Monitoring Dashboard", size=12, fill=INK, bold=True)
    owner_tag(s, dx + dw - 108, dy + 11, "Gayatri Patil", GP)
    screens = [("Overview + statistics", "DASH-03"),
               ("Query log + filters", "DASH-01/02"),
               ("Source-IP attribution", "DASH-04"),
               ("Indicators + feed health", "DASH-05/06"),
               ("Passive analysis results", "DASH-08")]
    sy2 = dy + 42
    for label, reqs in screens:
        s.rect(dx + 14, sy2, dw - 28, 22, fill="#FFFFFF", rx=4)
        s.text(dx + 22, sy2 + 15, label, size=9.5, fill=INK)
        s.text(dx + dw - 22, sy2 + 15, reqs, size=8.5, fill=GP, anchor="end",
               bold=True)
        sy2 += 25

    # arrows: feed subsystem -> stage 2  (IF-1)
    stage2_c, _, _ = centres[1]
    arrow(s, stage2_c, fy - 2, stage2_c, py + ph + 4, GP, 2.0)
    s.text(stage2_c + 10, (py + ph + fy) / 2 + 4,
           "IF-1  lookup(domain) → decision   (in-process, no network I/O)",
           size=9, fill=GP, italic=True)

    # pipeline -> store (IF-2 query_log)
    stage4_c, _, _ = centres[3]
    arrow(s, stage4_c, py + ph + 4, stage4_c, sty - 2, BLUE, 1.8, dash="5 4")
    s.text(stage4_c + 10, (py + ph + sty) / 2 + 4,
           "IF-2  one query_log row per decision", size=9, fill=BLUE, italic=True)

    # feed subsystem -> store
    arrow(s, fx + fw + 2, fy + fh / 2, stx - 4, fy + fh / 2, GP, 1.8)
    s.text((fx + fw + stx) / 2, fy + fh / 2 - 9, "writes", size=9, fill=MUTED,
           anchor="middle")
    # store -> dashboard
    arrow(s, stx + stw + 2, fy + fh / 2, dx - 4, fy + fh / 2, GP, 1.8)
    s.text((stx + stw + dx) / 2, fy + fh / 2 - 9, "reads", size=9, fill=MUTED,
           anchor="middle")

    # =====================================================================
    # Row 3 — external inputs
    # =====================================================================
    s.text(40, 524, "EXTERNAL INPUTS", size=9, fill=FAINT, bold=True)

    ex, ey, ew, eh = 240, 536, 430, 104
    tint(s, ex, ey, ew, eh, EXT, dash="5 4")
    s.text(ex + 14, ey + 22, "Threat-intelligence sources", size=11,
           fill=INK, bold=True)
    s.text(ex + 14, ey + 44, "Domain blocklists over HTTPS  ·  hosts files  ·  CSV",
           size=9.5, fill=MUTED)
    s.text(ex + 14, ey + 62, "TAXII 2.1 collections of STIX 2.1 indicators",
           size=9.5, fill=MUTED)
    s.text(ex + 14, ey + 86,
           "Licence must be cleared before any source is enabled (FEED-13)",
           size=9, fill=CORAL, italic=True)
    arrow(s, ex + ew / 2, ey - 2, ex + ew / 2, fy + fh + 4, MUTED, 1.8, dash="5 4")
    s.text(ex + ew / 2 + 10, (ey + fy + fh) / 2 + 4, "IF-4 / IF-5  refresh",
           size=9, fill=MUTED, italic=True)

    # passive analyser
    ax, ay, aw, ah = 710, 536, 250, 104
    tint(s, ax, ay, aw, ah, PURPLE, op=0.08)
    s.text(ax + aw / 2, ay + 24, "Passive analyser", size=11, fill=INK,
           bold=True, anchor="middle")
    s.text(ax + aw / 2, ay + 46, "PCAP  ·  Zeek dns.log TSV", size=9.5,
           fill=MUTED, anchor="middle")
    s.text(ax + aw / 2, ay + 66, "reuses IF-1 and the same models", size=9,
           fill=MUTED, anchor="middle")
    s.text(ax + aw / 2, ay + 88, "offline — nothing is resolved", size=9,
           fill=PURPLE, anchor="middle", italic=True)
    arrow(s, ax + aw / 2, ay - 2, ax + aw / 2, sty + sth + 4, PURPLE, 1.8)
    s.text(ax + aw / 2 + 10, (ay + sty + sth) / 2 + 4, "IF-6  findings",
           size=9, fill=PURPLE, italic=True)

    # analyst
    nx, ny, nw2, nh = 1000, 536, 320, 104
    tint(s, nx, ny, nw2, nh, EXT, dash="5 4")
    s.text(nx + nw2 / 2, ny + 24, "Security analyst / administrator", size=11,
           fill=INK, bold=True, anchor="middle")
    s.text(nx + nw2 / 2, ny + 46, "investigates blocks · traces infected hosts",
           size=9.5, fill=MUTED, anchor="middle")
    s.text(nx + nw2 / 2, ny + 64, "manages the allowlist · reviews feed health",
           size=9.5, fill=MUTED, anchor="middle")
    s.text(nx + nw2 / 2, ny + 86, "read-only unless authenticated (DASH-12)",
           size=9, fill=FAINT, anchor="middle", italic=True)
    arrow(s, nx + nw2 / 2, ny - 2, nx + nw2 / 2, dy + dh + 4, MUTED, 1.8)

    # =====================================================================
    # legend
    # =====================================================================
    ly = 668
    s.card(40, ly, W - 80, 62)
    s.text(56, ly + 22, "OWNERSHIP", size=9, fill=MUTED, bold=True)
    leg = [("Gayatri Patil — feed subsystem, store, dashboard (this SRS)", GP),
           ("Saksham Pathak — resolver, transports, cache", SP),
           ("Abhishek Kumrawat — DGA and tunnelling models", AK),
           ("External / third party", EXT)]
    lx = 56
    for label, col in leg:
        s.rect(lx, ly + 34, 12, 12, fill=col, rx=3, opacity=0.25)
        s.rect(lx, ly + 34, 12, 12, stroke=col, rx=3)
        s.text(lx + 19, ly + 44, label, size=9.5, fill=MUTED)
        lx += text_width(label, 9.5) + 46

    s.text(56, ly + 58 if False else ly + 58, "", size=1)
    path = os.path.join(OUT, "context_diagram.svg")
    s.save(path, dpi=150)
    return path


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    p = build()
    print(f"  {os.path.basename(p)} + context_diagram.png -> {OUT}")
