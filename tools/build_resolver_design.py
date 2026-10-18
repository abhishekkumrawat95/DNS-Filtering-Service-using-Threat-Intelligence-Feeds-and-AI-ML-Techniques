#!/usr/bin/env python3
"""
Build the resolver conceptual-design figures for the DNS Filtering Service.

Task:  DNSF-3 / PLAN-W09-S — conceptual design deliverable.
Owner: Saksham Pathak — DNS Backend & Integration Lead.

Outputs (SVG + PNG, drawn with the shared tools/svgkit.py so the figures match
the design system already used by the context diagram and the wireframes):

    docs/design/resolver/use_case_diagram.svg / .png
    docs/design/resolver/component_diagram.svg / .png
    docs/design/resolver/query_sequence.svg / .png

Usage:  python3 tools/build_resolver_design.py
"""
from __future__ import annotations

import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from svgkit import (  # noqa: E402
    Svg, text_width, BORDER, RULE, INK, MUTED, FAINT,
    CORAL, GREEN, TEAL, BLUE, PURPLE, YELLOW,
)

OUT = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "docs", "design", "resolver"))

# Owner colour convention - identical to docs/design/context_diagram.svg
SP = BLUE      # Saksham Pathak - resolver, transports, cache, passive analysis
GP = TEAL      # Gayatri Patil  - feed subsystem, indicator store, dashboard
AK = PURPLE    # Abhishek Kumrawat - detection models
EXT = "#8A94A2"  # external / third party

TITLES = "DNS Filtering Service  ·  DNSF-3 / PLAN-W09-S  ·  v1.0 (draft for guide review)"


# ---------------------------------------------------------------------------
# shared drawing helpers
# ---------------------------------------------------------------------------
def arrow(s: Svg, x1, y1, x2, y2, colour=MUTED, sw=1.8, dash=None, head=7):
    s.line(x1, y1, x2, y2, stroke=colour, sw=sw, dash=dash)
    ang = math.atan2(y2 - y1, x2 - x1)
    for d in (2.5, -2.5):
        s.line(x2, y2,
               x2 - head * math.cos(ang - d * 0.25),
               y2 - head * math.sin(ang - d * 0.25), stroke=colour, sw=sw)


def dashed_link(s: Svg, x1, y1, x2, y2, colour=MUTED, sw=1.4):
    """Open-ended association (use-case 'extend')."""
    s.line(x1, y1, x2, y2, stroke=colour, sw=sw, dash="4 3")


def tint(s: Svg, x, y, w, h, colour, rx=10, op=0.08, dash=None):
    s.rect(x, y, w, h, fill=colour, rx=rx, opacity=op)
    s.rect(x, y, w, h, stroke=colour, sw=1.6, rx=rx, dash=dash)


def owner_tag(s: Svg, x, y, label, colour):
    w = text_width(label, 8) + 14
    s.rect(x, y, w, 15, fill=colour, rx=7.5)
    s.text(x + w / 2, y + 11, label, size=8, fill="#FFFFFF", bold=True,
           anchor="middle")
    return w


def actor(s: Svg, cx, cy, label, sub=None, colour=MUTED):
    """UML stick-figure actor with a caption underneath."""
    s.circle(cx, cy, 11, stroke=colour, sw=1.7)
    s.line(cx, cy + 11, cx, cy + 34, stroke=colour, sw=1.7)
    s.line(cx - 15, cy + 23, cx + 15, cy + 23, stroke=colour, sw=1.7)
    s.line(cx, cy + 34, cx - 13, cy + 55, stroke=colour, sw=1.7)
    s.line(cx, cy + 34, cx + 13, cy + 55, stroke=colour, sw=1.7)
    s.text(cx, cy + 74, label, size=10.5, fill=INK, bold=True, anchor="middle")
    if sub:
        s.text(cx, cy + 88, sub, size=9, fill=MUTED, anchor="middle")


def header(s: Svg, title, sub, w):
    s.text(40, 44, title, size=18, fill=INK, bold=True)
    s.text(40, 66, sub, size=10.5, fill=MUTED)


def footer(s: Svg, w, h, notes):
    s.line(40, h - 46, w - 40, h - 46, stroke=RULE, sw=1.0)
    s.text(40, h - 28, notes, size=8.5, fill=FAINT)


# ===========================================================================
# 1. USE-CASE DIAGRAM
# ===========================================================================
def build_use_case():
    """Two-column use-case grid.

    Every actor association is either horizontal or routed through the empty
    corridor between the two columns, so no line ever cuts through an ellipse.
    """
    W, H = 1520, 1040
    s = Svg(W, H, bg="#FAFBFC")
    header(s, "Resolver Use-Case Model", TITLES, W)

    # ---- system boundary --------------------------------------------------
    bx, by, bw, bh = 380, 108, 760, 684
    tint(s, bx, by, bw, bh, SP, op=0.05)
    s.text(bx + 16, by + 24, "DNS Filtering Resolver — system boundary", size=11,
           fill=INK, bold=True)
    owner_tag(s, bx + bw - 118, by + 10, "Saksham Pathak", SP)
    s.text(bx + 16, by + 42, "UC-01 … UC-12  ·  ellipse border colour = the "
                             "workstream that owns the use case", size=9, fill=FAINT)

    C1, C2 = 560, 960
    RX, RY = 150, 32
    ROWS = [205, 305, 405, 505, 605, 705]

    # (label, sub, column, row index, colour)
    ucs = [
        ("UC-01  Accept a DNS query", "over UDP, DoH or DTLS", C1, 0, SP),
        ("UC-02  Answer from cache", "positive / negative TTL", C1, 1, SP),
        ("UC-03  Analyse captured traffic", "PCAP / Zeek, offline only", C1, 2, SP),
        ("UC-04  Invalidate cached decisions", "after a policy change", C1, 3, SP),
        ("UC-05  Manage policy + allowlist", "with a written justification", C1, 4, SP),
        ("UC-06  Serve metrics and health", "for the monitoring surface", C1, 5, SP),
        ("UC-07  Forward to upstream", "DoT / DoH / UDP", C2, 0, SP),
        ("UC-08  Check allowlist + feeds", "IF-1", C2, 1, GP),
        ("UC-09  Evaluate DGA / tunnel models", "IF-7", C2, 2, AK),
        ("UC-10  Return a block response", "RCODE + EDE", C2, 3, SP),
        ("UC-11  Record the decision", "IF-2 / IF-3", C2, 4, SP),
        ("UC-12  Handle a malformed query", "FORMERR / NOTIMP", C2, 5, SP),
    ]
    for label, sub, cx, ri, col in ucs:
        y = ROWS[ri]
        s.rect(cx - RX, y - RY, RX * 2, RY * 2, fill="#FFFFFF", stroke=col,
               sw=1.5, rx=RY)
        s.text(cx, y - 3, label, size=9.8, fill=INK, bold=True, anchor="middle")
        s.text(cx, y + 12, sub, size=8.5, fill=MUTED, anchor="middle")

    # ---- actors -----------------------------------------------------------
    actor(s, 150, 205, "Client", "stub resolver", EXT)
    actor(s, 150, 405, "Passive capture source", "PCAP / Zeek", EXT)
    actor(s, 150, 605, "Network administrator", None, SP)

    actor(s, 1370, 205, "Upstream resolver", "authoritative + recursive", EXT)
    actor(s, 1370, 405, "Threat-intel subsystem", "Gayatri Patil", GP)
    actor(s, 1370, 605, "Detection models", "Abhishek Kumrawat", AK)
    actor(s, 1370, 705, "Security analyst / SIEM", None, EXT)

    # ---- associations (horizontal where possible) -------------------------
    def assoc(ax, ay, ex, ey, colour=INK):
        s.line(ax, ay, ex, ey, stroke=colour, sw=1.3)

    def include(x1, y1, x2, y2, label=None):
        s.line(x1, y1, x2, y2, stroke=FAINT, sw=1.4, dash="4 3")
        if label:
            s.text((x1 + x2) / 2, (y1 + y2) / 2 - 6, label, size=8,
                   fill=FAINT, anchor="middle", italic=True)

    # left actors -> column 1
    assoc(175, 205, C1 - RX, 205)
    assoc(175, 405, C1 - RX, 405)
    assoc(175, 605, C1 - RX, 605)

    # right actors -> column 2
    assoc(1355, 205, C2 + RX, 205)
    assoc(1355, 405, C2 + RX, 305)
    assoc(1355, 605, C2 + RX, 405)
    assoc(1355, 705, C2 + RX, 605)

    # internal relations, routed through the corridor / row gaps
    include(C1, ROWS[0] + RY, C1, ROWS[1] - RY, "include")
    include(C1 + RX, ROWS[1], C2 - RX, ROWS[1], "include")
    include(C2, ROWS[1] + RY, C2, ROWS[2] - RY, "include")
    include(C1 + RX, ROWS[2], C2 - RX, ROWS[2], "reuses")
    include(C2, ROWS[3] + RY, C2, ROWS[4] - RY, "include")

    # ---- legend -----------------------------------------------------------
    lx, ly = 40, 820
    s.text(lx, ly, "LEGEND", size=9, fill=MUTED, bold=True)
    items = [(SP, "Saksham Pathak — resolver workstream"),
             (GP, "Gayatri Patil — feed / dashboard workstream"),
             (AK, "Abhishek Kumrawat — detection workstream"),
             (EXT, "external system (outside our control)")]
    yy = ly + 20
    for col, lab in items:
        s.rect(lx, yy - 9, 16, 10, fill="#FFFFFF", stroke=col, sw=1.5, rx=5)
        s.text(lx + 24, yy, lab, size=9, fill=INK)
        yy += 20
    s.text(lx, yy + 12, "Solid line = association.   Dashed line = include / reuse.",
           size=9, fill=MUTED)
    s.text(lx, yy + 28, "Actors outside the boundary are not implemented by the "
                        "resolver workstream.", size=9, fill=MUTED)

    footer(s, W, H,
           "Figure R-1 · Resolver use-case model · PLAN-W09-S · the four-stage decision pipeline is shown in Figure R-2 and Figure R-3")

    return s.save(os.path.join(OUT, "use_case_diagram.svg"))


# ===========================================================================
# 2. COMPONENT DIAGRAM
# ===========================================================================
def build_component():
    """Vertical pipeline layout.

    The pipeline runs down the middle so that every interface to an external
    collaborator is a straight horizontal arrow that crosses nothing. Ingress
    enters from the left, collaborators sit to the right at the same vertical
    band as the stage that owns them, and the cross-cutting components sit in
    the free space at top-right.
    """
    W, H = 1520, 1200
    s = Svg(W, H, bg="#FAFBFC")
    header(s, "Resolver Component Model", TITLES, W)

    def box(x, y, w, h, title, items=None, col=SP, dashed=False,
            fill="#FFFFFF", tsize=10.5, isize=9):
        s.rect(x, y, w, h, fill=fill, stroke=col, sw=1.6, rx=8,
               dash="5 4" if dashed else None)
        s.rect(x, y, 4, h, fill=col, rx=2)
        s.text(x + 14, y + 19, title, size=tsize, fill=INK, bold=True)
        if items:
            yy = y + 36
            for it in items:
                s.text(x + 14, yy, it, size=isize, fill=MUTED)
                yy += 13.5
        return x + w, y + h / 2

    # ---- resolver container ----------------------------------------------
    CX0, CY0, CX1, CY1 = 40, 90, 1220, 960
    tint(s, CX0, CY0, CX1 - CX0, CY1 - CY0, SP, op=0.05)
    s.text(CX0 + 16, CY0 + 24, "DNS Filtering Resolver — internal components",
           size=11, fill=INK, bold=True)
    owner_tag(s, CX1 - 118, CY0 + 10, "Saksham Pathak", SP)

    # ======================= LEFT : ingress ==============================
    s.text(60, 130, "INGRESS", size=9, fill=FAINT, bold=True)
    ing = [
        ("UDP / TCP listener", ["RFC 1035 wire format", "TCP fallback on truncation"], SP),
        ("DoH listener", ["RFC 8484 — application/dns-message", "HTTP/2, GET + POST"], SP),
        ("DTLS listener", ["RFC 8094 — DNS over DTLS", "optional mutual TLS"], SP),
        ("Passive readers", ["PCAP (scapy / dpkt)", "Zeek TSV"], SP),
    ]
    ing_y = 142
    for title, items, col in ing:
        box(60, ing_y, 250, 80, title, items, col)
        ing_y += 90

    # ======================= CENTRE : pipeline ============================
    SX0, SX1 = 380, 690
    norm = box(SX0, 135, SX1 - SX0, 95, "Protocol normaliser",
               ["wire → internal query object",
                "EDNS(0) · 0x20 case randomisation (RFC 8482)",
                "QNAME minimisation on egress (RFC 9156)"], SP)

    stages = [
        ("1  Cache", ["positive + negative TTL", "LRU eviction, bounded entries",
                      "policy invalidation"], SP),
        ("2  Allowlist + feed", ["IF-1  lookup(domain)", "allowlist precedence",
                                 "in-process, no network I/O"], GP),
        ("3  Detectors", ["IF-7  predict(domain, window)", "DGA + tunnelling",
                          "bounded inference timeout"], AK),
        ("4  Forward", ["upstream pool + health", "DoT / DoH preferred",
                       "store answer + TTL → stage 1"], SP),
    ]
    st_y = 270
    st_geo = []
    for title, items, col in stages:
        box(SX0, st_y, SX1 - SX0, 105, title, items, col)
        st_geo.append((st_y, st_y + 105))
        st_y += 145

    # normaliser -> stage 1
    arrow(s, 535, 230, 535, 270, MUTED, 1.7)

    # ======================= RIGHT : collaborators ========================
    EX0, EX1 = 740, 1180
    box(EX0, 420, EX1 - EX0, 115, "Threat-intelligence subsystem",
        ["IF-1  lookup(domain) → action, reason_code, indicator_id,",
         "        source, confidence, matched_pattern",
         "owner: Gayatri Patil"], GP)
    box(EX0, 560, EX1 - EX0, 115, "Detection models",
        ["IF-7  predict(domain, window) → label, score,",
         "        model_name, model_version",
         "owner: Abhishek Kumrawat"], AK)
    box(EX0, 700, EX1 - EX0, 115, "Upstream resolver",
        ["authoritative + recursive", "DoT / DoH / UDP, 0x20, QNAME-min"],
        EXT, dashed=True)

    # interface arrows — straight horizontal, one per stage band
    arrow(s, SX1, 477, EX0, 477, MUTED, 1.7)
    s.text((SX1 + EX0) / 2, 470, "IF-1", size=8.5, fill=BLUE, bold=True,
           anchor="middle")
    arrow(s, SX1, 617, EX0, 617, MUTED, 1.7)
    s.text((SX1 + EX0) / 2, 610, "IF-7", size=8.5, fill=BLUE, bold=True,
           anchor="middle")
    arrow(s, SX1, 757, EX0, 757, MUTED, 1.7)
    s.text((SX1 + EX0) / 2, 750, "IF-4", size=8.5, fill=BLUE, bold=True,
           anchor="middle")

    # ======================= TOP-RIGHT : cross-cutting ====================
    box(EX0, 135, EX1 - EX0, 95, "Metrics + health",
        ["counters, latency histogram, cache occupancy",
         "for the monitoring surface"], SP)
    box(EX0, 250, EX1 - EX0, 95, "Policy + config",
        ["thresholds, block RCODE + EDE, allowlist admin writes",
         "versioned, hot-reloadable"], SP)
    arrow(s, EX0, 290, SX1, 290, FAINT, 1.3, dash="4 3", head=6)
    s.text((SX1 + EX0) / 2, 283, "governs", size=8, fill=FAINT, anchor="middle")

    # ======================= LEFT-BOTTOM : log writer + window =============
    box(60, 520, 250, 72, "Per-client query window",
        ["flow state, not per-domain state", "consumed by the tunnelling detector"],
        AK)
    arrow(s, 310, 556, 345, 556, MUTED, 1.5)
    arrow(s, 345, 556, 345, 612, MUTED, 1.5)
    arrow(s, 345, 612, SX0, 612, MUTED, 1.5)

    box(60, 630, 250, 92, "Log writer",
        ["IF-2 / IF-3 — one row per decision", "append-only, bounded queue",
         "never fails a query"], SP)

    # ======================= ingress -> normaliser ========================
    tgt = [160, 178, 196, 214]
    srcs = [175, 265, 355, 445]
    for (sy, ty) in zip(srcs, tgt):
        arrow(s, 310, sy, SX0, ty, MUTED, 1.5)
    s.text(318, 300, "any transport", size=8, fill=FAINT)

    # ======================= STORES (outside the container) ================
    s.text(40, 992, "STORES", size=9, fill=FAINT, bold=True)
    box(40, 1004, 260, 100, "query_log",
        ["one row per decision, append-only",
         "owner: Gayatri Patil (schema) + resolver (writer)"], GP)
    box(330, 1004, 260, 100, "indicator store",
        ["indicator, indicator_source, allowlist_entry",
         "owner: Gayatri Patil"], GP)
    box(620, 1004, 260, 100, "passive_run / passive_finding",
        ["IF-6 — same reason-code vocabulary as the live path"], SP)
    box(910, 1004, 270, 100, "Configuration store",
        ["thresholds, allowlist, upstream list — versioned"], SP)

    arrow(s, 175, 722, 175, 1004, MUTED, 1.6)
    s.text(186, 870, "IF-2 / IF-3", size=8.5, fill=BLUE, bold=True)

    # ======================= LEGEND (right margin) ========================
    lx = 1240
    s.text(lx, 120, "LEGEND", size=9, fill=MUTED, bold=True)
    for i, (col, lab) in enumerate([
            (SP, "Saksham Pathak — resolver workstream"),
            (GP, "Gayatri Patil — feed / store workstream"),
            (AK, "Abhishek Kumrawat — detection workstream"),
            (EXT, "external system")]):
        yy = 142 + i * 21
        s.rect(lx, yy - 9, 16, 10, fill="#FFFFFF", stroke=col, sw=1.5, rx=5)
        s.text(lx + 24, yy, lab, size=9, fill=INK)
    s.text(lx, 240, "IF-1, IF-2, IF-3, IF-4 and IF-6 are defined", size=9,
           fill=MUTED)
    s.text(lx, 254, "in the feed / dashboard SRS.", size=9, fill=MUTED)
    s.text(lx, 276, "IF-7 is defined in this SRS (Appendix B)", size=9, fill=MUTED)
    s.text(lx, 290, "and needs the detection owner's sign-off (L6).", size=9,
           fill=MUTED)

    footer(s, W, H,
           "Figure R-2 · Resolver component model · PLAN-W09-S · stage order 1→4 is normative and matches the system context diagram")

    return s.save(os.path.join(OUT, "component_diagram.svg"))


# ===========================================================================
# 3. QUERY SEQUENCE DIAGRAM
# ===========================================================================
def build_sequence():
    W = 1520
    s = Svg(W, 1200, bg="#FAFBFC")
    header(s, "Resolver Query Sequence", TITLES, W)

    lanes = [
        ("Client", 120, EXT),
        ("Resolver", 320, SP),
        ("Cache", 520, SP),
        ("Feed subsystem", 720, GP),
        ("Detectors", 920, AK),
        ("Upstream", 1120, EXT),
        ("Query log", 1340, GP),
    ]
    top = 118
    for name, x, col in lanes:
        s.rect(x - 92, top, 184, 34, fill=col, rx=8, opacity=0.14)
        s.rect(x - 92, top, 184, 34, stroke=col, sw=1.5, rx=8)
        s.text(x, top + 22, name, size=10, fill=INK, bold=True, anchor="middle")
        s.line(x, top + 34, x, 1050, stroke=BORDER, sw=1.2, dash="4 4")

    def req(x1, x2, y, label, colour=INK):
        """A request: rightward arrow, label left-aligned after the source."""
        arrow(s, x1, y, x2, y, colour, 1.6, head=6)
        s.text(x1 + 8, y - 7, label, size=8.8, fill=INK)

    def frag(x1, x2, y, h, label, colour=SP):
        """alt / opt fragment box with a left gutter reserved for guards."""
        s.rect(x1, y, x2 - x1, h, fill="#FFFFFF", stroke=colour, sw=1.3, rx=6,
               opacity=0.55)
        s.line(x1, y + 20, x2, y + 20, stroke=colour, sw=1.1)
        s.text(x1 + 9, y + 14, label, size=8.5, fill=colour, bold=True)

    def guarded(x1, x2, y, guard, text, colour=INK):
        """A guarded operand: guard in the left gutter, message label after it.

        The guard is placed above the arrow line so it never collides with the
        arrowhead that lands on the Resolver lifeline.
        """
        s.text(x1 + 9, y - 10, guard, size=8.5, fill=MUTED, bold=True)
        arrow(s, x2, y, x1, y, colour, 1.5, head=6)
        s.text(x1 + 82, y - 10, text, size=8.8, fill=INK)

    y = 186
    req(120, 320, y, "DNS query  (A / AAAA)  over UDP, DoH or DTLS")

    # ---- stage 1: cache ---------------------------------------------------
    y += 46
    req(320, 520, y, "lookup(qname, qtype, qclass, DO bit)")
    frag(320, 520, y + 18, 108, "alt")
    guarded(320, 520, y + 62, "[HIT]", "answer from cache", GREEN)
    s.line(320, y + 80, 520, y + 80, stroke=BORDER, sw=1.0, dash="3 3")
    guarded(320, 520, y + 100, "[MISS]", "continue to stage 2", MUTED)
    y += 156

    # ---- stage 2: feed ----------------------------------------------------
    req(320, 720, y, "IF-1  lookup(domain)")
    frag(320, 720, y + 18, 108, "alt")
    guarded(320, 720, y + 62, "[match]", "action=block, indicator_id", CORAL)
    s.line(320, y + 80, 720, y + 80, stroke=BORDER, sw=1.0, dash="3 3")
    guarded(320, 720, y + 100, "[no match]", "continue to stage 3", MUTED)
    y += 156

    # ---- stage 3: detectors ------------------------------------------------
    req(320, 920, y, "IF-7  predict(domain, per-client window)")
    frag(320, 920, y + 18, 108, "alt")
    guarded(320, 920, y + 62, "[score >= thr]", "action=block, model_name, score", CORAL)
    s.line(320, y + 80, 920, y + 80, stroke=BORDER, sw=1.0, dash="3 3")
    guarded(320, 920, y + 100, "[benign / timeout]", "fail-open, log the miss", MUTED)
    y += 156

    # ---- stage 4: upstream -------------------------------------------------
    req(320, 1120, y, "forward with 0x20, QNAME minimisation, EDNS(0)")
    frag(320, 1120, y + 18, 108, "alt")
    guarded(320, 1120, y + 62, "[answer]", "response, TTL=300", GREEN)
    s.line(320, y + 80, 1120, y + 80, stroke=BORDER, sw=1.0, dash="3 3")
    guarded(320, 1120, y + 100, "[failure]", "next upstream, then SERVFAIL", MUTED)
    y += 156

    # ---- normal tail ------------------------------------------------------
    req(320, 520, y, "store(answer, TTL)  —  positive or negative")
    y += 40
    req(320, 1340, y, "IF-2 / IF-3  —  one query_log row per decision")
    y += 40
    arrow(s, 320, y, 120, y, GREEN, 1.7, head=6)
    s.text(328, y - 7, "response to client  (RCODE + EDE)", size=8.8, fill=INK)
    y += 44

    # ---- block path --------------------------------------------------------
    s.rect(40, y, 1440, 74, fill="#FDE8E4", stroke=CORAL, sw=1.3, rx=8)
    s.text(56, y + 22, "BLOCK PATH (terminal)", size=9, fill=CORAL, bold=True)
    s.text(56, y + 40, "A match at stage 2 or 3 ends the pipeline immediately. The "
                       "resolver does NOT contact the upstream; it replies with the "
                       "configured block RCODE plus an RFC 8914 Extended DNS Error,",
           size=9, fill=INK)
    s.text(56, y + 56, "and still writes exactly one query_log row with "
                       "upstream_rcode = NULL. This is why the client-facing RCODE "
                       "must be a separate column from upstream_rcode (L5-A1).",
           size=9, fill=INK)
    y += 98

    # ---- reading note ------------------------------------------------------
    s.text(40, y, "READING THE DIAGRAM", size=9, fill=MUTED, bold=True)
    s.text(40, y + 18, "Solid arrow = a call.  Every path writes exactly one "
                       "query_log row (IF-2), including the paths that end in a "
                       "block or an error.", size=9, fill=MUTED)
    s.text(40, y + 34, "Stage order 1→4 is normative.  The block path never reaches "
                       "stage 4, which is why the log distinguishes upstream_rcode "
                       "(NULL) from the client-facing RCODE.", size=9, fill=MUTED)

    footer(s, W, 1180,
           "Figure R-3 · Resolver query sequence · PLAN-W09-S · IF-1/IF-2/IF-3 from the feed / dashboard SRS · IF-7 defined in this SRS")

    return s.save(os.path.join(OUT, "query_sequence.svg"))


def main():
    os.makedirs(OUT, exist_ok=True)
    print("wrote", build_use_case())
    print("wrote", build_component())
    print("wrote", build_sequence())


if __name__ == "__main__":
    main()
