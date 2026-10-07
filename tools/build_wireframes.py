#!/usr/bin/env python3
"""
Build the Monitoring Dashboard wireframes (W-01 .. W-06) for the
DNS Filtering Service major project.

Task:  DNSF-2 / PLAN-W09-G — "Complete feed/dashboard SRS and assemble
       Presentation II" (deliverable: dashboard wireframes).
Owner: Gayatri Patil — Threat Intelligence & Dashboard Lead.

Output: docs/design/wireframes/W0x_*.svg  and  .png

IMPORTANT: every number and domain shown in these wireframes is ILLUSTRATIVE
FIXTURE DATA used to size and lay out the user interface. It is not a measured
result and must never be quoted as one. All example domains use the reserved
TLDs .example / .test / .invalid (RFC 2606, RFC 6761) so that nothing shown can
resolve to, or implicate, a real host. Example source IPs are RFC 1918 private
addresses.

Usage:  python3 tools/build_wireframes.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from svgkit import (  # noqa: E402
    Svg, text_width, BG, CARD, BORDER, RULE, INK, MUTED, FAINT,
    CORAL, GREEN, TEAL, YELLOW, BLUE, PURPLE, ZEBRA, MONO,
)

W, H = 1400, 900
PAD = 24
CW = W - 2 * PAD          # content width = 1352
NAV = ["Overview", "Query Log", "Indicators", "Feeds", "Passive Analysis"]

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "..", "docs", "design", "wireframes")
OUT = os.path.normpath(OUT)


# ---------------------------------------------------------------------------
# shared page chrome
# ---------------------------------------------------------------------------
def chrome(s: Svg, active: str, title: str, subtitle: str):
    # top navigation bar
    s.rect(0, 0, W, 54, fill=CARD)
    s.line(0, 54, W, 54, BORDER, 1.0)
    s.rect(PAD, 17, 20, 20, fill=TEAL, rx=5)
    s.text(PAD + 6, 32, "D", size=12, fill="#FFFFFF", bold=True)
    s.text(PAD + 30, 32, "DNS Filtering Service", size=13, fill=INK, bold=True)

    x = 300
    for item in NAV:
        tw = text_width(item, 11.5)
        col = TEAL if item == active else MUTED
        s.text(x, 32, item, size=11.5, fill=col, bold=(item == active))
        if item == active:
            s.rect(x, 42, tw, 2.5, fill=TEAL)
        x += tw + 30

    s.text(W - PAD, 32, "analyst@sviit", size=11, fill=MUTED, anchor="end")
    s.circle(W - PAD - 92, 27, 10, fill=RULE, stroke=BORDER)

    # page header
    s.text(PAD, 88, title, size=20, fill=INK, bold=True)
    s.text(PAD, 108, subtitle, size=11, fill=MUTED)


def footer(s: Svg, code: str, name: str):
    s.line(PAD, 848, W - PAD, 848, RULE, 1.0)
    s.text(PAD, 868, f"Wireframe {code} — {name}", size=9.5, fill=FAINT, bold=True)
    s.text(W - PAD, 868,
           "DNS Filtering Service · PLAN-W09-G (DNSF-2) · illustrative fixture "
           "data, not measured results",
           size=9.5, fill=FAINT, anchor="end")


def panel_head(s: Svg, x, y, w, title, sub=None, action=None, action_col=TEAL):
    s.text(x + 16, y + 26, title, size=13, fill=INK, bold=True)
    if sub:
        s.text(x + 16, y + 43, sub, size=10, fill=MUTED)
    if action:
        aw = text_width(action, 10.5) + 22
        s.rect(x + w - 16 - aw, y + 14, aw, 24, stroke=action_col, rx=5)
        s.text(x + w - 16 - aw / 2, y + 30, action, size=10.5, fill=action_col,
               bold=True, anchor="middle")


# ---------------------------------------------------------------------------
# W-01  Overview
# ---------------------------------------------------------------------------
def w01_overview():
    s = Svg(W, H)
    chrome(s, "Overview", "Overview",
           "Live posture of the resolver — traffic, blocks, indicators and feed health.")

    s.dropdown(W - PAD - 160, 84, 160, 30, "", "Last 24 hours")

    # ---- KPI strip
    kpis = [
        ("TOTAL QUERIES",    "128,430", "last 24 h",            INK),
        ("BLOCKED",          "3,412",   "2.66% of all queries", CORAL),
        ("UNIQUE SOURCE IPs", "214",    "18 with >1 block",     INK),
        ("ACTIVE INDICATORS", "1,284,771", "7,902 expired today", INK),
        ("FEED HEALTH",      "6 / 7",   "1 feed degraded",      YELLOW),
    ]
    kw = (CW - 4 * 16) / 5
    for i, (label, value, sub, col) in enumerate(kpis):
        x = PAD + i * (kw + 16)
        s.card(x, 134, kw, 92)
        s.text(x + 16, 158, label, size=9, fill=MUTED, bold=True)
        s.text(x + 16, 186, value, size=24, fill=col, bold=True)
        s.text(x + 16, 206, sub, size=9.5, fill=FAINT)

    # ---- traffic chart
    cx, cy, cw, ch = PAD, 246, 880, 250
    s.card(cx, cy, cw, ch)
    panel_head(s, cx, cy, cw, "Queries and blocks over time",
               "Hourly buckets · total queries (area) vs blocked (line)")

    px, py = cx + 20, cy + 62
    pw, ph = cw - 56, ch - 96
    for i in range(5):
        gy = py + ph * i / 4
        s.line(px, gy, px + pw, gy, RULE, 1.0)
        s.text(px - 6, gy + 3.5, f"{(8 - 2 * i)}k", size=8.5, fill=FAINT, anchor="end")

    tot = [3.1, 2.2, 1.6, 1.4, 1.9, 3.6, 5.4, 6.8, 7.4, 7.1, 6.6, 6.9,
           7.3, 7.0, 6.4, 5.8, 5.1, 4.4, 4.9, 5.3, 4.6, 3.9, 3.4, 3.0]
    blk = [0.10, 0.07, 0.05, 0.04, 0.06, 0.11, 0.18, 0.24, 0.31, 0.22, 0.19, 0.21,
           0.26, 0.23, 0.20, 0.17, 0.15, 0.13, 0.28, 0.34, 0.21, 0.14, 0.11, 0.09]

    def pt(i, v, scale=8.0):
        return (px + pw * i / (len(tot) - 1), py + ph * (1 - min(v, scale) / scale))

    area = [pt(i, v) for i, v in enumerate(tot)]
    s.poly(area + [(px + pw, py + ph), (px, py + ph)], fill=TEAL, opacity=0.14, closed=True)
    s.poly(area, stroke=TEAL, sw=2.0)
    s.poly([pt(i, v * 10) for i, v in enumerate(blk)], stroke=CORAL, sw=2.0)

    for i in range(0, 24, 4):
        s.text(pt(i, 0)[0], py + ph + 16, f"{i:02d}:00", size=8.5,
               fill=FAINT, anchor="middle")

    lx = cx + cw - 230
    s.rect(lx, cy + 20, 10, 10, fill=TEAL, opacity=0.5)
    s.text(lx + 16, cy + 29, "Total queries", size=9.5, fill=MUTED)
    s.rect(lx + 108, cy + 20, 10, 10, fill=CORAL)
    s.text(lx + 124, cy + 29, "Blocked (x10)", size=9.5, fill=MUTED)

    # ---- blocks by reason
    rx_, ry_, rw, rh = PAD + cw + 16, 246, CW - cw - 16, 250
    s.card(rx_, ry_, rw, rh)
    panel_head(s, rx_, ry_, rw, "Blocks by reason", "Which layer made the decision")

    reasons = [
        ("Threat-intel feed / blocklist", 2140, CORAL),
        ("DGA classifier", 812, BLUE),
        ("Tunnelling detector", 287, PURPLE),
        ("Local policy category", 173, YELLOW),
    ]
    by = ry_ + 70
    mx = max(v for _, v, _ in reasons)
    for label, val, col in reasons:
        s.text(rx_ + 16, by, label, size=10.5, fill=INK)
        s.text(rx_ + rw - 16, by, f"{val:,}", size=10.5, fill=col, bold=True, anchor="end")
        s.rect(rx_ + 16, by + 8, rw - 32, 8, fill=RULE, rx=4)
        s.rect(rx_ + 16, by + 8, (rw - 32) * val / mx, 8, fill=col, rx=4)
        by += 36
    s.line(rx_ + 16, by - 2, rx_ + rw - 16, by - 2, RULE, 1.0)
    s.text(rx_ + 16, by + 18, "Allowlist overrides (allowed)", size=10.5, fill=MUTED)
    s.text(rx_ + rw - 16, by + 18, "46", size=10.5, fill=GREEN, bold=True, anchor="end")

    # ---- top blocked domains
    tw_ = 664
    s.card(PAD, 516, tw_, 310)
    panel_head(s, PAD, 516, tw_, "Top blocked domains", "Last 24 hours", action="View all")
    cols = [("DOMAIN", 280, "start"), ("CATEGORY", 170, "start"),
            ("HITS", 80, "end"), ("DETECTED BY", 134, "start")]
    rows = [
        ["§7f3kqmzx1p.example", ("DGA", BLUE, True), "412", "dga-classifier"],
        ["§login-secure-update.example", ("Phishing", CORAL, True), "388", "phishing-feed"],
        ["§cdn-node-47.test", ("Tunnelling", PURPLE, True), "287", "tunnel-detector"],
        ["§ads-tracker-9.example", ("Policy", YELLOW, True), "173", "local-policy"],
        ["§mx-relay-backup.example", ("C2", CORAL, True), "140", "taxii-collection"],
        ["§a8d2f91c4b.test", ("DGA", BLUE, True), "121", "dga-classifier"],
        ["§p0rtal-signin.invalid", ("Phishing", CORAL, True), "98", "phishing-feed"],
    ]
    s.table(PAD + 1, 572, tw_ - 2, cols, rows, row_h=33, head_h=30)

    # ---- top source IPs
    sx = PAD + tw_ + 24
    s.card(sx, 516, tw_, 310)
    panel_head(s, sx, 516, tw_, "Top source IPs by blocked queries",
               "Click a row to attribute activity to a host", action="View all")
    cols2 = [("SOURCE IP", 130, "start"), ("HOSTNAME", 170, "start"),
             ("QUERIES", 95, "end"), ("BLOCKED", 95, "end"), ("RISK", 172, "start")]
    rows2 = [
        ["§10.20.4.37", "lab-win10-04", "8,942", ("412", CORAL, True), ("High", CORAL, True)],
        ["§10.20.4.112", "lab-win10-11", "6,310", ("288", CORAL, True), ("High", CORAL, True)],
        ["§192.168.30.8", "iot-cam-08", "4,772", ("190", CORAL, True), ("Medium", YELLOW, True)],
        ["§10.20.5.61", "dev-ubuntu-02", "3,998", ("97", CORAL, True), ("Medium", YELLOW, True)],
        ["§192.168.30.21", "printer-hall-1", "2,145", ("23", MUTED, False), ("Low", GREEN, True)],
        ["§10.20.4.9", "lab-win10-02", "1,870", ("14", MUTED, False), ("Low", GREEN, True)],
        ["§10.20.6.44", "unregistered", "1,204", ("9", MUTED, False), ("Low", GREEN, True)],
    ]
    s.table(sx + 1, 572, tw_ - 2, cols2, rows2, row_h=33, head_h=30)

    footer(s, "W-01", "Overview / landing page")
    return s.save(os.path.join(OUT, "W01_overview.svg"))


# ---------------------------------------------------------------------------
# W-02  Query log
# ---------------------------------------------------------------------------
def w02_query_log():
    s = Svg(W, H)
    chrome(s, "Query Log", "Query Log",
           "Every resolver decision, with the source IP that asked and the reason it was blocked.")

    # filter bar
    s.card(PAD, 134, CW, 94)
    s.text(PAD + 16, 156, "FILTERS", size=9, fill=MUTED, bold=True)
    fy = 174
    s.dropdown(PAD + 16, fy, 150, 32, "", "Last 24 hours")
    s.dropdown(PAD + 178, fy, 120, 32, "", "Action: All")
    s.dropdown(PAD + 310, fy, 180, 32, "", "Reason: All")
    s.field(PAD + 502, fy, 150, 32, "", placeholder="Source IP")
    s.field(PAD + 664, fy, 240, 32, "", placeholder="Domain contains…")
    s.button(PAD + 916, fy, 78, 32, "Apply")
    s.button(PAD + 1002, fy, 78, 32, "Reset", fill=MUTED, outline=True)
    s.button(PAD + CW - 118, fy, 102, 32, "Export CSV", fill=TEAL, outline=True)

    # results
    s.card(PAD, 244, CW, 582)
    panel_head(s, PAD, 244, CW,
               "3,412 blocked of 128,430 queries",
               "Matching the current filter · newest first · auto-refresh every 10 s")

    cols = [("TIMESTAMP", 155, "start"), ("SOURCE IP", 120, "start"),
            ("DOMAIN", 340, "start"), ("QTYPE", 60, "start"),
            ("TRANSPORT", 95, "start"), ("ACTION", 92, "start"),
            ("REASON", 230, "start"), ("SCORE", 70, "end"), ("MS", 60, "end")]
    B = ("BLOCKED", CORAL, True)
    A = ("ALLOWED", GREEN, True)
    rows = [
        ["§14:22:41.117", "§10.20.4.37", "§7f3kqmzx1p.example", "A", "UDP", B,
         "DGA classifier", ("0.98", BLUE, True), "4"],
        ["§14:22:40.902", "§10.20.4.112", "§login-secure-update.example", "A", "DoH", B,
         "Feed · phishing-feed", "—", "2"],
        ["§14:22:40.771", "§192.168.30.8", "§api.vendor-telemetry.example", "A", "UDP", A,
         "Cache hit", "—", "0"],
        ["§14:22:39.640", "§10.20.4.37", "§cdn-node-47.test", "TXT", "UDP", B,
         "Tunnelling detector", ("0.91", PURPLE, True), "6"],
        ["§14:22:39.511", "§10.20.5.61", "§docs.internal-wiki.example", "A", "DoT", A,
         "Allowlist", "—", "1"],
        ["§14:22:38.388", "§192.168.30.21", "§updates.printer-vendor.example", "A", "UDP", A,
         "Upstream resolved", "—", "27"],
        ["§14:22:37.204", "§10.20.4.112", "§a8d2f91c4b.test", "A", "UDP", B,
         "DGA classifier", ("0.95", BLUE, True), "4"],
        ["§14:22:36.980", "§10.20.6.44", "§ads-tracker-9.example", "A", "UDP", B,
         "Local policy · advertising", "—", "1"],
        ["§14:22:36.115", "§10.20.4.9", "§mail.partner-domain.example", "MX", "UDP", A,
         "Upstream resolved", "—", "31"],
        ["§14:22:35.702", "§10.20.4.37", "§mx-relay-backup.example", "A", "UDP", B,
         "Feed · taxii-collection", "—", "2"],
        ["§14:22:34.559", "§192.168.30.8", "§ntp.pool-provider.example", "A", "UDP", A,
         "Cache hit", "—", "0"],
        ["§14:22:33.871", "§10.20.5.61", "§p0rtal-signin.invalid", "A", "DoH", B,
         "Feed · phishing-feed", "—", "3"],
        ["§14:22:33.004", "§10.20.4.112", "§cdn-node-48.test", "TXT", "UDP", B,
         "Tunnelling detector", ("0.88", PURPLE, True), "6"],
        ["§14:22:32.330", "§10.20.4.9", "§telemetry.os-vendor.example", "AAAA", "UDP", A,
         "Upstream resolved", "—", "22"],
    ]
    s.table(PAD + 1, 300, CW - 2, cols, rows, row_h=33, head_h=30)

    # pagination
    s.line(PAD, 790, PAD + CW, 790, RULE, 1.0)
    s.text(PAD + 16, 812, "Showing 1–14 of 3,412 blocked events", size=10.5, fill=MUTED)
    bx = PAD + CW - 16
    for lbl in ["›", "3", "2", "1", "‹"]:
        bw = 28
        bx -= bw + 6
        fill = TEAL if lbl == "1" else None
        if fill:
            s.rect(bx, 798, bw, 26, fill=TEAL, rx=5)
            s.text(bx + bw / 2, 815, lbl, size=10.5, fill="#FFFFFF", bold=True, anchor="middle")
        else:
            s.rect(bx, 798, bw, 26, stroke=BORDER, rx=5)
            s.text(bx + bw / 2, 815, lbl, size=10.5, fill=MUTED, anchor="middle")

    footer(s, "W-02", "Query log with filters and export")
    return s.save(os.path.join(OUT, "W02_query_log.svg"))


# ---------------------------------------------------------------------------
# W-03  Source IP detail  (satisfies the brief's "source IP attribution")
# ---------------------------------------------------------------------------
def w03_source_ip():
    s = Svg(W, H)
    chrome(s, "Query Log", "Source IP · 10.20.4.37",
           "Every malicious domain this host asked for — the attribution view an "
           "incident responder needs.")

    s.text(PAD, 128, "Query Log  ›  Source IP  ›  10.20.4.37", size=10, fill=FAINT)

    # host header
    s.card(PAD, 140, CW, 104)
    s.text(PAD + 20, 176, "10.20.4.37", size=22, fill=INK, bold=True, family=MONO)
    s.text(PAD + 20, 198, "lab-win10-04  ·  first seen 2026-10-03 09:14  ·  "
                          "last seen 2026-10-06 14:22", size=10.5, fill=MUTED)
    s.chip(PAD + 20, 210, "HIGH RISK", CORAL, size=9.5)
    s.chip(PAD + 110, 210, "3 detection types", BLUE, size=9.5)
    s.button(PAD + CW - 318, 172, 140, 32, "Add to watchlist", fill=TEAL, outline=True)
    s.button(PAD + CW - 166, 172, 150, 32, "Export host report")

    stats = [("QUERIES (24 H)", "8,942", INK), ("BLOCKED", "412", CORAL),
             ("DISTINCT MALICIOUS DOMAINS", "37", CORAL),
             ("FIRST BLOCK", "09:41:06", INK), ("BLOCK RATE", "4.61%", CORAL)]
    sw = (CW - 4 * 16) / 5
    for i, (lab, val, col) in enumerate(stats):
        x = PAD + i * (sw + 16)
        s.card(x, 258, sw, 78)
        s.text(x + 16, 282, lab, size=8.5, fill=MUTED, bold=True)
        s.text(x + 16, 312, val, size=21, fill=col, bold=True)

    # activity strip
    s.card(PAD, 350, CW, 112)
    panel_head(s, PAD, 350, CW, "Block activity — last 24 hours",
               "Each mark is a blocked query; clusters usually mean beaconing")
    tx, ty, tw_ = PAD + 20, 418, CW - 40
    s.line(tx, ty, tx + tw_, ty, RULE, 1.5)
    marks = [0.02, 0.05, 0.06, 0.18, 0.19, 0.20, 0.205, 0.21, 0.33, 0.41, 0.42,
             0.43, 0.55, 0.56, 0.62, 0.70, 0.705, 0.71, 0.715, 0.72, 0.83, 0.91, 0.95]
    for m in marks:
        s.line(tx + tw_ * m, ty - 14, tx + tw_ * m, ty, CORAL, 2.0)
    for i in range(0, 25, 6):
        s.text(tx + tw_ * i / 24, ty + 16, f"{i:02d}:00", size=8.5,
               fill=FAINT, anchor="middle")

    # malicious domains table
    s.card(PAD, 476, CW, 350)
    panel_head(s, PAD, 476, CW, "Malicious domains queried by this host",
               "Shown as plain text — never hyperlinked, never resolved from the UI",
               action="Export CSV")
    cols = [("DOMAIN", 330, "start"), ("CATEGORY", 130, "start"),
            ("DETECTED BY", 190, "start"), ("INDICATOR SOURCE", 200, "start"),
            ("FIRST SEEN", 135, "start"), ("LAST SEEN", 135, "start"),
            ("COUNT", 80, "end"), ("ACTION", 100, "start")]
    B = ("BLOCKED", CORAL, True)
    rows = [
        ["§7f3kqmzx1p.example", ("DGA", BLUE, True), "dga-classifier 0.98",
         "model (no feed match)", "09:41:06", "14:22:41", "214", B],
        ["§a8d2f91c4b.test", ("DGA", BLUE, True), "dga-classifier 0.95",
         "model (no feed match)", "09:41:22", "14:19:03", "96", B],
        ["§cdn-node-47.test", ("Tunnelling", PURPLE, True), "tunnel-detector 0.91",
         "model (no feed match)", "10:02:55", "14:22:39", "63", B],
        ["§mx-relay-backup.example", ("C2", CORAL, True), "feed lookup",
         "taxii-collection", "11:17:40", "13:58:12", "24", B],
        ["§login-secure-update.example", ("Phishing", CORAL, True), "feed lookup",
         "phishing-feed", "12:03:19", "12:44:01", "9", B],
        ["§kq2m8vz0rt.example", ("DGA", BLUE, True), "dga-classifier 0.93",
         "model (no feed match)", "13:28:44", "14:01:55", "6", B],
    ]
    s.table(PAD + 1, 532, CW - 2, cols, rows, row_h=34, head_h=30)

    s.text(PAD + 16, 800,
           "Note: 37 distinct domains matched; 6 shown. Repeated short-interval "
           "lookups of model-flagged domains are the classic C2 beaconing signature.",
           size=10, fill=MUTED, italic=True)

    footer(s, "W-03", "Source-IP attribution / drill-down")
    return s.save(os.path.join(OUT, "W03_source_ip_detail.svg"))


# ---------------------------------------------------------------------------
# W-04  Indicator store + allowlist
# ---------------------------------------------------------------------------
def w04_indicators():
    s = Svg(W, H)
    chrome(s, "Indicators", "Indicator Store",
           "Everything the resolver currently knows is bad — and the allowlist that overrides it.")

    # tabs
    tabs = [("Indicators  1,284,771", True), ("Allowlist  248", False),
            ("Expired  7,902", False)]
    tx = PAD
    for label, active in tabs:
        tw_ = text_width(label, 11.5) + 28
        if active:
            s.rect(tx, 128, tw_, 32, fill=TEAL, opacity=0.12, rx=6)
            s.rect(tx, 128, tw_, 32, stroke=TEAL, rx=6)
        s.text(tx + tw_ / 2, 149, label, size=11.5, fill=TEAL if active else MUTED,
               bold=active, anchor="middle")
        tx += tw_ + 10

    # search row
    s.field(PAD, 176, 420, 34, "", placeholder="Search domain, e.g. *.example or exact FQDN")
    s.dropdown(PAD + 436, 176, 190, 34, "", "Source: All feeds")
    s.dropdown(PAD + 638, 176, 180, 34, "", "Threat type: All")
    s.dropdown(PAD + 830, 176, 170, 34, "", "Status: Active")
    s.button(PAD + CW - 210, 176, 96, 34, "Search")
    s.button(PAD + CW - 102, 176, 102, 34, "Export", fill=TEAL, outline=True)

    # table
    tbl_w = 880
    s.card(PAD, 228, tbl_w, 598)
    panel_head(s, PAD, 228, tbl_w, "Active indicators",
               "1,284,771 domains from 7 sources · click a row for provenance")
    cols = [("DOMAIN", 280, "start"), ("THREAT TYPE", 120, "start"),
            ("CONF.", 70, "end"), ("SOURCES", 85, "end"),
            ("FIRST SEEN", 110, "start"), ("VALID UNTIL", 110, "start"),
            ("STATUS", 103, "start")]
    ACT = ("Active", GREEN, True)
    rows = [
        ["§login-secure-update.example", ("Phishing", CORAL, True), "0.95", "3",
         "2026-10-02", "2026-10-09", ACT],
        ["§mx-relay-backup.example", ("C2", CORAL, True), "0.88", "2",
         "2026-09-28", "2026-10-12", ACT],
        ["§p0rtal-signin.invalid", ("Phishing", CORAL, True), "0.91", "1",
         "2026-10-05", "2026-10-12", ACT],
        ["§ads-tracker-9.example", ("Advertising", YELLOW, True), "0.70", "1",
         "2026-08-14", "—", ACT],
        ["§c2-fallback-3.example", ("C2", CORAL, True), "0.82", "2",
         "2026-09-30", "2026-10-14", ACT],
        ["§malware-drop-7.test", ("Malware", CORAL, True), "0.97", "4",
         "2026-09-21", "2026-10-21", ACT],
        ["§crypto-miner-pool.example", ("Cryptomining", PURPLE, True), "0.76", "1",
         "2026-09-11", "—", ACT],
        ["§fake-invoice-pay.invalid", ("Phishing", CORAL, True), "0.93", "2",
         "2026-10-04", "2026-10-11", ACT],
        ["§botnet-cnc-22.example", ("C2", CORAL, True), "0.89", "3",
         "2026-09-19", "2026-10-19", ACT],
        ["§suspicious-dl.test", ("Malware", CORAL, True), "0.65", "1",
         "2026-10-01", "2026-10-08",
         ("Low conf.", YELLOW, True)],
    ]
    s.table(PAD + 1, 284, tbl_w - 2, cols, rows, row_h=34, head_h=30)
    s.text(PAD + 16, 790, "Showing 1–10 of 1,284,771", size=10.5, fill=MUTED)

    # detail panel
    dx = PAD + tbl_w + 24
    dw = CW - tbl_w - 24
    s.card(dx, 228, dw, 598)
    panel_head(s, dx, 228, dw, "Indicator detail", "login-secure-update.example")

    y = 292
    s.text(dx + 16, y, "PROVENANCE", size=9, fill=MUTED, bold=True)
    y += 10
    prov = [("phishing-feed", "2026-10-02 06:00", GREEN),
            ("taxii-collection", "2026-10-02 06:15", GREEN),
            ("local-manual", "2026-10-03 11:02", GREEN)]
    for name, when, col in prov:
        s.rect(dx + 16, y, dw - 32, 44, fill=ZEBRA, stroke=BORDER, rx=6)
        s.circle(dx + 30, y + 22, 4, fill=col)
        s.text(dx + 42, y + 20, name, size=11, fill=INK, bold=True)
        s.text(dx + 42, y + 35, f"added {when}", size=9.5, fill=MUTED)
        y += 52

    y += 6
    s.text(dx + 16, y, "ATTRIBUTES", size=9, fill=MUTED, bold=True)
    y += 14
    attrs = [("Threat type", "phishing"), ("Confidence", "0.95 (max of sources)"),
             ("First seen", "2026-10-02 06:00"), ("Last confirmed", "2026-10-06 06:00"),
             ("Valid until", "2026-10-09 06:00  (feed TTL 7 d)"),
             ("Match mode", "exact + subdomains"), ("Times matched", "388")]
    for k, v in attrs:
        s.text(dx + 16, y + 12, k, size=10, fill=MUTED)
        s.text(dx + dw - 16, y + 12, v, size=10, fill=INK, bold=True, anchor="end")
        s.line(dx + 16, y + 20, dx + dw - 16, y + 20, RULE, 1.0)
        y += 28

    y += 8
    s.text(dx + 16, y, "STIX 2.1 SOURCE OBJECT", size=9, fill=MUTED, bold=True)
    s.rect(dx + 16, y + 8, dw - 32, 92, fill="#F7F9FB", stroke=BORDER, rx=6)
    stix = ['{ "type": "indicator",',
            '  "spec_version": "2.1",',
            '  "pattern_type": "stix",',
            '  "pattern": "[domain-name:value =',
            '     \'login-secure-update.example\']",',
            '  "valid_until": "2026-10-09T06:00:00Z" }']
    for i, ln in enumerate(stix):
        s.text(dx + 26, y + 26 + i * 13, ln, size=8.5, fill=MUTED, family=MONO)

    s.button(dx + 16, y + 118, (dw - 42) / 2, 32, "Move to allowlist",
             fill=GREEN, outline=True)
    s.button(dx + 26 + (dw - 42) / 2, y + 118, (dw - 42) / 2, 32, "Report false positive",
             fill=CORAL, outline=True)

    footer(s, "W-04", "Indicator store, provenance and allowlist")
    return s.save(os.path.join(OUT, "W04_indicators.svg"))


# ---------------------------------------------------------------------------
# W-05  Feed health
# ---------------------------------------------------------------------------
def w05_feeds():
    s = Svg(W, H)
    chrome(s, "Feeds", "Threat Intelligence Feeds",
           "Where the indicators come from, when they last refreshed, and what failed.")

    s.button(W - PAD - 150, 84, 150, 32, "Refresh all feeds")

    feeds = [
        ("public-domain-blocklist", "Domain list (HTTPS)", "2026-10-06 06:00",
         "4 min ago", "1,106,420", "Healthy", GREEN, "every 6 h"),
        ("taxii-collection", "STIX 2.1 / TAXII 2.1", "2026-10-06 06:15",
         "19 min ago", "112,884", "Healthy", GREEN, "every 1 h"),
        ("phishing-feed", "CSV over HTTPS", "2026-10-06 06:00",
         "4 min ago", "58,201", "Healthy", GREEN, "every 6 h"),
        ("malware-domains", "Hosts file", "2026-10-06 00:00",
         "6 h ago", "7,012", "Healthy", GREEN, "every 24 h"),
        ("c2-tracker", "STIX 2.1 / TAXII 2.1", "2026-10-05 18:15",
         "12 h ago", "198", "Degraded", YELLOW, "every 1 h"),
        ("local-manual", "Analyst entries", "2026-10-03 11:02",
         "3 d ago", "56", "Healthy", GREEN, "manual"),
    ]
    fw = (CW - 2 * 16) / 3
    for i, (name, kind, last, ago, count, status, col, every) in enumerate(feeds):
        x = PAD + (i % 3) * (fw + 16)
        y = 134 + (i // 3) * 152
        s.card(x, y, fw, 136)
        s.circle(x + 22, y + 26, 5, fill=col)
        s.text(x + 36, y + 30, name, size=12.5, fill=INK, bold=True)
        s.chip(x + fw - 16 - (text_width(status, 9.5) + 16), y + 17, status, col, size=9.5)
        s.text(x + 22, y + 52, kind, size=10, fill=MUTED)
        s.line(x + 16, y + 62, x + fw - 16, y + 62, RULE, 1.0)
        s.text(x + 22, y + 82, "Indicators", size=9.5, fill=MUTED)
        s.text(x + fw - 22, y + 82, count, size=11, fill=INK, bold=True, anchor="end")
        s.text(x + 22, y + 101, "Last sync", size=9.5, fill=MUTED)
        s.text(x + fw - 22, y + 101, f"{last}  ({ago})", size=10, fill=INK, anchor="end")
        s.text(x + 22, y + 120, "Schedule", size=9.5, fill=MUTED)
        s.text(x + fw - 22, y + 120, every, size=10, fill=INK, anchor="end")

    # degraded callout
    s.rect(PAD, 444, CW, 56, fill=YELLOW, opacity=0.12, rx=8)
    s.rect(PAD, 444, CW, 56, stroke=YELLOW, rx=8)
    s.circle(PAD + 28, 472, 9, stroke=YELLOW, sw=2)
    s.text(PAD + 28, 476, "!", size=12, fill=YELLOW, bold=True, anchor="middle")
    s.text(PAD + 50, 468, "c2-tracker is degraded — last 4 polls failed "
                          "(HTTP 503 from TAXII server).", size=11.5, fill=INK, bold=True)
    s.text(PAD + 50, 486, "The last good snapshot (198 indicators, 2026-10-05 18:15) is "
                          "still being served. Lookups are unaffected.", size=10, fill=MUTED)
    s.button(PAD + CW - 140, 458, 124, 28, "Retry now", fill=YELLOW, outline=True)

    # sync history
    s.card(PAD, 518, CW, 308)
    panel_head(s, PAD, 518, CW, "Feed synchronisation history",
               "Audit trail of every refresh attempt", action="Export log")
    cols = [("RUN", 70, "start"), ("FEED", 220, "start"), ("STARTED", 150, "start"),
            ("DURATION", 95, "end"), ("ADDED", 85, "end"), ("UPDATED", 90, "end"),
            ("EXPIRED", 90, "end"), ("STATUS", 110, "start"), ("DETAIL", 380, "start")]
    OK = ("Success", GREEN, True)
    FAIL = ("Failed", CORAL, True)
    rows = [
        ["§#2418", "public-domain-blocklist", "06:00:02", "41 s", "1,204", "88,410",
         "3,902", OK, "304 Not Modified on 2 of 3 shards"],
        ["§#2417", "phishing-feed", "06:00:01", "6 s", "312", "4,118", "801", OK, "—"],
        ["§#2416", "taxii-collection", "06:15:00", "12 s", "96", "1,044", "210", OK,
         "added_after=2026-10-06T05:15Z · 3 pages"],
        ["§#2415", "c2-tracker", "06:15:00", "30 s", "0", "0", "0", FAIL,
         "HTTP 503 after 3 retries — last good snapshot retained"],
        ["§#2414", "c2-tracker", "05:15:00", "30 s", "0", "0", "0", FAIL,
         "HTTP 503 after 3 retries — last good snapshot retained"],
        ["§#2413", "malware-domains", "00:00:03", "3 s", "18", "6,994", "122", OK, "—"],
        ["§#2412", "taxii-collection", "05:15:00", "11 s", "74", "988", "187", OK,
         "added_after=2026-10-06T04:15Z · 2 pages"],
    ]
    s.table(PAD + 1, 574, CW - 2, cols, rows, row_h=33, head_h=30)

    footer(s, "W-05", "Feed health and synchronisation audit")
    return s.save(os.path.join(OUT, "W05_feeds_health.svg"))


# ---------------------------------------------------------------------------
# W-06  Passive analysis
# ---------------------------------------------------------------------------
def w06_passive():
    s = Svg(W, H)
    chrome(s, "Passive Analysis", "Passive Analysis",
           "Offline detection over captured traffic — PCAP files and Zeek dns.log TSV exports.")

    # upload panel
    s.card(PAD, 134, 430, 230)
    panel_head(s, PAD, 134, 430, "New analysis run", "Upload a capture to analyse offline")
    s.rect(PAD + 16, 190, 398, 96, fill="#F7F9FB", stroke=BORDER, rx=8, dash="6 4")
    s.text(PAD + 215, 228, "Drop a .pcap / .pcapng / Zeek dns.log here",
           size=11, fill=MUTED, anchor="middle")
    s.text(PAD + 215, 248, "or click to browse  ·  max 2 GB", size=10, fill=FAINT, anchor="middle")
    s.dropdown(PAD + 16, 306, 190, 32, "", "Detectors: All")
    s.button(PAD + 218, 306, 90, 32, "Analyse")
    s.text(PAD + 16, 352, "Files are parsed offline. No domain in a capture is ever resolved.",
           size=9.5, fill=FAINT, italic=True)

    # runs list
    rx_ = PAD + 430 + 24
    rw = CW - 430 - 24
    s.card(rx_, 134, rw, 230)
    panel_head(s, rx_, 134, rw, "Recent runs", "Select a run to view its findings")
    cols = [("RUN", 70, "start"), ("FILE", 260, "start"), ("KIND", 90, "start"),
            ("RECORDS", 100, "end"), ("FLAGGED", 95, "end"),
            ("STARTED", 150, "start"), ("STATUS", 120, "start")]
    rows = [
        ["§#061", "lab-capture-2026-10-05.pcapng", "PCAP", "412,880", ("1,204", CORAL, True),
         "2026-10-05 19:40", ("Complete", GREEN, True)],
        ["§#060", "zeek-dns-2026-10-04.log", "Zeek TSV", "988,112", ("3,866", CORAL, True),
         "2026-10-04 22:05", ("Complete", GREEN, True)],
        ["§#059", "guest-vlan-2026-10-03.pcap", "PCAP", "77,401", ("96", CORAL, True),
         "2026-10-03 11:18", ("Complete", GREEN, True)],
        ["§#058", "lab-capture-2026-10-02.pcapng", "PCAP", "355,219", "—",
         "2026-10-02 20:55", ("Failed — truncated", CORAL, True)],
    ]
    s.table(rx_ + 1, 190, rw - 2, cols, rows, row_h=33, head_h=30)

    # findings
    s.card(PAD, 384, CW, 442)
    panel_head(s, PAD, 384, CW,
               "Findings — run #061 · lab-capture-2026-10-05.pcapng",
               "412,880 DNS records parsed · 1,204 flagged · same detectors as the live path",
               action="Export findings")

    sums = [("RECORDS PARSED", "412,880", INK), ("FLAGGED", "1,204", CORAL),
            ("DISTINCT DOMAINS", "211", INK), ("DISTINCT HOSTS", "14", INK),
            ("FEED MATCHES", "640", CORAL), ("MODEL-ONLY", "564", BLUE)]
    sw = (CW - 32 - 5 * 14) / 6
    for i, (lab, val, col) in enumerate(sums):
        x = PAD + 16 + i * (sw + 14)
        s.rect(x, 440, sw, 66, fill=ZEBRA, stroke=BORDER, rx=6)
        s.text(x + 14, 462, lab, size=8.5, fill=MUTED, bold=True)
        s.text(x + 14, 490, val, size=18, fill=col, bold=True)

    cols2 = [("DOMAIN", 330, "start"), ("DETECTION", 190, "start"),
             ("SCORE", 80, "end"), ("SOURCE HOSTS", 150, "start"),
             ("QUERIES", 90, "end"), ("FIRST SEEN", 150, "start"),
             ("LAST SEEN", 150, "start"), ("WOULD BLOCK", 212, "start")]
    YES = ("Yes — feed match", CORAL, True)
    YESM = ("Yes — model", BLUE, True)
    rows2 = [
        ["§cdn-node-47.test", ("Tunnelling detector", PURPLE, True), "0.94",
         "10.20.4.37 +2", "488", "2026-10-05 09:12", "2026-10-05 18:51", YESM],
        ["§7f3kqmzx1p.example", ("DGA classifier", BLUE, True), "0.98",
         "10.20.4.37", "214", "2026-10-05 09:41", "2026-10-05 18:22", YESM],
        ["§mx-relay-backup.example", ("Feed · taxii-collection", CORAL, True), "—",
         "10.20.4.37 +1", "188", "2026-10-05 11:17", "2026-10-05 17:58", YES],
        ["§login-secure-update.example", ("Feed · phishing-feed", CORAL, True), "—",
         "10.20.4.112", "142", "2026-10-05 12:03", "2026-10-05 16:44", YES],
        ["§a8d2f91c4b.test", ("DGA classifier", BLUE, True), "0.95",
         "10.20.4.112", "96", "2026-10-05 13:28", "2026-10-05 18:01", YESM],
        ["§crypto-miner-pool.example", ("Feed · public-blocklist", CORAL, True), "—",
         "192.168.30.8", "76", "2026-10-05 14:02", "2026-10-05 15:30", YES],
    ]
    s.table(PAD + 1, 524, CW - 2, cols2, rows2, row_h=34, head_h=30)

    s.text(PAD + 16, 800,
           "Passive mode reuses the identical feed lookup and model interfaces as the "
           "live resolver, so a finding here is exactly what the live path would have decided.",
           size=10, fill=MUTED, italic=True)

    footer(s, "W-06", "Passive PCAP / Zeek analysis")
    return s.save(os.path.join(OUT, "W06_passive_analysis.svg"))


# ---------------------------------------------------------------------------
def main():
    os.makedirs(OUT, exist_ok=True)
    builders = [w01_overview, w02_query_log, w03_source_ip,
                w04_indicators, w05_feeds, w06_passive]
    for fn in builders:
        path = fn()
        png = path[:-4] + ".png"
        print(f"  {os.path.basename(path):34} + {os.path.basename(png)}")
    print(f"\n{len(builders)} wireframes written to {OUT}")


if __name__ == "__main__":
    main()
