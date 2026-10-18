#!/usr/bin/env python3
"""
Presentation II — DNS Filtering Service
Official content: "SRS, Conceptual Design, Progress of Paper-I"
(SVVV/SVIIT academic schedule, row 5 — window 21-28 September 2026).

Task:  PLAN-W09-G, deliverable (d).  Owner: Gayatri Patil, Group G-15.

EIGHT SLIDES, by instruction:
  1  Title
  2  SRS - Threat Intelligence Feed subsystem      (FEED-01 ... FEED-14)
  3  SRS - Monitoring Dashboard                    (DASH-01 ... DASH-12)
  4  SRS - Non-functional targets                  (NFR-01 ... NFR-10)
  5  Conceptual Design - architecture and data model
  6  Conceptual Design - dashboard wireframes
  7  Progress of Paper I
  8  Thank You

CAVEATS LIVE IN THE SPEAKER NOTES, by instruction. The slides carry no
visible limitation banners. Every honesty statement required by the task
Definition of Done is still spoken on the relevant slide, and all ten
limitations remain recorded in SRS section 9. The only caveat text that
remains on screen is the footer baked into the wireframe PNGs themselves,
which is part of the design artifact rather than a slide element.

FORMAT IS FIXED. Palette, header/footer geometry, card styling, fade timing
and push transitions all come from tools/deckkit.py, a verbatim lift from the
approved synopsis generator. Do not restyle without approval.

Two source inconsistencies are PRESERVED DELIBERATELY because they exist in
the approved deck and nobody has authorised unifying them:
  * title slide department = "Artificial Intelligence and Data Science",
    Thank You slide guide department = "Computer Science & Engineering";
  * title slide name = "Patil Gayatri Purushottam", Thank You = "Gayatri Patil".

Usage:  python3 tools/build_presentation2.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pptx.enum.shapes import MSO_SHAPE          # noqa: E402
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN  # noqa: E402
from pptx.util import Inches, Pt                 # noqa: E402

import deckkit as dk                             # noqa: E402
from deckkit import (                            # noqa: E402
    BLUE, BLUE_T, CORAL, CORAL_T, CREAM, GREEN, GREEN_T, ICE, INK, MUTED,
    PURPLE, TEAL, TEAL_T, WHITE, YELLOW, YELLOW_T,
    bg, card, footer, header, notes, picture, rect, shape, text,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "docs", "presentations")
WF = os.path.join(ROOT, "docs", "design", "wireframes")
DD = os.path.join(ROOT, "docs", "design")

prs = dk.new_deck("DNS Filtering Service  ·  Presentation II  ·  "
                  "SRS, Conceptual Design, Paper I")
BLANK = dk.blank(prs)
SW, SH = dk.SW, dk.SH

X = Inches(0.6)
CW = Inches(12.1)


def new(bgcolor=CREAM):
    s = prs.slides.add_slide(BLANK)
    bg(s, bgcolor)
    return s


def req_grid(s, items, x, y, total_w, row_h, cols=2, gap=Inches(0.07),
             title_sz=12.5, desc_sz=9.5, chip_w=Inches(1.02)):
    """Requirement cards in a grid: colour chip with the ID, title, one-liner."""
    colw = int((total_w - gap * (cols - 1)) / cols)
    rows = (len(items) + cols - 1) // cols
    for i, (rid, title, desc, accent) in enumerate(items):
        c, r = i // rows, i % rows          # fill column by column
        cx = x + c * (colw + gap)
        cy = y + r * (row_h + gap)
        card(s, cx, cy, colw, row_h, WHITE)
        rect(s, cx, cy, Inches(0.085), row_h, accent)
        card(s, cx + Inches(0.22), cy + Inches(0.125), chip_w, Inches(0.28),
             accent, radius=0.35)
        text(s, cx + Inches(0.22), cy + Inches(0.145), chip_w, Inches(0.26),
             [(rid, 9.5, WHITE, True, False)], align=PP_ALIGN.CENTER)
        text(s, cx + Inches(1.38), cy + Inches(0.1), colw - Inches(1.6),
             Inches(0.28), [(title, title_sz, INK, True, False)])
        text(s, cx + Inches(1.38), cy + Inches(0.38), colw - Inches(1.6),
             row_h - Inches(0.46), [(desc, desc_sz, MUTED, False, False)],
             line_spacing=1.03)


# =====================================================================
# SLIDE 1 — TITLE
# =====================================================================
s = new(CREAM)
shape(s, MSO_SHAPE.RECTANGLE, 0, 0, SW, Inches(2.6), CORAL)
shape(s, MSO_SHAPE.RECTANGLE, 0, Inches(2.6), SW, Inches(0.14), YELLOW)
shape(s, MSO_SHAPE.OVAL, Inches(10.6), Inches(-1.1), Inches(4.2), Inches(4.2), TEAL_T)
shape(s, MSO_SHAPE.OVAL, Inches(11.7), Inches(0.2), Inches(2.6), Inches(2.6), TEAL_T)

text(s, Inches(0.6), Inches(0.28), Inches(12.1), Inches(0.4),
     [("SHRI VAISHNAV VIDYAPEETH VISHWAVIDYALAYA, INDORE", 16, WHITE, True, False)])
text(s, Inches(0.6), Inches(0.66), Inches(12.1), Inches(0.35),
     [("Shri Vaishnav Institute of Information Technology", 13.5, WHITE, False, False)])
text(s, Inches(0.6), Inches(0.98), Inches(12.1), Inches(0.35),
     [("Department of Artificial Intelligence and Data Science", 13, WHITE, False, False)])
text(s, Inches(0.6), Inches(1.62), Inches(12.1), Inches(0.5),
     [("MAJOR PROJECT PRESENTATION II", 18, YELLOW, True, False)])
text(s, Inches(0.6), Inches(2.1), Inches(12.1), Inches(0.4),
     [("Presentation 2.0  ·  SRS  ·  Conceptual Design  ·  Progress of Paper I",
       12, dk.RGBColor(0xFF, 0xE3, 0xC2), False, True)])

text(s, Inches(0.6), Inches(3.15), Inches(12.1), Inches(1.7),
     [("Domain Name Server (DNS) Filtering Service", 40, INK, True, False),
      ("using Threat Intelligence Feeds and AI/ML Techniques", 30, TEAL, True, False)],
     line_spacing=1.05)

card(s, Inches(0.6), Inches(5.15), Inches(5.9), Inches(1.7), WHITE, line=None)
rect(s, Inches(0.6), Inches(5.15), Inches(0.12), Inches(1.7), CORAL)
text(s, Inches(0.95), Inches(5.35), Inches(5.4), Inches(1.4),
     [[("Project Guide", 12, MUTED, True, False)],
      [("Mr. Amit Dangi", 18, INK, True, False)],
      [("Department of Artificial Intelligence and Data Science", 12, MUTED, False, False)]],
     space_after=4)

card(s, Inches(6.75), Inches(5.15), Inches(6.0), Inches(1.7), WHITE, line=None)
rect(s, Inches(6.75), Inches(5.15), Inches(0.12), Inches(1.7), TEAL)
text(s, Inches(7.1), Inches(5.3), Inches(5.5), Inches(1.4),
     [[("Presented By", 12, MUTED, True, False)],
      [("Abhishek Kumrawat  (23100BTCSAII14259)", 12.5, INK, False, False)],
      [("Patil Gayatri Purushottam  (23100BTCSAII14302)", 12.5, INK, False, False)],
      [("Saksham Pathak  (23100BTCSAII14315)", 12.5, INK, False, False)]],
     space_after=2)

notes(s, "Good morning respected judges and professors. This is our second major project "
         "presentation. The first one covered the synopsis - what we intend to build and "
         "why. This one covers the three things the schedule asks for at this stage: the "
         "Software Requirements Specification, the conceptual design, and the progress of "
         "Paper One. "
         "I am Gayatri Patil and I own the threat intelligence feed subsystem and the "
         "monitoring dashboard, so everything you will see today comes from those two "
         "components. "
         "One thing I want to establish before I start, so that nothing I show is "
         "misread. This is a design presentation. None of these subsystems has been "
         "implemented, populated, measured or tested yet. Every performance number you "
         "will see is a target we are designing towards, not a result we have obtained, "
         "and every figure on the dashboard screens is invented data used to size the "
         "layout. All of that is recorded formally in section nine of the SRS, which "
         "lists ten limitations.")

# =====================================================================
# SLIDE 2 — SRS: FEED SUBSYSTEM
# =====================================================================
FEED = [
    ("FEED-01", "Multi-source registry", "Named sources, kinds, schedules, licence notes", TEAL),
    ("FEED-02", "Format parsers", "Domain lists, hosts files, CSV, STIX 2.1 bundles", TEAL),
    ("FEED-03", "Domain normalisation", "Lowercase, punycode, validate, store reversed", TEAL),
    ("FEED-04", "Dedup with provenance", "One indicator, one row per asserting source", CORAL),
    ("FEED-05", "Indicator metadata", "Threat type, confidence, dates, validity window", CORAL),
    ("FEED-06", "Expiry, not deletion", "Expired indicators deactivated, never deleted", CORAL),
    ("FEED-07", "Allowlist precedence", "Checked before every blocklist and model", GREEN),
    ("FEED-08", "Scheduled refresh", "Per-source interval, ETag / If-Modified-Since", TEAL),
    ("FEED-09", "STIX 2.1 / TAXII 2.1 client", "Discovery, collections, added_after, paging", TEAL),
    ("FEED-10", "Resilient failure handling", "Backoff; last good snapshot keeps serving", CORAL),
    ("FEED-11", "Lookup interface", "In-process call returning decision and reason", CORAL),
    ("FEED-12", "Synchronisation audit trail", "Every run: status, counts, HTTP, error text", BLUE),
    ("FEED-13", "Source permission record", "Licence cleared before a source is enabled", GREEN),
    ("FEED-14", "Manual indicator entry", "Analyst adds or withdraws, with a reason", GREEN),
]
s = new(ICE)
header(s, "02", "Software requirements specification",
       "Threat Intelligence Feed Subsystem", TEAL, TEAL_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("Fourteen functional requirements. Each one carries an acceptance criterion "
       "and a verification method in the SRS.", 12.5, MUTED, False, True)])
req_grid(s, FEED, X, Inches(1.84), CW, Inches(0.70), cols=2, gap=Inches(0.06))
footer(s, TEAL)
notes(s, "Fourteen requirements for the feed subsystem. I will not read them all; let me "
         "pull out the four that carry the most weight. "
         "FEED-three, normalisation, sounds trivial and is not. The same malicious domain "
         "arrives from different feeds as upper case, with a trailing dot, as a full URL, "
         "or with a wildcard in front. If we do not reduce all of those to one canonical "
         "form, deduplication silently fails and we store the same threat four times. "
         "FEED-four is why we keep provenance. One row per domain so the store stays "
         "small, but a separate row per source that asserted it, so an analyst can always "
         "answer which feed said this was bad, and so withdrawing one feed does not lose "
         "an indicator the others still assert. "
         "FEED-seven is the safety valve. The allowlist is checked before any blocklist "
         "and before any model, so if our machine learning wrongly flags the college "
         "website, the allowlist overrides it and the decision is logged as such. "
         "FEED-ten is the one I would defend hardest. If a feed goes down, DNS must keep "
         "working. On persistent failure we keep serving the last good snapshot and mark "
         "the source degraded. A failed refresh must never empty or half-write the store. "
         "I should be clear that none of this is implemented yet. This is the "
         "specification; building it starts with the next task, PLAN-W-ten-G. Two things "
         "also still block us: FEED-thirteen means we cannot enable any feed until its "
         "licence has been read and approved, and that review has not happened, so the "
         "only source we could lawfully turn on today is manual entry.")

# =====================================================================
# SLIDE 3 — SRS: DASHBOARD
# =====================================================================
DASH = [
    ("DASH-01", "Query log view",
     "Every resolver decision, newest first, with reason and latency", BLUE),
    ("DASH-02", "Filtering",
     "Time, action, reason, source IP and domain, in any combination", BLUE),
    ("DASH-03", "Summary statistics",
     "Totals, block rate, trends, and blocks split by deciding layer", BLUE),
    ("DASH-04", "Source-IP attribution",
     "Every malicious domain a given host asked for", CORAL),
    ("DASH-05", "Indicator browser",
     "Search the store and inspect one indicator's full provenance", TEAL),
    ("DASH-06", "Feed health view",
     "Per-source status, last sync, and the synchronisation history", TEAL),
    ("DASH-07", "Export",
     "The filtered view as CSV or JSON, with the filter that produced it", BLUE),
    ("DASH-08", "Passive analysis view",
     "Run the same checks over a PCAP or Zeek capture, offline", PURPLE),
    ("DASH-09", "Near-real-time refresh",
     "Live views refresh without losing the analyst's filter", BLUE),
    ("DASH-10", "Safe rendering of hostile data",
     "Malicious domains as inert text — never linked, never fetched", CORAL),
    ("DASH-11", "Retention and summarisation",
     "Raw rows rolled into daily summaries before deletion", GREEN),
    ("DASH-12", "Access control",
     "Read-only by default; edits need a login and an audit row", GREEN),
]
s = new(CREAM)
header(s, "03", "Software requirements specification",
       "Monitoring Dashboard", BLUE, BLUE_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("Twelve functional requirements. DASH-04 is the direct answer to point 10 of "
       "the project brief.", 12.5, MUTED, False, True)])
req_grid(s, DASH, X, Inches(1.84), CW, Inches(0.80), cols=2)
footer(s, BLUE)
notes(s, "Twelve requirements for the dashboard. The one I want you to notice is "
         "DASH-four, source IP attribution, because it is not a feature we invented. "
         "Point ten of our project brief asks for a web interface showing malicious "
         "domains and the source IPs that generated those queries. DASH-four is that "
         "sentence turned into a specification: pick a host and see every malicious "
         "domain it asked for, what category the threat is, which layer decided, which "
         "feed asserted it, and how many times it tried. In practice that is how you "
         "find the infected machine on a network, because a laptop making four hundred "
         "blocked requests to generated domains is almost certainly running something it "
         "should not be. "
         "DASH-ten is a security requirement about our own tool. We are deliberately "
         "building a database of hostile domain names and then displaying them in a "
         "browser. If we render those as clickable links, or let one contain markup, we "
         "have built a way to attack the analyst using our own dashboard. So every "
         "domain from threat data is rendered as inert, escaped text. "
         "And DASH-twelve keeps the dashboard read-only by default, because the allowlist "
         "can override every block we have, and that power needs a login and an audit "
         "record. "
         "Like the feed subsystem, none of this is built yet - these are requirements, "
         "not screens that exist.")

# =====================================================================
# SLIDE 4 — SRS: NON-FUNCTIONAL TARGETS
# =====================================================================
s = new(ICE)
header(s, "04", "Software requirements specification",
       "Non-Functional Requirements", CORAL, CORAL_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("Four performance targets and six binding constraints.",
       12.5, MUTED, False, True)])

metrics = [
    ("NFR-01", "≤ 1 ms", "p95 feed lookup",
     "Our slice of the project-level budget of under 100 ms end-to-end.", CORAL),
    ("NFR-02", "1,000,000", "active indicators",
     "Held on the specified 16 GB development machine.", TEAL),
    ("NFR-03", "≤ 60 s", "to ingest 1M lines",
     "Normalise, deduplicate and commit a one-million-line domain list.", BLUE),
    ("NFR-04", "≤ 2 s", "dashboard page",
     "A filtered query-log page over a ten-million-row log.", GREEN),
]
mw = Inches(2.92)
for i, (rid, big, small, desc, ac) in enumerate(metrics):
    x = X + i * (mw + Inches(0.14))
    card(s, x, Inches(1.92), mw, Inches(2.3), WHITE)
    rect(s, x, Inches(1.92), mw, Inches(0.1), ac)
    text(s, x + Inches(0.24), Inches(2.12), mw - Inches(0.48), Inches(0.26),
         [(rid, 10.5, ac, True, False)])
    text(s, x + Inches(0.24), Inches(2.44), mw - Inches(0.48), Inches(0.6),
         [(big, 30, INK, True, False)])
    text(s, x + Inches(0.24), Inches(2.98), mw - Inches(0.48), Inches(0.3),
         [(small, 12.5, ac, True, False)])
    text(s, x + Inches(0.24), Inches(3.36), mw - Inches(0.48), Inches(0.76),
         [(desc, 10.5, MUTED, False, False)], line_spacing=1.06)

rest = [
    ("NFR-05", "Lookup availability", "A feed outage never prevents resolution — "
     "the last good snapshot keeps serving.", GREEN),
    ("NFR-06", "Operational safety", "No component ever resolves or fetches a domain "
     "under analysis.", CORAL),
    ("NFR-07", "Legal and licensing", "Only licence-compliant sources; feed contents "
     "are never redistributed.", CORAL),
    ("NFR-08", "Reproducibility", "The same input snapshot gives the same store, so "
     "report figures regenerate.", BLUE),
    ("NFR-09", "Portability", "SQLite for development, portable to PostgreSQL — no "
     "SQLite-only construct.", TEAL),
    ("NFR-10", "Maintainability", "Parsers are pluggable, so a new feed format needs "
     "no change to ingestion.", TEAL),
]
ry = Inches(4.42)
for i, (rid, title, body, ac) in enumerate(rest):
    col, row = i % 2, i // 2
    x = X + col * Inches(6.12)
    y = ry + row * Inches(0.84)
    card(s, x, y, Inches(5.98), Inches(0.76), WHITE)
    rect(s, x, y, Inches(0.085), Inches(0.76), ac)
    text(s, x + Inches(0.26), y + Inches(0.1), Inches(1.0), Inches(0.26),
         [(rid, 10.5, ac, True, False)])
    text(s, x + Inches(1.3), y + Inches(0.08), Inches(4.5), Inches(0.26),
         [(title, 11.5, INK, True, False)])
    text(s, x + Inches(1.3), y + Inches(0.33), Inches(4.5), Inches(0.4),
         [(body, 9.5, MUTED, False, False)], line_spacing=1.03)
footer(s, CORAL)
notes(s, "These are the non-functional requirements, and I want to be careful about how I "
         "present them, because this is exactly the kind of slide where a project can "
         "accidentally mislead. "
         "The one millisecond, the million indicators, the sixty seconds, the two seconds "
         "- every one of those is a target. We derived them from our project proposal and "
         "from the papers in our literature review. We have not measured a single one of "
         "them, because there is nothing to measure yet. Please do not read these as "
         "results. When we do benchmark, later in the plan, we will report the actual "
         "numbers with the hardware stated, and if we miss a target we will say so. "
         "The one millisecond figure is my share of the project-level target of under a "
         "hundred milliseconds average resolution. It is plausible rather than arbitrary "
         "for two reasons: the lookup is an in-process library call with no network hop, "
         "and the reversed-domain index I will show on the next slide turns the expensive "
         "query into a cheap one. "
         "The six below the cards are not performance at all, they are constraints we hold "
         "to regardless of how fast the code runs. NFR-six and seven matter most. Six says "
         "no part of this system ever resolves or fetches a domain it is analysing - we "
         "study malicious domains, we never visit them. Seven says we only use feeds whose "
         "licence permits academic use, and we never commit feed contents to our "
         "repository.")

# =====================================================================
# SLIDE 5 — CONCEPTUAL DESIGN: ARCHITECTURE AND DATA MODEL
# =====================================================================
s = new(CREAM)
header(s, "05", "Conceptual design", "System Architecture and Data Model",
       PURPLE, dk.PURPLE_T)
HALF = Inches(5.95)
GAPX = Inches(0.2)
text(s, X, Inches(1.5), HALF, Inches(0.3),
     [("System context — components shaded by owner", 12, INK, True, False)])
text(s, X + HALF + GAPX, Inches(1.5), HALF, Inches(0.3),
     [("Data model — 8 entities, 5 relationships, 3 views", 12, INK, True, False)])
picture(s, os.path.join(DD, "context_diagram.png"), X, Inches(1.84), HALF, Inches(3.5))
picture(s, os.path.join(DD, "storage", "er_diagram.png"),
        X + HALF + GAPX, Inches(1.84), HALF, Inches(3.5))

decisions = [
    ("Reverse the domain", "com.example.www",
     "\"Block this domain and everything under it\" is a suffix match, which no "
     "index can serve. Reversed, it is a prefix scan.", CORAL),
    ("Dedup, but keep provenance", "one row per source",
     "Deduplication keeps the store small enough to stay in memory; provenance "
     "answers \"which feed said so?\".", TEAL),
    ("Expire by deactivating", "never delete",
     "A block recorded last week must stay explainable this week, so the "
     "indicator row has to survive its own expiry.", GREEN),
]
dw = Inches(3.94)
for i, (title, tag, body, ac) in enumerate(decisions):
    x = X + i * (dw + Inches(0.14))
    card(s, x, Inches(5.52), dw, Inches(1.42), WHITE)
    rect(s, x, Inches(5.52), dw, Inches(0.09), ac)
    text(s, x + Inches(0.24), Inches(5.68), dw - Inches(0.48), Inches(0.28),
         [(title, 12, INK, True, False)])
    text(s, x + Inches(0.24), Inches(5.95), dw - Inches(0.48), Inches(0.26),
         [(tag, 10.5, ac, True, True)])
    text(s, x + Inches(0.24), Inches(6.24), dw - Inches(0.48), Inches(0.62),
         [(body, 9.5, MUTED, False, False)], line_spacing=1.04)
footer(s, PURPLE)
notes(s, "Two diagrams here. On the left, the whole system with the components shaded by "
         "owner. A query enters and passes through four stages: cache, then my allowlist "
         "and feed lookup, then Abhishek's machine learning models, then forwarding "
         "upstream if the name is clean. The teal boxes are mine. The important detail is "
         "that stage two is an in-process library call, not a network service, which is "
         "why a feed lookup costs us no network round trip. "
         "On the right, the data model. Eight entities, and they separate four concerns "
         "deliberately: where an indicator came from, what we currently believe is "
         "malicious, what the resolver actually did, and what offline analysis found. The "
         "allowlist sits on its own because it is an evaluation-order rule, not a kind of "
         "indicator. "
         "If you ask me one design question in the viva, I hope it is the first card at "
         "the bottom. We store every domain twice - w-w-w dot example dot com, and also "
         "reversed as com dot example dot w-w-w. The reason is that blocking a domain and "
         "everything under it is a suffix match, and a suffix match cannot use an index, "
         "so the database has to scan every row. Reverse the labels and the same question "
         "becomes a prefix match, which an ordinary index answers immediately. That single "
         "change is the difference between a lookup that scales to a million indicators "
         "and one that does not. "
         "I should be honest about status. The schema is written and it executes - eight "
         "tables, three views, twelve indexes all build against SQLite. But it has never "
         "been populated with real data and never benchmarked, so the model is validated "
         "as correct SQL, not as a fast store. One sizing assumption is worth stating out "
         "loud: the query log is the only table that grows without bound. At two hundred "
         "queries a second it would add roughly seventeen million rows a day, so the SRS "
         "assumes a thirty-day retention window with older rows rolled into daily "
         "summaries. That retention figure is an assumption we chose, not a measured "
         "requirement, and it is listed as limitation eight. "
         "The two interfaces to my teammates are also "
         "still unsigned: Saksham has not yet agreed the query log columns, and Abhishek "
         "has not yet agreed the model score fields.")

# =====================================================================
# SLIDE 6 — CONCEPTUAL DESIGN: WIREFRAMES
# =====================================================================
s = new(ICE)
header(s, "06", "Conceptual design", "Dashboard Wireframes  ·  Six Screens",
       GREEN, GREEN_T)
WIRES = [
    ("W01_overview.png", "W-01  Overview", "DASH-03, DASH-06"),
    ("W02_query_log.png", "W-02  Query log", "DASH-01, DASH-02, DASH-07"),
    ("W03_source_ip_detail.png", "W-03  Source-IP attribution", "DASH-04"),
    ("W04_indicators.png", "W-04  Indicators and allowlist", "DASH-05, FEED-07"),
    ("W05_feeds_health.png", "W-05  Feed health and sync audit", "DASH-06, FEED-12"),
    ("W06_passive_analysis.png", "W-06  Passive PCAP / Zeek analysis", "DASH-08"),
]
tw = Inches(3.56)
th = Inches(2.29)
X0 = Inches(1.03)          # 3 columns of tw, centred on the slide
for i, (fn, label, reqs) in enumerate(WIRES):
    col, row = i % 3, i // 3
    x = X0 + col * (tw + Inches(0.3))
    y = Inches(1.46) + row * Inches(2.87)
    picture(s, os.path.join(WF, fn), x, y, tw, th, frame_pad=Inches(0.04))
    text(s, x, y + th + Inches(0.08), tw, Inches(0.2),
         [(label, 10.5, INK, True, False)])
    text(s, x, y + th + Inches(0.28), tw, Inches(0.19),
         [(reqs, 9, GREEN, True, False)])
footer(s, GREEN)
notes(s, "Six screens, mid-fidelity. These fix layout, information hierarchy and "
         "interaction - they deliberately do not fix visual styling, because that is not "
         "what a wireframe is for. "
         "Let me point at three. W-oh-one, the overview, is what an analyst opens first, "
         "so it has to answer one question in about three seconds: is anything wrong right "
         "now. The panel I care most about there splits blocks by which layer decided - "
         "feed, DGA model, tunnelling model or policy - because that tells us whether the "
         "machine learning in this project is actually earning its place or whether the "
         "blocklists are doing all the work. "
         "W-oh-three is the source IP screen, and it is the one that justifies the "
         "dashboard existing, because it is point ten of our brief rendered as a screen. "
         "W-oh-five is feed health. Threat intelligence that is silently stale is worse "
         "than none, because you trust it. So a degraded source stays visible and says "
         "plainly that the last good snapshot is still being served. "
         "Now the honest part. Every number and every domain on these six screens is "
         "invented fixture data. I made it up to size the layout. None of it is a "
         "measurement, and nothing here has been built - these are drawings. I was also "
         "careful that the example domains all use the reserved test domains dot example, "
         "dot test and dot invalid, and the client addresses are private RFC one-nine-one-"
         "eight addresses, so nothing shown on screen can resolve to a real host or point "
         "at a real organisation.")

# =====================================================================
# SLIDE 7 — PROGRESS OF PAPER I
# =====================================================================
s = new(CREAM)
header(s, "07", "Research output", "Progress of Paper I  ·  The Review Paper",
       TEAL, TEAL_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("Ten papers, all published after 2021, sorted into four themes.",
       12.5, MUTED, False, True)])

themes = [("3", "DGA detection", "LLM-based detection, GCNN-LSTM, deep learning "
                                 "for C2 discovery.", CORAL),
          ("3", "DNS tunnelling", "Threat-landscape survey, Domainator, real-time "
                                  "xLSTM detection.", TEAL),
          ("3", "Encrypted DNS", "Autoencoders for DoH, evasion-resilient "
                                 "exfiltration, CO-DEFEND.", BLUE),
          ("1", "STIX / TAXII", "Cyber threat intelligence for IoT — our feed "
                                "ingestion basis.", GREEN)]
tw2 = Inches(2.92)
for i, (n, t, d, ac) in enumerate(themes):
    x = X + i * (tw2 + Inches(0.14))
    card(s, x, Inches(1.88), tw2, Inches(1.5), WHITE)
    rect(s, x, Inches(1.88), tw2, Inches(0.09), ac)
    shape(s, MSO_SHAPE.OVAL, x + Inches(0.24), Inches(2.08), Inches(0.44), Inches(0.44), ac)
    text(s, x + Inches(0.24), Inches(2.14), Inches(0.44), Inches(0.36),
         [(n, 16, WHITE, True, False)], align=PP_ALIGN.CENTER)
    text(s, x + Inches(0.82), Inches(2.15), tw2 - Inches(1.06), Inches(0.34),
         [(t, 12.5, INK, True, False)])
    text(s, x + Inches(0.24), Inches(2.66), tw2 - Inches(0.48), Inches(0.62),
         [(d, 9.5, MUTED, False, False)], line_spacing=1.04)

card(s, X, Inches(3.52), CW, Inches(1.04), WHITE)
rect(s, X, Inches(3.52), Inches(0.1), Inches(1.04), CORAL)
text(s, X + Inches(0.32), Inches(3.66), CW - Inches(0.64), Inches(0.28),
     [("The research gap we are arguing", 12.5, CORAL, True, False)])
text(s, X + Inches(0.32), Inches(3.96), CW - Inches(0.64), Inches(0.5),
     [("Feed-based blocking and ML-based detection are almost always evaluated "
       "separately. Feeds are precise but blind to domains nobody has reported yet; "
       "models generalise but drift, and give no provenance to explain a block. No "
       "paper in our set evaluates one resolver running both in a single decision "
       "path and recording which layer decided.", 11, MUTED, False, False)],
     line_spacing=1.05)

cols = [
    ("Done", GREEN, [
        "Ten papers selected, all published after 2021.",
        "All ten categorised into the four themes.",
        "Nine of the ten PDFs archived in the repository.",
        "Comparison axes drafted for the matrix."]),
    ("In progress", YELLOW, [
        "Matrix being filled in from the PDFs.",
        "Research-gap statement being sharpened.",
        "Re-reading papers to verify quoted metrics."]),
    ("Not started", CORAL, [
        "Abstract and introduction.",
        "Related-work prose; only the matrix exists.",
        "Similarity check against the 15% limit.",
        "Guide review of any draft."]),
]
cw2 = Inches(3.94)
for i, (title, ac, lines) in enumerate(cols):
    x = X + i * (cw2 + Inches(0.14))
    card(s, x, Inches(4.74), cw2, Inches(2.2), WHITE)
    rect(s, x, Inches(4.74), Inches(0.09), Inches(2.2), ac)
    text(s, x + Inches(0.28), Inches(4.9), cw2 - Inches(0.5), Inches(0.3),
         [(title.upper(), 11.5, ac, True, False)])
    text(s, x + Inches(0.28), Inches(5.24), cw2 - Inches(0.5), Inches(1.6),
         [[("·  " + ln, 10, MUTED, False, False)] for ln in lines],
         space_after=5, line_spacing=1.04)
footer(s, TEAL)
notes(s, "Paper One is our review paper, and I would rather give you an accurate picture "
         "than a flattering one. "
         "Ten papers, all published after 2021, sorted into four themes: DGA detection, "
         "DNS tunnelling, encrypted DNS, and threat intelligence formats. Two of them do "
         "real work for our design. The DNS-HyXNet paper reports inference at forty-one "
         "microseconds per sample, and that is the published evidence behind our claim "
         "that a sub-hundred-millisecond resolver is achievable. The STIX and TAXII paper "
         "is what my FEED-09 requirement is built on. "
         "The middle band is the actual argument of the paper. Feeds and machine learning "
         "are nearly always studied separately. Feeds are precise but blind to anything "
         "nobody has reported yet. Models generalise to new domains but they drift, and "
         "when they block something they cannot tell you why. Nothing in our set evaluates "
         "a single resolver running both in one decision path and recording which layer "
         "decided. That is our gap, and it is also exactly what the dashboard screen I "
         "showed you measures. "
         "Now what is genuinely not done. There is no prose yet - no abstract, no "
         "introduction, no written related-work section. Nothing has been through a "
         "similarity check or a guide review. "
         "And three caveats I would rather state than be asked. First, all ten of our "
         "sources are arXiv preprints; arXiv is a legitimate repository but hosting there "
         "is not peer review, and our paper should say so. Second, the accuracy figures we "
         "quoted in our first presentation were carried over from our notes - we have not "
         "yet re-opened each PDF to verify them, and we will before anything goes into a "
         "manuscript. Third, one of the ten PDFs, the STIX and TAXII one, is still missing "
         "from our repository.")

# =====================================================================
# SLIDE 8 — THANK YOU
# =====================================================================
s = new(CREAM)
shape(s, MSO_SHAPE.RECTANGLE, 0, 0, SW, Inches(2.6), TEAL)
shape(s, MSO_SHAPE.RECTANGLE, 0, Inches(2.6), SW, Inches(0.14), YELLOW)
shape(s, MSO_SHAPE.OVAL, Inches(10.4), Inches(-1.2), Inches(4.4), Inches(4.4), CORAL_T)
shape(s, MSO_SHAPE.OVAL, Inches(11.6), Inches(0.3), Inches(2.4), Inches(2.4), CORAL_T)
text(s, Inches(0.6), Inches(0.85), Inches(12.1), Inches(1.0),
     [("Thank You", 54, WHITE, True, False)])
text(s, Inches(0.6), Inches(1.85), Inches(12.1), Inches(0.5),
     [("Questions and discussion are welcome.", 18, GREEN_T, False, False)])

card(s, Inches(0.6), Inches(3.4), Inches(5.9), Inches(2.9), WHITE)
rect(s, Inches(0.6), Inches(3.4), Inches(0.12), Inches(2.9), TEAL)
text(s, Inches(0.95), Inches(3.6), Inches(5.4), Inches(0.4),
     [("The Team", 15, TEAL, True, False)])
text(s, Inches(0.95), Inches(4.05), Inches(5.4), Inches(2.0),
     [[("Abhishek Kumrawat  (23100BTCSAII14259)", 12.5, INK, False, False)],
      [("Gayatri Patil  (23100BTCSAII14302)", 12.5, INK, False, False)],
      [("Saksham Pathak  (23100BTCSAII14315)", 12.5, INK, False, False)]],
     space_after=5)

card(s, Inches(6.75), Inches(3.4), Inches(5.9), Inches(2.9), WHITE)
rect(s, Inches(6.75), Inches(3.4), Inches(0.12), Inches(2.9), CORAL)
text(s, Inches(7.1), Inches(3.6), Inches(5.4), Inches(0.4),
     [("Project Guide", 15, CORAL, True, False)])
text(s, Inches(7.1), Inches(4.05), Inches(5.4), Inches(1.2),
     [[("Mr. Amit Dangi", 18, INK, True, False)],
      [("Department of Computer Science & Engineering", 12.5, MUTED, False, False)]],
     space_after=5)

text(s, Inches(0.6), Inches(6.6), Inches(12.1), Inches(0.4),
     [("DNS Filtering Service using Threat Intelligence Feeds and AI/ML Techniques",
       13, MUTED, False, True)], align=PP_ALIGN.CENTER)
footer(s, TEAL)
notes(s, "That is Presentation Two. To recap in three lines. The requirements for the "
         "threat intelligence feed subsystem and the monitoring dashboard are now "
         "specified in full - fourteen feed requirements, twelve dashboard requirements "
         "and ten non-functional targets, each with an acceptance criterion and a "
         "verification method. The conceptual design is complete: a system architecture, "
         "an eight-entity data model whose schema executes, and six wireframes. Paper One "
         "is collected and categorised, and the research gap is articulated, but it is not "
         "yet written. "
         "The honest summary is that nothing is implemented, every performance number is a "
         "target rather than a result, and two interface contracts with my teammates still "
         "need signing. All of that is recorded as ten limitations in section nine of the "
         "SRS rather than left for someone to discover. "
         "What we would ask of our guide is three things: review and sign the SRS so it "
         "becomes the baseline we build against, approve one threat intelligence source so "
         "that ingestion can lawfully begin, and help us confirm the actual Presentation "
         "Two slot with the coordinator, since the scheduled window has passed. "
         "We would be glad to take your questions.")

# =====================================================================
# SAVE
# =====================================================================
dk.finalize(prs)
os.makedirs(OUT, exist_ok=True)
path = os.path.join(OUT, "DNS_Filtering_Presentation_II.pptx")
prs.save(path)

errors, warnings = dk.lint(prs)
n = len(prs.slides._sldIdLst)
words = sum(len((sl.notes_slide.notes_text_frame.text if sl.has_notes_slide else "").split())
            for sl in prs.slides)
print(f"  {os.path.relpath(path, ROOT)}")
print(f"\n{n} slides · {words} words of speaker notes · {len(errors)} geometry errors")
for e in errors:
    print("  ERROR  ", e)
