#!/usr/bin/env python3
"""
Presentation II — DNS Filtering Service
Official content: "SRS, Conceptual Design, Progress of Paper-I"
(SVVV/SVIIT academic schedule, row 5 — window 21-28 September 2026).

Task:  DNSF-2 / PLAN-W09-G, deliverable (d).
Owner: Gayatri Patil - Threat Intelligence & Dashboard Lead, Group G-15.

FORMAT IS FIXED. Palette, header/footer geometry, card styling, fade timing
and push transitions all come from tools/deckkit.py, which is a verbatim lift
from the approved synopsis generator. Do not restyle without approval.

Two source inconsistencies are PRESERVED DELIBERATELY because they exist in the
approved deck and nobody has authorised unifying them:
  * title slide department = "Artificial Intelligence and Data Science",
    Thank You slide guide department = "Computer Science & Engineering";
  * title slide name = "Patil Gayatri Purushottam", Thank You = "Gayatri Patil".

Every claim here is traceable to docs/SRS/SRS_Feed_and_Dashboard_v1.0.docx.
Nothing is reported as built, measured or approved, because nothing is.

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
    PURPLE, STRIPE, TEAL, TEAL_T, WHITE, YELLOW, YELLOW_T,
    bg, card, footer, header, notes, picture, rect, req_rows, shape, text,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "docs", "presentations")
WF = os.path.join(ROOT, "docs", "design", "wireframes")
DD = os.path.join(ROOT, "docs", "design")

prs = dk.new_deck("DNS Filtering Service  ·  Presentation II  ·  SRS & Conceptual Design")
BLANK = dk.blank(prs)
SW, SH = dk.SW, dk.SH

X = Inches(0.6)          # content left margin
CW = Inches(12.1)        # content width
Y0 = Inches(1.55)        # first content row
YMAX = Inches(7.02)      # last usable y


def new(bgcolor=CREAM):
    s = prs.slides.add_slide(BLANK)
    bg(s, bgcolor)
    return s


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
         "presentation. The first presentation covered the synopsis - what we intend to build "
         "and why. This one is about requirements and design: the Software Requirements "
         "Specification, the conceptual design, and where we have reached with Paper One. "
         "I am Gayatri Patil and I own the threat intelligence feed subsystem and the "
         "monitoring dashboard, so most of what you will see today is from those two "
         "components. I want to be upfront at the start: this is a design presentation. "
         "We have not implemented these subsystems yet, and I will say clearly on each slide "
         "what is specified versus what is built.")

# =====================================================================
# SLIDE 2 — ROADMAP
# =====================================================================
s = new(CREAM)
header(s, "02", "Where we're going", "Presentation Roadmap", TEAL, TEAL_T)
items = [
    ("01", "Where We Stand", "Honest status against the official schedule"),
    ("02", "System Decomposition", "Five components, three owners, six interfaces"),
    ("03", "Feed Subsystem SRS", "FEED-01 to FEED-14"),
    ("04", "Dashboard SRS", "DASH-01 to DASH-12"),
    ("05", "Conceptual Design", "Data model and six screens"),
    ("06", "Non-Functional Targets", "What 'fast' has to mean"),
    ("07", "Progress of Paper I", "Review paper, honestly reported"),
    ("08", "Risks & Next Steps", "What is blocking us right now"),
]
colw = Inches(5.95)
for i, (n, t, d) in enumerate(items):
    col, row = i % 2, i // 2
    x = Inches(0.6) + col * Inches(6.3)
    y = Inches(1.7) + row * Inches(1.32)
    card(s, x, y, colw, Inches(1.16), WHITE)
    accent = [CORAL, TEAL, YELLOW, BLUE, GREEN, CORAL, TEAL, BLUE][i]
    rect(s, x, y, Inches(0.09), Inches(1.16), accent)
    text(s, x + Inches(0.3), y + Inches(0.18), Inches(0.8), Inches(0.5),
         [(n, 22, accent, True, False)])
    text(s, x + Inches(1.15), y + Inches(0.16), Inches(4.6), Inches(0.4),
         [(t, 16, INK, True, False)])
    text(s, x + Inches(1.15), y + Inches(0.6), Inches(4.6), Inches(0.4),
         [(d, 12, MUTED, False, False)])
footer(s, TEAL)
notes(s, "Here is the plan for the next few minutes. We start with an honest status check "
         "against the department's academic schedule, because one of the things I have to "
         "report is that we are presenting this later than the official window. Then the "
         "system decomposition, so you can see which part of the project is mine. Then the "
         "two requirement sets - the feed subsystem and the dashboard - followed by the "
         "conceptual design, the performance targets, the state of Paper One, and finally "
         "the risks and what we do next.")

# =====================================================================
# SLIDE 3 — WHERE WE STAND
# =====================================================================
s = new(ICE)
header(s, "03", "Honest status", "Where We Stand Against the Schedule", CORAL, CORAL_T)
text(s, X, Inches(1.52), CW, Inches(0.34),
     [("Status below reflects artifacts that exist in our project repository. "
       "It is not a record of marks awarded or of guide sign-off.", 12.5, MUTED, False, True)])

rows_data = [
    ("Presentation I", "24 - 31 Aug 2026", "Synopsis deck, 19 slides", "Delivered", GREEN),
    ("Synopsis submission", "1 - 5 Sep 2026", "Synopsis document, synopsys.pdf", "Submitted", GREEN),
    ("Review I", "15 - 20 Sep 2026", "Week-1 progress report", "Partly evidenced", YELLOW),
    ("Presentation II", "21 - 28 Sep 2026", "SRS v1.0, conceptual design, this deck",
     "Late - slot to confirm", CORAL),
    ("Review II (Part-II)", "12 - 18 Oct 2026", "SRS, ER model, six wireframes", "On track", BLUE),
    ("Presentation III", "19 - 26 Oct 2026", "Not started", "Upcoming", MUTED),
]
gframe = s.shapes.add_table(len(rows_data) + 1, 4, X, Inches(2.0), CW, Inches(4.5))
tbl = gframe.table
for ci, wd in enumerate([Inches(2.9), Inches(2.2), Inches(4.5), Inches(2.5)]):
    tbl.columns[ci].width = wd
hdrs = ["Milestone", "Official window", "Artifact in our repository", "Status"]
tbl.rows[0].height = Inches(0.44)
for ci, htxt in enumerate(hdrs):
    cell = tbl.cell(0, ci)
    cell.fill.solid()
    cell.fill.fore_color.rgb = CORAL
    cell.margin_left = Inches(0.1)
    cell.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = cell.text_frame.paragraphs[0]
    r = p.add_run()
    r.text = htxt
    r.font.size = Pt(12.5)
    r.font.bold = True
    r.font.color.rgb = WHITE
    r.font.name = "Calibri"
for ri, (ms, win, art, st, col) in enumerate(rows_data, start=1):
    tbl.rows[ri].height = Inches(0.66)
    stripe = WHITE if ri % 2 == 1 else STRIPE
    for ci, val in enumerate([ms, win, art, st]):
        cell = tbl.cell(ri, ci)
        cell.fill.solid()
        cell.fill.fore_color.rgb = stripe
        cell.margin_left = Inches(0.1)
        cell.margin_top = Inches(0.02)
        cell.margin_bottom = Inches(0.02)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = cell.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.line_spacing = 0.98
        r = p.add_run()
        r.text = val
        r.font.name = "Calibri"
        if ci == 0:
            r.font.size, r.font.bold, r.font.color.rgb = Pt(12), True, INK
        elif ci == 3:
            r.font.size, r.font.bold, r.font.color.rgb = Pt(11), True, col
        else:
            r.font.size, r.font.color.rgb = Pt(11), MUTED
footer(s, CORAL)
notes(s, "I want to deal with the awkward row first. The official window for Presentation Two "
         "was the twenty-first to the twenty-eighth of September. That window has passed. We "
         "are presenting after it, and I am not going to dress that up as anything else. What "
         "I can show you is that the work the window was meant to produce does now exist: a "
         "complete Software Requirements Specification, the conceptual design, and this deck. "
         "The actual slot still has to be confirmed with the project coordinator. The other "
         "rows are backed by artifacts in our repository - the synopsis deck, the synopsis "
         "document and the Week One report. Review Two in mid-October is the next hard "
         "deadline and that is the one these deliverables are really aimed at.")

# =====================================================================
# SLIDE 4 — SYSTEM DECOMPOSITION
# =====================================================================
s = new(CREAM)
header(s, "04", "Conceptual design", "System Decomposition and Ownership", BLUE, BLUE_T)
picture(s, os.path.join(DD, "context_diagram.png"), X, Inches(1.52), CW, Inches(4.95))
text(s, X, Inches(6.64), CW, Inches(0.36),
     [("Teal components are mine and are the subject of this SRS. The six labelled arrows "
       "are the interfaces we must agree before anyone writes code.", 12, MUTED, False, False)],
     line_spacing=1.05)
footer(s, BLUE)
notes(s, "This is the whole system on one slide, and the colours tell you who owns what. "
         "A client query enters on the left and passes through four stages: the cache, then "
         "my allowlist and feed lookup, then Abhishek's machine learning models, then "
         "forwarding upstream if the name is clean. The important thing about stage two is "
         "that it is an in-process library call, not a network service. That is interface "
         "one, and it is why a feed lookup costs us no network round trip - which matters a "
         "lot for the latency budget later. Underneath, the feed subsystem refreshes itself "
         "from external blocklists and TAXII services, the resolver writes one query log row "
         "per decision, and the dashboard reads all of it. The passive analyser reuses the "
         "same lookup so that a captured PCAP is judged by exactly the same rules as live "
         "traffic.")

# =====================================================================
# SLIDES 5-6 — FEED SUBSYSTEM SRS
# =====================================================================
FEED_A = [
    ("FEED-01", "Multi-source registry",
     "Named sources with kind, URL, refresh interval, default TTL, enabled flag and a "
     "licence note. Adding a source is configuration, not code.", TEAL),
    ("FEED-02", "Format parsers",
     "Domain lists, hosts files, CSV and STIX 2.1 bundles. A malformed line is counted "
     "and skipped; it never aborts an ingestion run.", TEAL),
    ("FEED-03", "Domain normalisation",
     "Lowercase, strip scheme, port, path, wildcard and trailing dot, IDNA punycode, "
     "validate labels, and store the reversed form alongside.", TEAL),
    ("FEED-04", "Dedup with provenance",
     "One row per domain, one provenance row per source. Withdrawing one feed does not "
     "lose an indicator another feed still asserts.", CORAL),
    ("FEED-05", "Indicator metadata",
     "Threat type, confidence, first and last seen, validity window, subdomain flag. "
     "Confidence is the maximum asserted across sources.", CORAL),
    ("FEED-06", "Expiry, not deletion",
     "Honour feed expiry, else the source TTL. Expired indicators are deactivated and "
     "retained, so a block recorded last week stays explainable.", CORAL),
    ("FEED-07", "Allowlist precedence",
     "Evaluated before any blocklist or model. Exact and suffix matching, optional client "
     "scope, mandatory reason, recorded owner.", GREEN),
]
FEED_B = [
    ("FEED-08", "Scheduled refresh",
     "Each source on its own interval using ETag and If-Modified-Since. A 304 completes "
     "as a successful run with zero rewrites.", TEAL),
    ("FEED-09", "STIX 2.1 / TAXII 2.1 client",
     "Discovery, API root, collection enumeration, added_after polling and pagination to "
     "completion. STIX ids retained for provenance.", TEAL),
    ("FEED-10", "Resilient failure handling",
     "Exponential backoff. On persistent failure the last good snapshot keeps serving and "
     "the source is marked degraded. The store is never emptied.", CORAL),
    ("FEED-11", "Lookup interface",
     "Synchronous in-process call returning action, reason, source, confidence and the "
     "matched pattern. Most specific match wins. No network I/O.", CORAL),
    ("FEED-12", "Synchronisation audit trail",
     "Every attempt records start and finish, status, added, updated and expired counts, "
     "HTTP status and error text.", BLUE),
    ("FEED-13", "Source permission record",
     "Every source carries a licence note. Only terms that permit academic use may be "
     "enabled, and feed contents are never committed to the repository.", GREEN),
    ("FEED-14", "Manual indicator entry",
     "An authenticated analyst may add or withdraw an indicator with a mandatory reason, "
     "attributed to the manual source.", GREEN),
]
for part, (num, chunk, sub) in enumerate([
        ("05", FEED_A, "FEED-01 to FEED-07  ·  ingestion, identity and precedence"),
        ("06", FEED_B, "FEED-08 to FEED-14  ·  refresh, resilience, lookup and governance")]):
    s = new(ICE if part == 0 else CREAM)
    header(s, num, "Functional requirements",
           f"Threat Intelligence Feed Subsystem  ({part + 1} of 2)", TEAL, TEAL_T)
    text(s, X, Inches(1.5), CW, Inches(0.3), [(sub, 12.5, MUTED, False, True)])
    req_rows(s, chunk, X, Inches(1.86), CW, Inches(0.705), gap=Inches(0.055))
    footer(s, TEAL)
    prs.slides[-1] if False else None

notes(prs.slides[4],
      "These are the first seven requirements for the feed subsystem. I will not read them "
      "all out; let me pull out the three that carry the most weight. "
      "FEED-three, normalisation, sounds trivial and is not. The same malicious domain "
      "arrives from different feeds as upper case, with a trailing dot, as a full URL, or "
      "with a wildcard star in front. If we do not reduce all of those to one canonical "
      "form, our deduplication silently fails and we store the same threat four times. "
      "FEED-four is why we keep provenance. We store one row per domain so the store stays "
      "small, but a separate row per source that asserted it, so an analyst can always "
      "answer 'which feed said this was bad?' and so withdrawing one feed does not lose an "
      "indicator the others still assert. "
      "FEED-seven is the safety valve. The allowlist is checked before any blocklist and "
      "before any model. If our machine learning wrongly flags the college website, the "
      "allowlist overrides it, and the block is logged with the reason 'allowlist' so we can "
      "see it happened.")

notes(prs.slides[5],
      "The second seven are about keeping the subsystem alive and honest. "
      "FEED-nine is the STIX and TAXII client, which is the requirement that maps directly "
      "to the second point of our project brief. TAXII two-point-one is a discovery protocol: "
      "you find the API root, enumerate collections, then poll objects with an added-after "
      "filter and follow pagination. The added-after filter is what makes refresh incremental "
      "rather than re-downloading everything. "
      "FEED-ten is the one I would defend hardest. If a feed goes down, DNS must keep working. "
      "So on persistent failure we keep serving the last good snapshot and simply mark the "
      "source degraded. A failed refresh must never empty or half-write the indicator store. "
      "That is a correctness requirement, not a nice-to-have. "
      "And FEED-thirteen is the legal one. Every source has to carry a licence note, and we "
      "may only enable sources whose terms permit academic use. Right now that register is "
      "deliberately empty of approvals, and I will come back to that as a blocker.")

# =====================================================================
# SLIDES 7-8 — DASHBOARD SRS
# =====================================================================
DASH_A = [
    ("DASH-01", "Query log view",
     "Resolver decisions newest first: time, source IP, domain, type, transport, action, "
     "reason, model score and latency - all from query_log alone.", BLUE),
    ("DASH-02", "Filtering",
     "Time range, action, reason code, source IP and domain substring, in any "
     "combination. Each filter maps to an indexed predicate.", BLUE),
    ("DASH-03", "Summary statistics",
     "Totals, block rate, unique clients, active indicators, feed health, traffic against "
     "blocks over time, and the breakdown of blocks by deciding layer.", BLUE),
    ("DASH-04", "Source-IP attribution",
     "Every malicious domain a host asked for, with category, deciding layer, feed source "
     "and hit count. This answers project requirement 10 directly.", CORAL),
    ("DASH-05", "Indicator browser",
     "Search and filter the store by pattern, source, threat type and status; inspect one "
     "indicator's full provenance and its originating STIX object.", TEAL),
    ("DASH-06", "Feed health view",
     "Per-source status, last sync, indicator count, schedule and sync history with "
     "errors. A degraded source states that the last good snapshot still serves.", TEAL),
]
DASH_B = [
    ("DASH-07", "Export",
     "The current filtered view as CSV or JSON, carrying the filter definition and the "
     "generation timestamp so any figure in the report can be reproduced.", BLUE),
    ("DASH-08", "Passive analysis view",
     "Upload a PCAP or Zeek TSV, run the same feed and model checks offline, and report "
     "what the live path would have decided. Nothing is ever resolved.", PURPLE),
    ("DASH-09", "Near-real-time refresh",
     "Live views refresh on a configurable interval of ten seconds or less, without "
     "losing the analyst's filter or scroll position.", BLUE),
    ("DASH-10", "Safe rendering of hostile data",
     "Malicious domain names render as inert escaped text: never hyperlinked, never "
     "auto-resolved, never fetched. Export may optionally defang.", CORAL),
    ("DASH-11", "Retention and summarisation",
     "Raw log rows kept for a configurable window, thirty days by default, rolled into "
     "daily summaries before deletion.", GREEN),
    ("DASH-12", "Access control",
     "Read-only by default. Allowlist edits, manual indicators and forced refresh need an "
     "authenticated session and are recorded with the acting identity.", GREEN),
]
for part, (num, chunk, sub) in enumerate([
        ("07", DASH_A, "DASH-01 to DASH-06  ·  seeing what the resolver did, and why"),
        ("08", DASH_B, "DASH-07 to DASH-12  ·  export, offline analysis, safety and control")]):
    s = new(CREAM if part == 0 else ICE)
    header(s, num, "Functional requirements",
           f"Monitoring Dashboard  ({part + 1} of 2)", BLUE, BLUE_T)
    text(s, X, Inches(1.5), CW, Inches(0.3), [(sub, 12.5, MUTED, False, True)])
    req_rows(s, chunk, X, Inches(1.86), CW, Inches(0.835), gap=Inches(0.06))
    footer(s, BLUE)

notes(prs.slides[6],
      "The dashboard requirements. The one I want you to notice is DASH-four, source IP "
      "attribution, because it is not just a feature we thought would be nice. Point ten of "
      "our project brief asks for a web interface that shows malicious domains and the source "
      "IPs that generated those queries. DASH-four is that sentence turned into a "
      "specification: pick a host, and see every malicious domain it asked for, what "
      "category the threat is, which layer decided, which feed asserted it, and how many "
      "times it tried. In practice that is how you find the infected machine on your network, "
      "because a laptop making four hundred blocked requests to generated domains is almost "
      "certainly running something it should not be. "
      "The first three requirements are the supporting cast - the log, the filters and the "
      "summary view - and DASH-five and six let an analyst audit the indicator store and the "
      "feeds themselves.")

notes(prs.slides[7],
      "The second half is about the things that are easy to forget until they bite you. "
      "DASH-eight is passive analysis, which is point nine of our brief: upload a PCAP or a "
      "Zeek log and run the same checks offline. The rule is that nothing from a capture is "
      "ever resolved - we report what the live path would have decided, we do not go and ask. "
      "DASH-ten is a security requirement about our own tool. We are deliberately collecting "
      "a database of hostile domain names and then displaying them in a browser. If we render "
      "those as clickable links, or let one contain markup, we have built a way to attack the "
      "analyst using our own dashboard. So every domain from threat data is rendered as inert, "
      "escaped text, never hyperlinked and never fetched. "
      "DASH-twelve keeps the dashboard read-only by default, because the allowlist can "
      "override every block we have, and that power needs a login and an audit record.")

# =====================================================================
# SLIDE 9 — CONCEPTUAL DESIGN: STORAGE
# =====================================================================
s = new(CREAM)
header(s, "09", "Conceptual design", "Storage Model  ·  Eight Entities, Three Views",
       CORAL, CORAL_T)
picture(s, os.path.join(DD, "storage", "er_diagram.png"), X, Inches(1.52),
        Inches(8.25), Inches(4.9))
PX = Inches(9.05)
PW = Inches(3.65)
card(s, PX, Inches(1.52), PW, Inches(4.9), WHITE)
rect(s, PX, Inches(1.52), PW, Inches(0.1), CORAL)
text(s, PX + Inches(0.26), Inches(1.76), PW - Inches(0.5), Inches(0.62),
     [("The decision worth defending", 14, CORAL, True, False)], line_spacing=1.02)
text(s, PX + Inches(0.26), Inches(2.44), PW - Inches(0.5), Inches(3.4),
     [[("We store every domain twice:", 11.5, INK, False, False)],
      [("www.example.com", 11.5, INK, True, False)],
      [("com.example.www", 11.5, CORAL, True, False)],
      [("\"Block this domain and everything under it\" is a suffix match, and no "
        "index can serve a suffix match.", 11, MUTED, False, False)],
      [("Reversed, the same question becomes a prefix scan, which an ordinary "
        "index answers instantly.", 11, MUTED, False, False)],
      [("This is what makes a one-millisecond lookup plausible at a million "
        "indicators.", 11, INK, False, True)]],
     space_after=7, line_spacing=1.04)
rect(s, PX + Inches(0.26), Inches(5.42), PW - Inches(0.5), Inches(0.02), CORAL_T)
text(s, PX + Inches(0.26), Inches(5.6), PW - Inches(0.5), Inches(0.76),
     [[("Also in the model", 11.5, INK, True, False)],
      [("Indicators expire by being deactivated, never deleted - a block recorded "
        "last week must stay explainable this week.", 10.5, MUTED, False, False)]],
     space_after=5, line_spacing=1.04)
text(s, X, Inches(6.6), Inches(8.25), Inches(0.34),
     [("Generated from the same model as schema.sql, which executes against SQLite: "
       "8 tables, 3 views, 12 indexes.", 11, MUTED, False, True)])
footer(s, CORAL)
notes(s, "This is the conceptual data model. Eight entities, and they separate four concerns "
         "deliberately: where an indicator came from, what we currently believe is malicious, "
         "what the resolver actually did, and what offline analysis found. The allowlist sits "
         "on its own because it is an evaluation-order rule, not a kind of indicator. "
         "If you ask me one design question in the viva, I hope it is this one. Look at the "
         "indicator table: we store the domain, and we also store it reversed, so "
         "w-w-w dot example dot com is also stored as com dot example dot w-w-w. The reason "
         "is that blocking a domain and everything under it is a suffix match, and a suffix "
         "match cannot use an index - the database has to scan every single row. Reverse the "
         "labels and that same question becomes a prefix match, which an ordinary B-tree "
         "index answers immediately. That one change is the difference between a lookup that "
         "scales to a million indicators and one that does not. "
         "I should be clear that the SQL has been executed - the schema builds, the views "
         "run - but it has never been populated with real data or benchmarked.")

# =====================================================================
# SLIDES 10-12 — WIREFRAMES
# =====================================================================
WIRES = [
    ("10", "W01_overview.png", "Dashboard Overview", GREEN, GREEN_T,
     "Satisfies DASH-03 and DASH-06",
     [("What it answers", "Is anything wrong right now, and where do I look first?"),
      ("Key panels", "Query and block totals, block rate, traffic against blocks over "
                     "time, blocks by deciding layer, top blocked domains, top source IPs, "
                     "feed health strip."),
      ("Design note", "Blocks are broken down by which layer decided - feed, DGA model, "
                      "tunnelling model or policy - so we can see whether the machine "
                      "learning is actually contributing.")],
     "This is the screen an analyst opens first, so it has to answer one question in about "
     "three seconds: is anything wrong right now. Across the top are the headline numbers - "
     "queries, blocks, block rate, unique clients. The chart shows traffic against blocks over "
     "time, so a spike is visible rather than buried in a table. "
     "The panel I care most about is blocks by deciding layer, because it splits our blocks "
     "into those caught by the threat feeds and those caught by the machine learning models. "
     "That tells us whether the AI part of this project is earning its place or whether the "
     "blocklists are doing all the work. Everything you can see here is fixture data I made "
     "up to size the layout - none of it is a measurement, and every example domain uses a "
     "reserved test domain so nothing on screen can resolve to a real host."),
    ("11", "W03_source_ip_detail.png", "Source-IP Attribution", GREEN, GREEN_T,
     "Satisfies DASH-04  ·  project requirement 10",
     [("What it answers", "Which machine on my network is infected, and what is it "
                          "trying to reach?"),
      ("Key panels", "Host identity and totals, block activity timeline, and the full "
                     "table of malicious domains that host queried with category, deciding "
                     "layer, feed source and hit count."),
      ("Design note", "This screen is the literal answer to point 10 of the project brief, "
                      "which asks for the malicious domains and the source IPs that "
                      "generated those queries.")],
     "If there is one screen that justifies the dashboard existing, it is this one. Point ten "
     "of our project brief asks for the malicious domains and the source IPs that generated "
     "those queries. This is that sentence as a screen. "
     "You arrive here by clicking a source IP anywhere else in the dashboard. You get the host, "
     "how many queries it made, how many were blocked, and how many distinct malicious domains "
     "it reached for. The timeline shows when the blocks clustered, which usually tells you "
     "when the infection became active. And the table below lists every malicious domain that "
     "host asked for, with which layer decided and which feed asserted it. "
     "A host making a few hundred blocked lookups to generated-looking domains is the "
     "signature of malware calling home, and this is the screen where you would see it. "
     "Again, the numbers shown are illustrative fixture data."),
    ("12", "W05_feeds_health.png", "Feed Health and Sync Audit", GREEN, GREEN_T,
     "Satisfies DASH-06  ·  renders FEED-10 and FEED-12",
     [("What it answers", "Is my threat intelligence still fresh, and can I trust what "
                          "the resolver is blocking on?"),
      ("Key panels", "Per-source status, last sync, indicator counts, schedule, and the "
                     "synchronisation history with HTTP status and error text."),
      ("Design note", "A degraded source stays visible and states plainly that the last "
                      "good snapshot is still serving, so stale data is never silently "
                      "mistaken for fresh data.")],
     "Threat intelligence that is silently stale is worse than no threat intelligence, because "
     "you trust it. This screen exists so that cannot happen. "
     "Every configured source shows its status, when it last synced, how many indicators it "
     "contributes and what its schedule is. Below that is the synchronisation history, which "
     "is rendered entirely from the audit trail required by FEED-twelve - we did not need any "
     "extra bookkeeping to build this screen, which is a sign the data model is right. "
     "Notice the degraded source in the list. It is returning a five-oh-three error, and "
     "rather than hiding it or dropping its indicators, the screen says plainly that the last "
     "good snapshot is still being served. That is FEED-ten made visible: a feed outage "
     "degrades our freshness, it never takes DNS down."),
]
for num, fn, title, accent, tint, badge, panel, note in WIRES:
    s = new(ICE if num == "11" else CREAM)
    header(s, num, "Conceptual design", f"Wireframe  ·  {title}", accent, tint)
    picture(s, os.path.join(WF, fn), X, Inches(1.52), Inches(8.0), Inches(5.1))
    PX, PW = Inches(8.82), Inches(3.88)
    card(s, PX, Inches(1.52), PW, Inches(5.1), WHITE)
    rect(s, PX, Inches(1.52), PW, Inches(0.1), accent)
    text(s, PX + Inches(0.26), Inches(1.76), PW - Inches(0.5), Inches(0.3),
         [(badge, 11, accent, True, False)])
    cy = Inches(2.16)
    for htxt, body in panel:
        text(s, PX + Inches(0.26), cy, PW - Inches(0.5), Inches(0.26),
             [(htxt, 12, INK, True, False)])
        text(s, PX + Inches(0.26), cy + Inches(0.26), PW - Inches(0.5), Inches(1.0),
             [(body, 10.5, MUTED, False, False)], line_spacing=1.05)
        cy += Inches(1.48)
    text(s, X, Inches(6.72), Inches(8.0), Inches(0.32),
         [("Mid-fidelity wireframe. All figures and domains shown are illustrative fixture "
           "data, not measured results.", 10.5, MUTED, False, True)])
    footer(s, accent)
    notes(s, note)

# =====================================================================
# SLIDE 13 — NON-FUNCTIONAL TARGETS
# =====================================================================
s = new(ICE)
header(s, "13", "Non-functional requirements", "Performance Targets  ·  None Measured Yet",
       BLUE, BLUE_T)
card(s, X, Inches(1.5), CW, Inches(0.62), CORAL_T)
rect(s, X, Inches(1.5), Inches(0.1), Inches(0.62), CORAL)
text(s, X + Inches(0.3), Inches(1.62), CW - Inches(0.6), Inches(0.42),
     [("Every number on this slide is a design target taken from our proposal and the "
       "literature. Not one of them has been measured on our own code. They must not be "
       "quoted as results.", 12.5, INK, False, False)], line_spacing=1.04)

metrics = [
    ("NFR-01", "≤ 1 ms", "p95 feed lookup",
     "Our slice of the project-level budget of under 100 ms end-to-end.", CORAL),
    ("NFR-02", "1,000,000", "active indicators",
     "Held on the specified 16 GB development machine without breaking the budget.", TEAL),
    ("NFR-03", "≤ 60 s", "to ingest 1M lines",
     "Normalise, deduplicate and commit a one-million-line domain list.", BLUE),
    ("NFR-04", "≤ 2 s", "dashboard page",
     "A filtered query-log page over a ten-million-row log.", GREEN),
]
mw = Inches(2.92)
for i, (rid, big, small, desc, ac) in enumerate(metrics):
    x = X + i * (mw + Inches(0.14))
    card(s, x, Inches(2.32), mw, Inches(2.18), WHITE)
    rect(s, x, Inches(2.32), mw, Inches(0.1), ac)
    text(s, x + Inches(0.24), Inches(2.52), mw - Inches(0.48), Inches(0.26),
         [(rid, 10.5, ac, True, False)])
    text(s, x + Inches(0.24), Inches(2.82), mw - Inches(0.48), Inches(0.6),
         [(big, 30, INK, True, False)])
    text(s, x + Inches(0.24), Inches(3.36), mw - Inches(0.48), Inches(0.3),
         [(small, 12.5, ac, True, False)])
    text(s, x + Inches(0.24), Inches(3.72), mw - Inches(0.48), Inches(0.72),
         [(desc, 10.5, MUTED, False, False)], line_spacing=1.06)

rest = [
    ("NFR-05", "A feed outage never prevents resolution - the last good snapshot serves.", GREEN),
    ("NFR-06", "No component ever resolves or fetches a domain under analysis.", CORAL),
    ("NFR-07", "Only licence-compliant sources; feed contents are never redistributed.", CORAL),
    ("NFR-08", "Same input snapshot gives the same store, so report figures regenerate.", BLUE),
    ("NFR-09", "SQLite for development, portable to PostgreSQL - no SQLite-only construct.", TEAL),
    ("NFR-10", "Parsers are pluggable, so a new format needs no change to ingestion.", TEAL),
]
ry = Inches(4.72)
for i, (rid, body, ac) in enumerate(rest):
    col, row = i % 2, i // 2
    x = X + col * Inches(6.12)
    y = ry + row * Inches(0.72)
    card(s, x, y, Inches(5.98), Inches(0.64), WHITE)
    rect(s, x, y, Inches(0.08), Inches(0.64), ac)
    text(s, x + Inches(0.26), y + Inches(0.08), Inches(0.95), Inches(0.26),
         [(rid, 11, ac, True, False)])
    text(s, x + Inches(1.18), y + Inches(0.09), Inches(4.6), Inches(0.5),
         [(body, 10.5, MUTED, False, False)], line_spacing=1.04)
footer(s, BLUE)
notes(s, "These are our non-functional requirements, and I want to be very careful about how "
         "I present them, because this is exactly the kind of slide where a project can "
         "accidentally mislead. "
         "The one millisecond, the million indicators, the sixty seconds, the two seconds - "
         "every one of those is a target. We derived them from our proposal and from the "
         "papers in our literature review. We have not measured any of them, because there is "
         "nothing to measure yet. When we do measure them, in the benchmarking task later in "
         "the plan, we will report the actual numbers with the hardware stated, and if we miss "
         "a target we will say so. "
         "The one millisecond figure is my share of the project-level target of under a "
         "hundred milliseconds average resolution. It is plausible rather than arbitrary "
         "because of the reversed-domain index on the previous slide, and because the lookup "
         "is an in-process call with no network hop. "
         "The six below the cards are not performance at all - they are constraints. NFR-six "
         "and seven in particular are safety and legal rules we have to hold to regardless of "
         "how the code performs.")

# =====================================================================
# SLIDE 14 — PROGRESS OF PAPER I
# =====================================================================
s = new(CREAM)
header(s, "14", "Research output", "Progress of Paper I  ·  The Review Paper", TEAL, TEAL_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("Paper I is the review paper. Paper II covers methodology. Both are mandatory; "
       "similarity must stay at or below 15%.", 12.5, MUTED, False, True)])

themes = [("3", "DGA detection", "LLM-based detection, GCNN-LSTM for algorithmically "
                                 "generated domains, deep learning for C2 discovery.", CORAL),
          ("3", "DNS tunnelling", "Threat-landscape survey, the Domainator metadata study, "
                                  "and real-time xLSTM detection.", TEAL),
          ("3", "Encrypted DNS", "Autoencoder detection of malicious DoH, evasion-resilient "
                                 "exfiltration, and federated CO-DEFEND.", BLUE),
          ("1", "STIX / TAXII", "Cyber threat intelligence for IoT - the basis for our "
                                "automated feed ingestion.", GREEN)]
tw = Inches(2.92)
for i, (n, t, d, ac) in enumerate(themes):
    x = X + i * (tw + Inches(0.14))
    card(s, x, Inches(1.96), tw, Inches(1.72), WHITE)
    rect(s, x, Inches(1.96), tw, Inches(0.1), ac)
    shape(s, MSO_SHAPE.OVAL, x + Inches(0.24), Inches(2.18), Inches(0.46), Inches(0.46), ac)
    text(s, x + Inches(0.24), Inches(2.24), Inches(0.46), Inches(0.38),
         [(n, 17, WHITE, True, False)], align=PP_ALIGN.CENTER)
    text(s, x + Inches(0.84), Inches(2.24), tw - Inches(1.1), Inches(0.36),
         [(t, 13, INK, True, False)])
    text(s, x + Inches(0.24), Inches(2.82), tw - Inches(0.48), Inches(0.78),
         [(d, 10.5, MUTED, False, False)], line_spacing=1.05)

cols = [
    ("Done", GREEN, [
        "Ten papers selected, every one published after 2021.",
        "All ten categorised into the four themes above.",
        "Nine of the ten PDFs archived in the repository.",
        "Comparison axes drafted (method, dataset, metric)."]),
    ("In progress", YELLOW, [
        "Comparison matrix being filled in from the PDFs.",
        "Research-gap statement - the argument that ties feeds and ML together.",
        "Re-reading each paper to verify the metrics we quote."]),
    ("Not started", CORAL, [
        "Abstract and introduction.",
        "Related-work prose; only the matrix exists so far.",
        "Similarity check against the 15% limit.",
        "Guide review of any draft."]),
]
cw2 = Inches(3.94)
for i, (title, ac, lines) in enumerate(cols):
    x = X + i * (cw2 + Inches(0.14))
    card(s, x, Inches(3.84), cw2, Inches(2.22), WHITE)
    rect(s, x, Inches(3.84), Inches(0.09), Inches(2.22), ac)
    text(s, x + Inches(0.28), Inches(4.0), cw2 - Inches(0.5), Inches(0.3),
         [(title.upper(), 12, ac, True, False)])
    text(s, x + Inches(0.28), Inches(4.36), cw2 - Inches(0.5), Inches(1.6),
         [[("·  " + ln, 10.5, MUTED, False, False)] for ln in lines],
         space_after=5, line_spacing=1.04)

card(s, X, Inches(6.2), CW, Inches(0.56), YELLOW_T)
rect(s, X, Inches(6.2), Inches(0.1), Inches(0.56), YELLOW)
text(s, X + Inches(0.3), Inches(6.31), CW - Inches(0.6), Inches(0.36),
     [("Two caveats we are recording rather than hiding: all ten papers are arXiv preprints, "
       "which is not the same as peer review; and the metrics quoted in our earlier documents "
       "have not yet been re-checked against the PDFs.", 11.5, INK, False, False)])
footer(s, TEAL)
notes(s, "Paper One is our review paper, and I would rather give you an accurate picture than "
         "a flattering one. "
         "What is genuinely done: we have selected ten papers, all published after 2021, and "
         "sorted them into four themes - DGA detection, DNS tunnelling, encrypted DNS, and "
         "threat intelligence formats. We have drafted the axes we will compare them on. "
         "What is in progress: actually filling in that comparison matrix, and writing the "
         "research gap statement, which is the real argument of the paper - that the feed-based "
         "approaches and the machine learning approaches are usually studied separately, and "
         "that our project combines them. "
         "What has not started: the prose. There is no abstract, no introduction, no written "
         "related-work section yet, and nothing has been through a similarity check or a guide "
         "review. "
         "Two honest caveats at the bottom. All ten of our sources are arXiv preprints. ArXiv "
         "is a legitimate repository but hosting there is not peer review, and we should say "
         "so in the paper. And the accuracy figures we quoted in earlier documents were "
         "carried over from our notes - we have not yet re-opened each PDF to verify them, "
         "and we will before anything goes into a manuscript.")

# =====================================================================
# SLIDE 15 — PAPER I DRAFT COMPARISON MATRIX
# =====================================================================
# Authors and reported figures are transcribed from the Presentation-I
# reference tables (slides 6-7 of DNS_Filtering_Service_main.pptx). They are
# the authors' own claims, carried over unverified - see limitation L10.
PAPERS = [
    ("1", "2024", "Leyva La O, Catania & Parlanti - \"LLMs for Domain Generation "
     "Algorithm Detection\"  ·  arXiv:2411.03307",
     "94% accuracy, 4% FPR across 68 malware families",
     "DGA · LLM baseline and few-shot adaptation", CORAL),
    ("2", "2022", "Z. Wang - \"Detecting Algorithmically Generated Domains Using a "
     "GCNN-LSTM Hybrid Neural Network\"  ·  arXiv:2208.03445",
     "GLHNN best of six models over 11 DGA families",
     "DGA · informs our hybrid CNN-LSTM design", CORAL),
    ("3", "2025", "Araujo Felix - \"C2 Traffic Detection via DGA Classification Using "
     "Deep Learning & NLP\"  ·  arXiv:2512.07866",
     "97.2% accuracy, lower FPR on ambiguous benign traffic",
     "DGA · lexical plus entropy feature set", CORAL),
    ("4", "2025", "Amirov, Isik, Tuncer & Bahtiyar - \"DNS Tunneling: Threat Landscape "
     "and Improved Detection Solutions\"  ·  arXiv:2507.10267",
     "\"DNS Sentinel\"; detects zero-day tunnels, no signatures",
     "Tunnelling · survey and feature engineering", TEAL),
    ("5", "2025", "Petrov & Ruffing - \"Domainator: Detecting and Identifying "
     "DNS-Tunneling Malware Using Metadata Sequences\"  ·  arXiv:2505.22220",
     "0.857 score; identifies malware family and action",
     "Tunnelling · attribution shown on our dashboard", TEAL),
    ("6", "2025", "\"From Graphs to Gates: DNS-HyXNet, a Lightweight Deployable "
     "Sequential Model for Real-Time DNS Tunnel Detection\"  ·  arXiv:2512.09565",
     "Up to 99.99% accuracy, 0.041 ms/sample, >24k samples/s",
     "Tunnelling · the basis for our NFR-01 target", TEAL),
    ("7", "2023", "Salinas Monroy, Gupta & Wahlstedt - \"Detection of Malicious "
     "DNS-over-HTTPS Traffic using Autoencoders\"  ·  arXiv:2310.11325",
     "Median F1 around 99% on encrypted DoH, no decryption",
     "DoH · filtering without plaintext domains", BLUE),
    ("8", "2025", "Elaoumari - \"Evasion-Resilient Detection of DNS-over-HTTPS Data "
     "Exfiltration\"  ·  arXiv:2512.20423",
     "ML against threshold benchmarking under adversarial evasion",
     "DoH · our exfiltration test harness", BLUE),
    ("9", "2025", "\"CO-DEFEND: Continuous Decentralized Federated Learning for Secure "
     "DoH-Based Threat Detection\"  ·  arXiv:2504.01882",
     "Decentralised federated learning across organisations",
     "DoH · future multi-site direction", BLUE),
    ("10", "2024", "\"Towards Cyber Threat Intelligence for the IoT\"  ·  "
     "arXiv:2406.13543",
     "STIX + TAXII OASIS standards; lightweight \"tinySTIX\"",
     "Feeds · underpins FEED-09  —  PDF still missing", GREEN),
]
s = new(CREAM)
header(s, "15", "Research output", "Paper I  ·  Draft Comparison Matrix", TEAL, TEAL_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("The deliverable currently in progress: ten papers, four themes, compared on "
       "method, reported result and relevance to our design.", 12.5, MUTED, False, True)])

gf = s.shapes.add_table(len(PAPERS) + 1, 4, X, Inches(1.86), CW, Inches(4.7))
t2 = gf.table
for ci, wd in enumerate([Inches(0.85), Inches(4.15), Inches(3.6), Inches(3.5)]):
    t2.columns[ci].width = wd
t2.rows[0].height = Inches(0.34)
for ci, htxt in enumerate(["Ref / Yr", "Paper & authors",
                           "Reported by the authors", "Where it sits in our review"]):
    c = t2.cell(0, ci)
    c.fill.solid()
    c.fill.fore_color.rgb = TEAL
    c.margin_left = Inches(0.07)
    c.vertical_anchor = MSO_ANCHOR.MIDDLE
    r = c.text_frame.paragraphs[0].add_run()
    r.text = htxt
    r.font.size, r.font.bold, r.font.color.rgb, r.font.name = Pt(10), True, WHITE, "Calibri"
for ri, (nref, yr, paper, res, angle, ac) in enumerate(PAPERS, start=1):
    t2.rows[ri].height = Inches(0.435)
    stripe = WHITE if ri % 2 == 1 else STRIPE
    for ci in range(4):
        c = t2.cell(ri, ci)
        c.fill.solid()
        c.fill.fore_color.rgb = stripe
        c.margin_left = Inches(0.07)
        c.margin_top = Inches(0.01)
        c.margin_bottom = Inches(0.01)
        c.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = c.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.line_spacing = 0.92
        if ci == 0:
            p.alignment = PP_ALIGN.CENTER
            r = p.add_run()
            r.text = nref
            r.font.size, r.font.bold, r.font.color.rgb = Pt(11), True, ac
            p2 = tf.add_paragraph()
            p2.alignment = PP_ALIGN.CENTER
            r2 = p2.add_run()
            r2.text = yr
            r2.font.size, r2.font.color.rgb, r2.font.name = Pt(7.5), MUTED, "Calibri"
        else:
            r = p.add_run()
            r.text = [None, paper, res, angle][ci]
            r.font.size = Pt(8)
            r.font.bold = (ci == 3)
            r.font.color.rgb = {1: INK, 2: MUTED, 3: ac}[ci]
        r.font.name = "Calibri"

text(s, X, Inches(6.64), CW, Inches(0.36),
     [("Draft extract. Figures are the authors' own claims, carried over from "
       "Presentation I and not yet re-validated against the PDFs (L10). All ten are "
       "arXiv preprints, which is not peer review. The ref [10] PDF is not in the repo.",
       10.5, MUTED, False, True)])
footer(s, TEAL)
notes(s, "This is the artifact that Paper One actually consists of right now, so rather "
         "than tell you it is in progress I would rather show it. "
         "Ten papers, grouped into the four themes from the previous slide, compared on "
         "three axes: what the authors did, what they reported, and why it matters to our "
         "design. That last column is the one that turns a reading list into a review - it "
         "is where we say what we are taking from each paper. "
         "Two of them do real work for us. Reference six, DNS-HyXNet, reports inference at "
         "forty-one microseconds per sample, and that is the published evidence behind our "
         "claim that a sub-hundred-millisecond resolver is achievable. Reference ten is the "
         "STIX and TAXII paper that underpins my FEED-09 requirement. "
         "Now the honesty. Every figure in the third column is the authors' own claim, "
         "carried across from our first presentation, and we have not yet re-opened the "
         "PDFs to verify them - that is limitation L10 and it has to be closed before "
         "anything goes into a manuscript. All ten are arXiv preprints, which is a "
         "legitimate repository but is not peer review, and our review paper should say so. "
         "And the reference ten PDF is still not in our repository. "
         "What is missing from this slide is the research gap statement, and that is the "
         "part I am writing now.")

# =====================================================================
# SLIDE 16 — RISKS AND DEPENDENCIES
# =====================================================================
s = new(ICE)
header(s, "16", "Honest reporting", "Risks, Blockers and Open Dependencies", CORAL, CORAL_T)
text(s, X, Inches(1.5), CW, Inches(0.3),
     [("Section 9 of the SRS records ten limitations. These are the four that can stop "
       "work, and the one that frames everything else.", 12.5, MUTED, False, True)])

card(s, X, Inches(1.92), CW, Inches(0.72), CORAL_T)
rect(s, X, Inches(1.92), Inches(0.1), Inches(0.72), CORAL)
text(s, X + Inches(0.32), Inches(2.04), Inches(1.3), Inches(0.32),
     [("L1", 17, CORAL, True, False)])
text(s, X + Inches(1.2), Inches(2.06), CW - Inches(1.6), Inches(0.5),
     [("Nothing in this specification is built yet. No part of the feed subsystem, the "
       "indicator store or the dashboard has been implemented, populated, measured or "
       "tested. Implementation starts with PLAN-W10-G.", 12, INK, False, False)],
     line_spacing=1.04)

blockers = [
    ("L5", "query_log contract unsigned", CORAL,
     "The resolver writes the query log; I only read it. The column set in the SRS is my "
     "proposal and needs Saksham's sign-off before either of us writes code against it.",
     "Blocks PLAN-W10-G / W10-S"),
    ("L6", "Model-score contract unsigned", CORAL,
     "model_name and model_score mirror the predict() contract on Abhishek's side. The "
     "field names and the score range are a proposal pending his agreement.",
     "Blocks PLAN-W11-G"),
    ("L3", "No feed licence cleared", YELLOW,
     "Appendix C of the SRS lists candidate sources, but not one licence has been verified "
     "and no source is approved. FEED-13 blocks enabling any of them.",
     "Blocks PLAN-W10-G"),
    ("L4", "No TAXII endpoint confirmed", YELLOW,
     "FEED-09 assumes a reachable TAXII 2.1 service. No public endpoint is confirmed; the "
     "fallback is a documented local test server we still have to stand up.",
     "Blocks FEED-09 verification"),
]
bw = Inches(2.92)
for i, (rid, title, ac, body, blocks) in enumerate(blockers):
    x = X + i * (bw + Inches(0.14))
    card(s, x, Inches(2.82), bw, Inches(2.52), WHITE)
    rect(s, x, Inches(2.82), bw, Inches(0.1), ac)
    text(s, x + Inches(0.24), Inches(3.0), Inches(0.7), Inches(0.3),
         [(rid, 15, ac, True, False)])
    text(s, x + Inches(0.9), Inches(3.04), bw - Inches(1.14), Inches(0.5),
         [(title, 12, INK, True, False)], line_spacing=1.0)
    text(s, x + Inches(0.24), Inches(3.74), bw - Inches(0.48), Inches(1.1),
         [(body, 10.5, MUTED, False, False)], line_spacing=1.05)
    text(s, x + Inches(0.24), Inches(4.96), bw - Inches(0.48), Inches(0.3),
         [(blocks, 10, ac, True, True)])

text(s, X, Inches(5.58), CW, Inches(0.3),
     [("Also recorded in SRS §9:", 12, INK, True, False)])
minor = [
    "L2  All performance figures are targets, never measurements.",
    "L7  The Presentation-II window has passed; this slot must be confirmed.",
    "L8  The 30-day retention default is an assumption, not a measurement.",
    "L9  Wireframes are mid-fidelity and use fixture data throughout.",
    "L10  Metrics quoted from the ten papers have not been re-validated.",
]
for i, ln in enumerate(minor):
    col, row = i % 2, i // 2
    x = X + col * Inches(6.12)
    y = Inches(5.9) + row * Inches(0.38)
    text(s, x, y, Inches(5.98), Inches(0.32),
         [("·  " + ln, 11, MUTED, False, False)])
footer(s, CORAL)
notes(s, "This is the slide I think matters most, because a requirements presentation that "
         "does not say what is still unresolved is not finished. "
         "The banner at the top is the frame for everything you have seen today. None of this "
         "is built. It is a specification, and I would rather say that in one sentence at the "
         "top than let a careful design imply working software. "
         "Then four blockers. The first two are the same shape: they are contracts between me "
         "and a teammate that nobody has signed. The query log is written by Saksham's resolver "
         "and read by my dashboard, so if we disagree about the columns, one of us writes code "
         "twice. Same with Abhishek's model scores. These are a conversation, not a technical "
         "problem, but they genuinely block the next task. "
         "The third is legal rather than technical. We cannot enable a single threat feed until "
         "someone has read its licence and confirmed it permits academic use, and that review "
         "has not happened. Right now the only source we could lawfully turn on is manual entry. "
         "The fourth is that we do not yet have a TAXII server to test against. "
         "The five below are recorded in the SRS too - mostly reminders that our numbers are "
         "targets and our screens use invented data.")

# =====================================================================
# SLIDE 17 — NEXT TWO WEEKS
# =====================================================================
s = new(CREAM)
header(s, "17", "Plan", "The Next Two Weeks, and What Review II Needs", GREEN, GREEN_T)

steps = [
    ("NOW", "Unblock the two contracts", CORAL,
     "Sit down with Saksham and Abhishek and sign off the query_log columns and the model "
     "score fields. One meeting, two decisions, and L5 and L6 close.",
     "Owner: Gayatri  ·  this week"),
    ("PLAN-W10-G", "Feed ingestion, first slice", TEAL,
     "Complete the FEED-13 licence review, approve one source, then implement the registry, "
     "the list and hosts parsers, normalisation and the deduplicating store.",
     "Due 4 Oct  ·  overdue"),
    ("PLAN-W11-G", "TAXII client and lookup", BLUE,
     "Stand up a TAXII 2.1 test endpoint, implement the client with added_after paging, and "
     "ship the in-process lookup behind FEED-11.",
     "Due 11 Oct"),
    ("REVIEW II", "Part-II assessment", GREEN,
     "Requirements analysis, design and the two manuscripts. The SRS and conceptual design "
     "shown today are the requirements and design half of that.",
     "12-18 Oct  ·  hard deadline"),
]
sw2 = Inches(2.92)
for i, (tag, title, ac, body, meta) in enumerate(steps):
    x = X + i * (sw2 + Inches(0.14))
    card(s, x, Inches(1.68), sw2, Inches(2.98), WHITE)
    rect(s, x, Inches(1.68), sw2, Inches(0.1), ac)
    chip = card(s, x + Inches(0.24), Inches(1.92), Inches(1.62), Inches(0.32), ac, radius=0.35)
    text(s, x + Inches(0.24), Inches(1.955), Inches(1.62), Inches(0.3),
         [(tag, 10.5, WHITE, True, False)], align=PP_ALIGN.CENTER)
    text(s, x + Inches(0.24), Inches(2.4), sw2 - Inches(0.48), Inches(0.6),
         [(title, 14, INK, True, False)], line_spacing=1.02)
    text(s, x + Inches(0.24), Inches(3.08), sw2 - Inches(0.48), Inches(1.2),
         [(body, 10.5, MUTED, False, False)], line_spacing=1.06)
    text(s, x + Inches(0.24), Inches(4.3), sw2 - Inches(0.48), Inches(0.3),
         [(meta, 10, ac, True, True)])

card(s, X, Inches(4.86), CW, Inches(1.62), WHITE)
rect(s, X, Inches(4.86), Inches(0.1), Inches(1.62), GREEN)
text(s, X + Inches(0.32), Inches(5.04), CW - Inches(0.64), Inches(0.32),
     [("What we are asking the guide for today", 14, GREEN, True, False)])
asks = [
    "Review and sign the SRS, so v1.0 stops being a draft and becomes the baseline we build against.",
    "Approve one threat-intelligence source under FEED-13 so ingestion can legally begin.",
    "Confirm the actual Presentation-II slot with the project coordinator.",
]
for i, ask in enumerate(asks):
    y = Inches(5.44) + i * Inches(0.32)
    text(s, X + Inches(0.32), y, CW - Inches(0.64), Inches(0.3),
         [(f"{i + 1}.  ", 11.5, GREEN, True, False),
          (ask, 11.5, MUTED, False, False)])
footer(s, GREEN)
notes(s, "So what happens next. "
         "The first box is not a coding task at all, it is a meeting. The two unsigned "
         "contracts from the previous slide are the cheapest thing on this slide to fix and "
         "the most expensive thing to leave open, so that happens this week. "
         "Then PLAN-W-ten-G, which is the first implementation slice: clear one feed licence, "
         "then build the source registry, the simpler parsers, normalisation and the "
         "deduplicating store. I should say honestly that this task was due on the fourth of "
         "October and is currently overdue. PLAN-W-eleven-G adds the TAXII client and the "
         "lookup interface. "
         "Everything is aimed at Review Two on the twelfth to the eighteenth of October, which "
         "assesses Part Two - requirements analysis, design and the manuscripts. The SRS and "
         "the conceptual design you have seen today are the requirements and design half of "
         "that, so the remaining risk sits with the manuscripts. "
         "And three concrete asks of our guide, listed at the bottom: sign the SRS so it "
         "becomes our baseline, approve one feed source so we can lawfully start ingesting, "
         "and help us confirm the Presentation-II slot.")

# =====================================================================
# SLIDE 18 — THANK YOU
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
notes(s, "That is Presentation Two. To recap in three lines: the requirements for the threat "
         "intelligence feed subsystem and the monitoring dashboard are now specified in full - "
         "fourteen feed requirements, twelve dashboard requirements, ten non-functional "
         "targets, each with an acceptance criterion. The conceptual design is done: an "
         "eight-entity data model whose schema has been executed, and six wireframes. And "
         "Paper One is collected and categorised but not yet written. "
         "Nothing is implemented, every performance number is a target, and the two interface "
         "contracts with my teammates still need signing. Those are in the SRS as recorded "
         "limitations, not footnotes. "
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
print(f"  {os.path.relpath(path, ROOT)}")
print(f"\n{n} slides · {len(errors)} geometry errors · "
      f"{len(warnings)} estimated-overflow warnings")
for e in errors:
    print("  ERROR  ", e)
for w in warnings:
    print("  warn   ", w)
