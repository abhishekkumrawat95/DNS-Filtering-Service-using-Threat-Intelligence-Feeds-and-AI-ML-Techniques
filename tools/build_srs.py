#!/usr/bin/env python3
"""
Build the Software Requirements Specification for the Threat Intelligence Feed
subsystem and the Monitoring Dashboard.

Task:  DNSF-2 / PLAN-W09-G — "Complete feed/dashboard SRS and assemble
       Presentation II".
Owner: Gayatri Patil — Threat Intelligence & Dashboard Lead.

Outputs
    docs/SRS/SRS_Feed_and_Dashboard_v1.0.docx   (submission artifact)
    docs/SRS/SRS_Feed_and_Dashboard.md          (readable/diffable source)

The document content is declared ONCE as a block list and rendered by two
back-ends, so the .docx and the .md can never disagree.

Usage:  python3 tools/build_srs.py
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "docs", "SRS")
WF = os.path.join(ROOT, "docs", "design", "wireframes")
ST = os.path.join(ROOT, "docs", "design", "storage")
DD = os.path.join(ROOT, "docs", "design")

# ---------------------------------------------------------------------------
# Project constants.
#
# NOTE ON DEPARTMENT: the project's own source documents disagree — the
# authoritative presentation (DNS_Filtering.pdf) title slide and synopsys.pdf
# say "Artificial Intelligence and Data Science", while its Thank-You slide and
# Major_Project_Synopsis.docx say "Computer Science & Engineering". Week 1.pdf
# records the branch as "AI-IBM 4th year". This document follows the title-slide
# form. Change the one constant below if the guide wants the other.
# ---------------------------------------------------------------------------
DEPARTMENT = "Department of Artificial Intelligence and Data Science"
INSTITUTE = "Shri Vaishnav Institute of Information Technology"
UNIVERSITY = "Shri Vaishnav Vidyapeeth Vishwavidyalaya, Indore"
COURSE = "Major Project (BTCS706N)"
PROJECT = ("Domain Name Server (DNS) Filtering Service using Threat "
           "Intelligence Feeds and AI/ML Techniques")
GROUP = "G-15"
GUIDE = "Mr. Amit Dangi"
AUTHOR = "Gayatri Patil (23100BTCSAII14302)"
VERSION = "1.0"
DOC_DATE = "06 October 2026"

MUST, SHOULD, COULD = "Must", "Should", "Could"


# ---------------------------------------------------------------------------
# Requirements
# ---------------------------------------------------------------------------
FEED_REQS = [
    ("FEED-01", "Multi-source feed configuration", MUST,
     "The subsystem shall maintain a registry of indicator sources. Each source "
     "records a stable name, a kind (domain list, hosts file, CSV, STIX/TAXII, "
     "manual), a URL where applicable, a refresh interval, a default indicator "
     "TTL, an enabled flag and a licence/permission note.",
     "Adding, disabling or re-scheduling a source requires a configuration change "
     "only — no code change. A disabled source is excluded from both refresh and "
     "lookup."),

    ("FEED-02", "Format parsers", MUST,
     "The subsystem shall parse newline-delimited domain lists, hosts-file "
     "format, CSV with a configurable domain column, and STIX 2.1 bundles "
     "containing indicator SDOs with domain-name patterns.",
     "Each parser has unit tests over a committed fixture file. Malformed lines "
     "are counted and skipped; a malformed line never aborts an ingestion run."),

    ("FEED-03", "Domain normalisation", MUST,
     "Every ingested value shall be normalised before storage: lowercased; "
     "scheme, port, path, leading \"*.\" and trailing dot removed; IDNA/punycode "
     "encoded; validated against domain label rules. The reversed-label form "
     "(com.example.www) shall be stored alongside.",
     "A documented input/output case table passes as unit tests — including "
     "\"Example.COM.\", \"http://example.com/path\" and \"*.example.com\" all "
     "normalising to example.com. Values that are not valid domain names are "
     "rejected and counted."),

    ("FEED-04", "Deduplication with provenance", MUST,
     "A domain reported by several sources shall be stored once. Every "
     "contributing source shall be recorded separately, with that source's own "
     "identifier and asserted confidence.",
     "Ingesting the same domain from three feeds produces exactly one indicator "
     "row and three provenance rows. Removing one source does not remove the "
     "indicator while another source still asserts it."),

    ("FEED-05", "Indicator metadata", MUST,
     "Each indicator shall carry threat type, confidence, first-seen, last-seen, "
     "validity window and a subdomain-matching flag.",
     "Confidence is the maximum asserted across contributing sources. last_seen "
     "advances whenever any source reconfirms the indicator in a later run."),

    ("FEED-06", "Expiry and deactivation", MUST,
     "The subsystem shall honour a feed-declared expiry, and otherwise apply the "
     "source's default TTL. Expired indicators shall be deactivated, never "
     "deleted.",
     "An expired indicator stops matching new queries within one refresh cycle, "
     "remains visible under the dashboard's Expired tab, and can still explain a "
     "block recorded while it was active."),

    ("FEED-07", "Allowlist precedence", MUST,
     "An allowlist shall be evaluated before any blocklist, feed or model "
     "result. Entries support exact and suffix matching, an optional client "
     "scope, a mandatory reason and a recorded owner.",
     "A domain present on both the allowlist and a blocklist resolves normally "
     "and is logged with reason_code = 'allowlist'. An expired allowlist entry "
     "stops overriding."),

    ("FEED-08", "Scheduled refresh", MUST,
     "Each source shall refresh on its own interval, using conditional requests "
     "(ETag / If-Modified-Since) where the server supports them.",
     "A source returning HTTP 304 completes the run without rewriting indicator "
     "rows, and the run is logged as successful with zero added/updated counts."),

    ("FEED-09", "STIX 2.1 / TAXII 2.1 client", MUST,
     "The subsystem shall consume a TAXII 2.1 service: discovery, API root, "
     "collection enumeration, and object polling filtered by added_after, "
     "following pagination to completion. Domain-name patterns shall be "
     "extracted from STIX indicator objects.",
     "Against a documented TAXII test server, a multi-page collection is fully "
     "ingested; a second poll using added_after retrieves only objects added "
     "since the first. The STIX id of each object is retained for provenance."),

    ("FEED-10", "Resilient failure handling", MUST,
     "Transient failures shall be retried with exponential backoff. On "
     "persistent failure the last good snapshot shall continue to serve lookups "
     "and the source shall be marked degraded. A failed refresh shall never "
     "empty or partially corrupt the indicator store.",
     "With a source forced to return HTTP 503, lookups continue to use the "
     "previous snapshot, the source shows as degraded, and the run is recorded "
     "as failed with the HTTP status and error text."),

    ("FEED-11", "Lookup interface", MUST,
     "The subsystem shall expose a synchronous, in-process lookup returning a "
     "decision object: action, reason code, matched indicator id, contributing "
     "source, confidence and the pattern that matched. Matching covers the exact "
     "name and, where enabled, parent domains.",
     "a.b.evil.example matches an indicator for evil.example when subdomain "
     "matching is enabled, and the most specific match wins. The call performs "
     "no network I/O."),

    ("FEED-12", "Synchronisation audit trail", SHOULD,
     "Every refresh attempt shall be recorded with start and finish times, "
     "status, added/updated/expired counts, HTTP status and error text.",
     "The feed-health screen is rendered entirely from the audit trail and the "
     "source registry, with no additional bookkeeping."),

    ("FEED-13", "Source permission record", MUST,
     "Every configured source shall carry a licence/permission note. Only "
     "sources whose terms permit this academic use may be enabled, and feed "
     "contents shall not be redistributed in the project repository.",
     "Appendix C lists each candidate source with its licence status and the "
     "enable/do-not-enable decision, dated and signed off by the guide."),

    ("FEED-14", "Manual indicator entry", COULD,
     "An authenticated analyst shall be able to add or withdraw an indicator "
     "manually, with a mandatory reason.",
     "A manual indicator behaves identically to a feed indicator in lookup and "
     "is attributed to the 'manual' source with the analyst's identity."),
]

DASH_REQS = [
    ("DASH-01", "Query log view", MUST,
     "The dashboard shall list resolver decisions newest-first, showing "
     "timestamp, source IP, queried domain, query type, transport, action, "
     "reason, model score where applicable, and latency.",
     "Every column is populated from query_log alone. Wireframe W-02 is the "
     "reference layout."),

    ("DASH-02", "Filtering", MUST,
     "The query log shall be filterable by time range, action, reason code, "
     "source IP and a domain substring, in any combination.",
     "Each filter maps to an indexed predicate; a combined filter over a "
     "10-million-row log returns within the NFR-04 budget."),

    ("DASH-03", "Summary statistics", MUST,
     "An overview screen shall show total queries, blocked count and block rate, "
     "unique source IPs, active indicator count, feed health, a traffic-vs-blocks "
     "time series, a breakdown of blocks by deciding layer, top blocked domains "
     "and top source IPs.",
     "All figures derive from query_log and the indicator store for the selected "
     "time range. Wireframe W-01 is the reference layout."),

    ("DASH-04", "Source-IP attribution", MUST,
     "Selecting a source IP shall show every malicious domain that host queried, "
     "with category, deciding layer, indicator source, first/last seen and hit "
     "count, plus a block-activity timeline.",
     "This directly satisfies project requirement 10 (\"malicious domains and the "
     "source IPs that generated those queries\"). Wireframe W-03 is the reference "
     "layout."),

    ("DASH-05", "Indicator browser", MUST,
     "Analysts shall be able to search and filter the indicator store by domain "
     "pattern, source, threat type and status, and inspect one indicator's full "
     "provenance including the originating STIX object where available.",
     "A domain contributed by three feeds shows all three with their add times. "
     "Wireframe W-04 is the reference layout."),

    ("DASH-06", "Feed health view", MUST,
     "The dashboard shall show per-source status, last sync time, indicator "
     "count, schedule, and a synchronisation history with errors.",
     "A degraded source is visually distinct and states that the last good "
     "snapshot is still serving. Wireframe W-05 is the reference layout."),

    ("DASH-07", "Export", SHOULD,
     "The current filtered view shall be exportable as CSV and JSON, including "
     "the filter definition and generation timestamp.",
     "An exported file reproduces exactly the rows shown, and records which "
     "filter produced it."),

    ("DASH-08", "Passive analysis view", MUST,
     "The dashboard shall accept a PCAP or Zeek TSV capture, run the same feed "
     "and model checks offline, and present per-run findings.",
     "A finding reports what the live path would have decided. No domain from a "
     "capture is ever resolved. Wireframe W-06 is the reference layout."),

    ("DASH-09", "Near-real-time refresh", SHOULD,
     "Live views shall refresh automatically at a configurable interval not "
     "exceeding ten seconds, without losing the analyst's filter or scroll "
     "position.",
     "Observed by demonstration against a running resolver."),

    ("DASH-10", "Safe rendering of hostile data", MUST,
     "Domain names originating from threat data or captures shall be rendered as "
     "inert text: never hyperlinked, never auto-resolved, never fetched, and "
     "escaped so they cannot inject markup. Export may optionally defang.",
     "A crafted indicator containing HTML or a URL renders as literal text; no "
     "outbound request is made by the browser or server when it is displayed."),

    ("DASH-11", "Retention and summarisation", SHOULD,
     "Raw query log rows shall be retained for a configurable window (default 30 "
     "days) and rolled into daily summaries before deletion.",
     "Summary counts for a day survive deletion of that day's raw rows."),

    ("DASH-12", "Access control", SHOULD,
     "The dashboard shall be read-only by default. Mutating actions — allowlist "
     "edits, manual indicators, forced refresh — shall require an authenticated "
     "session and shall be recorded with the acting identity.",
     "An unauthenticated session can view but cannot mutate; every mutation "
     "appears in an audit record."),
]

NFRS = [
    ("NFR-01", "Lookup latency",
     "A feed lookup shall add no more than 1 ms at the 95th percentile to the "
     "resolver's query path, as its contribution to the project-level target of "
     "under 100 ms average end-to-end resolution.",
     "Target. Not yet measured — see Limitation L2."),
    ("NFR-02", "Indicator capacity",
     "The store shall hold at least 1,000,000 active indicators on the specified "
     "16 GB development machine without exceeding the latency budget.",
     "Target. Sizing estimate only."),
    ("NFR-03", "Ingestion throughput",
     "A one-million-line domain list shall be normalised, deduplicated and "
     "committed within 60 s.", "Target."),
    ("NFR-04", "Dashboard responsiveness",
     "A filtered query-log page shall render within 2 s over a 10-million-row "
     "log on the development machine.", "Target."),
    ("NFR-05", "Lookup availability",
     "A feed outage, however prolonged, shall not prevent DNS resolution; the "
     "last good snapshot continues to serve.",
     "Verifiable by fault injection (FEED-10)."),
    ("NFR-06", "Operational safety",
     "No component shall resolve, fetch or execute content from a domain under "
     "analysis. Malware-adjacent testing shall occur only in the isolated VM lab "
     "described in the synopsis.", "Binding constraint."),
    ("NFR-07", "Legal and licensing",
     "Only threat-intelligence sources whose terms permit this academic use "
     "shall be enabled, and feed contents shall not be committed to the "
     "repository or redistributed.", "Binding constraint (FEED-13)."),
    ("NFR-08", "Reproducibility",
     "Given the same input snapshot, ingestion shall produce an identical "
     "indicator store, so that results quoted in the report can be regenerated.",
     "Required for the manuscripts."),
    ("NFR-09", "Portability",
     "The schema shall target SQLite for development while remaining portable to "
     "PostgreSQL; no SQLite-only construct may be load-bearing.",
     "Verified by inspection of the DDL."),
    ("NFR-10", "Maintainability",
     "Feed parsers shall be pluggable behind one interface so a new format is "
     "added without altering ingestion, storage or lookup.",
     "Verified by adding a parser in a test."),
]

TRACE = [
    ("Project requirement 2 — blacklists and threat-intelligence feeds with "
     "STIX/TAXII support",
     "FEED-01 … FEED-14", "Synopsis §3; synopsis deck slides 9, 12",
     "Ref [10] arXiv:2406.13543 (STIX/TAXII)"),
    ("Project requirement 5 — allow benign domains to resolve",
     "FEED-07, FEED-11", "Synopsis §3; synopsis deck slide 9", "—"),
    ("Project requirement 7 — scalable, average lookup under 100 ms",
     "NFR-01, NFR-02, NFR-03", "Synopsis §6; synopsis deck slides 11, 18",
     "Ref [6] arXiv:2512.09565 (0.041 ms/sample inference)"),
    ("Project requirement 9 — passive analysis of PCAP / Zeek TSV",
     "DASH-08", "Synopsis §3; synopsis deck slide 13",
     "Ref [5] arXiv:2505.22220 (metadata-sequence analysis)"),
    ("Project requirement 10 — web interface showing malicious domains and the "
     "source IPs that generated those queries",
     "DASH-01 … DASH-07, DASH-09 … DASH-12", "Synopsis §3; synopsis deck slides 9, 11, 17",
     "—"),
    ("Project requirements 1, 3, 4, 6, 8 — resolver, DGA/tunnelling models, "
     "transports, caching",
     "Out of scope here; consumed via interfaces IF-1 … IF-3",
     "Companion SRS: PLAN-W09-S (resolver), PLAN-W09-A (detection)", "—"),
]

VERIFICATION = [
    ("Unit test", "FEED-02, FEED-03, FEED-04, FEED-05, FEED-11, NFR-10",
     "pytest suite with committed fixtures; no network access."),
    ("Integration test", "FEED-06, FEED-07, FEED-08, FEED-09, FEED-12",
     "Local TAXII test server plus a static file server; asserts store state "
     "after successive runs."),
    ("Fault injection", "FEED-10, NFR-05",
     "Source forced to 503 / timeout / truncated body; asserts last good "
     "snapshot still serves."),
    ("Benchmark", "NFR-01, NFR-02, NFR-03, NFR-04",
     "Scripted load over a synthetic indicator set and synthetic query log; "
     "reports p50/p95 with the hardware stated."),
    ("Demonstration", "DASH-01 … DASH-09",
     "Walkthrough against the running system, recorded as screenshots for the "
     "report (PLAN-W13-G)."),
    ("Inspection / review", "FEED-01, FEED-13, DASH-10, DASH-12, NFR-06 … NFR-09",
     "Guide review and peer review by the two teammates; recorded in the weekly "
     "report."),
]

LIMITS = [
    ("L1", "Nothing in this document is built yet.",
     "Version 1.0 is a specification. No part of the feed subsystem, the "
     "indicator store or the dashboard has been implemented, populated, "
     "measured or tested. Implementation begins with PLAN-W10-G."),
    ("L2", "All performance figures are targets, not measurements.",
     "NFR-01 to NFR-04 are derived from the project proposal and from the "
     "literature cited in the synopsis. They have not been reproduced on this "
     "project's own code or hardware and must not be quoted as results."),
    ("L3", "Feed selection is not finalised.",
     "Appendix C lists candidate sources, but no licence has been verified and "
     "no source has been approved. FEED-13 blocks enabling any of them until "
     "that review is done and recorded."),
    ("L4", "TAXII test endpoint not yet confirmed.",
     "FEED-09 assumes an accessible TAXII 2.1 service. No public endpoint has "
     "been confirmed available for this project; the fallback is a documented "
     "local test server, which must be set up before FEED-09 can be verified."),
    ("L5", "The query_log contract is not yet agreed with the resolver owner.",
     "query_log is written by the resolver (PLAN-W10-S, Saksham Pathak). The "
     "column set in §6 is a proposal from this subsystem's side and requires "
     "his sign-off before either side codes against it."),
    ("L6", "The model-score contract is not yet agreed with the detection owner.",
     "model_name and model_score mirror the predict() contract in PLAN-W10-A "
     "(Abhishek Kumrawat). The field names and score range here are a proposal "
     "pending his sign-off."),
    ("L7", "Presentation II timing.",
     "The official Presentation-II window (21–28 September 2026, schedule row 5) "
     "has passed as of this document's date. Appendix B is prepared as the "
     "content pack for the actual assigned slot. The slot must be confirmed with "
     "the project coordinator rather than assumed."),
    ("L8", "Retention default is an assumption.",
     "The 30-day raw-log retention and the volume estimate behind it are "
     "planning assumptions, not a measured workload."),
    ("L9", "Wireframes are mid-fidelity and use fixture data.",
     "Appendix A fixes layout, information hierarchy and interaction, not visual "
     "styling. Every number and domain shown is illustrative; example domains use "
     "reserved TLDs (.example / .test / .invalid) and example hosts use RFC 1918 "
     "addresses."),
    ("L10", "Cited paper metrics were not re-validated here.",
     "Figures attributed to the ten project papers are carried over from the "
     "existing project documents. They should be checked against the source PDFs "
     "before being repeated in the manuscripts (this is task SETUP-03)."),
]

GLOSSARY = [
    ("Allowlist", "Domains explicitly permitted, overriding every block source."),
    ("DGA", "Domain Generation Algorithm — malware technique that generates many "
            "pseudo-random domains so blocklists cannot keep up."),
    ("DoH / DoT / DTLS", "DNS over HTTPS / over TLS / over DTLS — encrypted DNS "
                         "transports."),
    ("eTLD+1", "The registrable domain, one label below the effective top-level "
               "domain, determined using the Public Suffix List."),
    ("IoC / Indicator", "Indicator of Compromise — here, a domain name believed "
                        "malicious."),
    ("Provenance", "The record of which source asserted an indicator, and when."),
    ("PCAP", "Packet capture file format."),
    ("Sinkhole", "Answering a blocked query with a controlled address instead of "
                 "the real one."),
    ("STIX", "Structured Threat Information eXpression — OASIS format for "
             "machine-readable threat intelligence."),
    ("TAXII", "Trusted Automated eXchange of Intelligence Information — OASIS "
              "transport protocol for sharing STIX."),
    ("TTL", "Time to live — here, how long an indicator stays enforceable."),
    ("Zeek TSV", "Tab-separated log output from the Zeek network monitor "
                 "(dns.log)."),
]

FEEDS_APPENDIX = [
    ("Public aggregated domain blocklist", "domain_list",
     "Not verified", "Candidate — do not enable until FEED-13 review"),
    ("Community phishing feed", "csv",
     "Not verified", "Candidate — do not enable until FEED-13 review"),
    ("Hosts-file style blocklist", "hosts",
     "Not verified", "Candidate — do not enable until FEED-13 review"),
    ("Malware-domain tracker", "domain_list",
     "Not verified", "Candidate — do not enable until FEED-13 review"),
    ("TAXII 2.1 interoperability / test collection", "stix_taxii",
     "Not verified", "Needed for FEED-09 verification (see L4)"),
    ("Public Suffix List (supporting data, not a threat feed)", "support",
     "Not verified", "Required for correct eTLD+1 handling in FEED-03"),
    ("Local manual entries", "manual",
     "N/A — created by the team", "Enable; the only source usable today"),
]

PRESENTATION_II = [
    ("1", "Title and team",
     "Project title, group G-15, the three members with their lead roles, and "
     "the guide. Open by saying plainly that this is a design presentation: "
     "nothing has been implemented, every performance number is a target, and "
     "every dashboard figure is invented fixture data. Section 9 of this SRS "
     "records all ten limitations.",
     "Deck slide 1; \u00a79"),
    ("2", "Feed subsystem requirements",
     "FEED-01 to FEED-14 on one slide, two columns. Expand the five that carry "
     "design weight: FEED-03 normalisation, FEED-04 dedup with provenance, "
     "FEED-07 allowlist precedence, FEED-09 STIX/TAXII, FEED-10 last-good "
     "snapshot on failure. Say that no feed licence is cleared yet (L3) and no "
     "TAXII endpoint is confirmed (L4).",
     "\u00a74.1; \u00a79 / L3, L4"),
    ("3", "Dashboard requirements",
     "DASH-01 to DASH-12 on one slide, two columns, anchored on DASH-04 "
     "source-IP attribution because that is point 10 of the project brief. "
     "Note DASH-10: hostile domains render as inert text, never as links. The "
     "query-log column contract with Saksham is still unsigned (L5).",
     "\u00a74.2; \u00a77; \u00a79 / L5"),
    ("4", "Non-functional requirements",
     "The four measurable targets NFR-01 to NFR-04 as headline cards, then the "
     "six binding constraints NFR-05 to NFR-10. Say the word \"target\" out "
     "loud for all four: none has been measured (L2). NFR-01 is our \u22641 ms "
     "slice of the project-level <100 ms budget, and its feasibility rests on "
     "the reversed-domain index, not on optimism.",
     "\u00a75; \u00a79 / L2"),
    ("5", "Conceptual design \u2014 architecture and data model",
     "Context diagram and ER diagram side by side. Five components, three "
     "owners, interfaces IF-1 to IF-6; IF-1 is in-process, so a lookup costs no "
     "network hop. Then the three design decisions: reversed domain storage "
     "turns a suffix match into an indexed prefix scan, dedup keeps one "
     "indicator row with one provenance row per source, and expiry deactivates "
     "rather than deletes so an old block stays explainable. State the "
     "query-log retention figure as a chosen assumption (L8).",
     "Appendix A, Figures A-1 and A-2; \u00a73.2; \u00a79 / L8"),
    ("6", "Conceptual design \u2014 dashboard wireframes",
     "All six screens W-01 to W-06 in one grid with the requirement each "
     "satisfies. Walk W-01 overview, W-02 query log, W-03 source-IP detail. "
     "Every number on every screen is illustrative fixture data (L9) and every "
     "domain uses a reserved TLD so nothing real is implicated.",
     "Appendix A, Figures A-3 to A-8; \u00a74.2; \u00a79 / L9"),
    ("7", "Progress of Paper I",
     "Ten papers, all published after 2021, in four themes: DGA detection, DNS "
     "tunnelling, encrypted DNS, and STIX/TAXII. Then the research gap the "
     "paper argues \u2014 feeds and models are almost always evaluated "
     "separately, and no paper in the set evaluates one resolver running both "
     "in a single decision path that records which layer decided. Close with an "
     "honest done / in-progress / not-started split. All ten are arXiv "
     "preprints and their metrics have not been re-validated (L10).",
     "Appendix D; \u00a79 / L10"),
    ("8", "Thank you and asks of the guide",
     "Close with three specific asks: sign this SRS so v1.0 becomes the "
     "baseline, approve one threat-intelligence source under FEED-13 so "
     "ingestion can legally begin, and confirm the actual Presentation-II slot "
     "with the coordinator because the scheduled window has passed (L7).",
     "Deck slide 8; Appendix C; \u00a79 / L7"),
]


# ---------------------------------------------------------------------------
# Document (single source of truth; rendered to .docx and .md)
# ---------------------------------------------------------------------------
def build_blocks():
    B: list[tuple] = []
    a = B.append

    a(("title", "SOFTWARE REQUIREMENTS SPECIFICATION"))
    a(("subtitle", "Threat Intelligence Feed Subsystem and Monitoring Dashboard"))
    a(("meta", None))

    a(("status", [
        "This document is a DESIGN SPECIFICATION, not a progress report.",
        "As of version 1.0 no part of the feed subsystem, the indicator store or "
        "the dashboard has been implemented, populated, measured or tested. "
        "Every performance figure is a target; every number and domain in the "
        "wireframes is illustrative fixture data. Section 9 lists the "
        "limitations and the open dependencies in full.",
    ]))

    a(("toc", None))

    # ---- 1
    a(("h1", "1. Introduction"))
    a(("h2", "1.1 Purpose"))
    a(("p",
       "This Software Requirements Specification defines the requirements for two "
       "of the five components of the DNS Filtering Service: the Threat "
       "Intelligence Feed subsystem and the Monitoring Dashboard. Both are owned "
       "by Gayatri Patil, Threat Intelligence and Dashboard Lead."))
    a(("p",
       "It is written for the project guide and the internal and external "
       "examiners, and for the two teammates who build against its interfaces. It "
       "is the requirements input to Review-II (academic schedule row 6, 12–18 "
       "October 2026) and the basis for the design chapters of the project report."))

    a(("h2", "1.2 Scope"))
    a(("p", "In scope:"))
    a(("bullets", [
        "Ingesting domain indicators from blocklists and from STIX 2.1 / TAXII "
        "2.1 threat-intelligence services.",
        "Normalising, deduplicating, dating, expiring and storing those "
        "indicators together with their provenance.",
        "An allowlist that overrides every block source.",
        "A fast, in-process lookup the resolver calls on every query.",
        "Persisting resolver decisions and presenting them through a web "
        "dashboard, including attribution of malicious domains to the source IPs "
        "that asked for them.",
        "Presenting the results of offline PCAP / Zeek analysis runs.",
    ]))
    a(("p", "Out of scope (specified by teammates, consumed here through "
            "interfaces):"))
    a(("bullets", [
        "The DNS resolver itself and its UDP, DTLS and DoH transports, its cache "
        "and its sinkhole responses — PLAN-W09-S / PLAN-W10-S, Saksham Pathak.",
        "The DGA classifier and the DNS-tunnelling detector, their training, "
        "datasets and evaluation — PLAN-W09-A / PLAN-W10-A, Abhishek Kumrawat.",
        "The parsing of PCAP and Zeek files; this subsystem consumes the parsed "
        "records and displays the findings.",
    ]))

    a(("h2", "1.3 Definitions and abbreviations"))
    a(("deftable", GLOSSARY))

    a(("h2", "1.4 References"))
    a(("numbered", [
        "Project synopsis — \"Domain Name Server (DNS) Filtering Service using "
        "Threat Intelligence Feeds and AI/ML Techniques\", JUL–DEC 2026 "
        "(synopsys.pdf).",
        "Major Project Synopsis Presentation, 19 slides (DNS_Filtering.pdf) — the "
        "authoritative statement of project scope.",
        "SVVV / SVIIT, Project (BTCS706N / BTIT706N) Academic Schedule, notice "
        "dated 10 August 2026.",
        "SVVV / SVIIT, Mandatory Submission of Two Project Based Research Papers "
        "— Instructions, notice dated 10 August 2026.",
        "Weekly Progress Report template, BTCS706N syllabus document, 16 July 2026.",
        "OASIS, STIX Version 2.1 and TAXII Version 2.1, OASIS Standards.",
        "P. Mockapetris, RFC 1034 / RFC 1035, Domain Names — Concepts and "
        "Facilities / Implementation and Specification.",
        "Project reference [10], \"Towards Cyber Threat Intelligence for the "
        "IoT\", arXiv:2406.13543, 2024 — STIX/TAXII basis for automated feed "
        "ingestion.",
        "Project reference [6], \"From Graphs to Gates: DNS-HyXNet\", "
        "arXiv:2512.09565, 2025 — basis for the millisecond-scale inference "
        "assumption behind NFR-01.",
        "Project reference [5], \"Domainator\", arXiv:2505.22220, 2025 — "
        "metadata-sequence analysis informing the passive-analysis view.",
    ]))

    a(("h2", "1.5 Document overview"))
    a(("p",
       "Section 2 places the two subsystems in the wider system and states the "
       "assumptions they rest on. Section 3 defines the external interfaces. "
       "Section 4 lists the functional requirements and Section 5 the "
       "non-functional ones. Section 6 presents the storage concept. Section 7 "
       "traces requirements back to the project brief and Section 8 states how "
       "each will be verified. Section 9 records limitations and open issues. The "
       "appendices hold the wireframes, the Presentation-II content pack and the "
       "feed licence register."))

    # ---- 2
    a(("h1", "2. Overall description"))
    a(("h2", "2.1 Product perspective"))
    a(("p",
       "The DNS Filtering Service is a resolver that decides, for every incoming "
       "query, whether to answer it. The decision passes through four stages: "
       "cache, then allowlist and threat-intelligence lookup, then the machine "
       "learning detectors, then forwarding upstream. The two subsystems "
       "specified here supply the second stage and the entire observability "
       "surface."))
    a(("p",
       "The feed subsystem is a library plus a background scheduler. It is not a "
       "network service: the resolver calls it in-process, so a feed lookup costs "
       "no network round trip. The dashboard is a separate read-mostly web "
       "application over the same store."))
    a(("p",
       "Figure A-1 in Appendix A gives the full context diagram, with every "
       "component shaded by owner and each interface labelled IF-1 to IF-6. In "
       "summary: the resolver calls this subsystem at stage 2 of its pipeline "
       "(IF-1) and writes one query_log row per decision (IF-2); the feed "
       "subsystem refreshes itself from external blocklists and TAXII services "
       "(IF-4, IF-5); the passive analyser writes findings through the same "
       "vocabulary (IF-6); and the dashboard reads the store."))

    a(("h2", "2.2 Product functions"))
    a(("bullets", [
        "Keep an accurate, dated, deduplicated set of malicious domains drawn "
        "from several sources.",
        "Answer \"is this domain blocked, and why?\" fast enough to sit on the "
        "query path.",
        "Let an analyst override any block, deliberately and accountably.",
        "Record every decision and make it explainable afterwards.",
        "Attribute malicious lookups to the host that made them.",
        "Apply the same checks to captured traffic as to live traffic.",
    ]))

    a(("h2", "2.3 User classes"))
    a(("table", {
        "cols": ["User class", "Characteristics and needs"],
        "widths": [4.2, 11.8],
        "rows": [
            ["Security / network analyst",
             "Primary user. Needs to see what was blocked, for whom, and why; to "
             "trace an infected host; and to clear a false positive quickly."],
            ["Administrator",
             "Configures sources and schedules, reviews feed health, manages the "
             "allowlist, and is accountable for the licence decisions in FEED-13."],
            ["Researcher",
             "Uses the passive mode over captures and exports data for analysis; "
             "needs reproducibility (NFR-08) more than live speed."],
            ["Guide and examiners",
             "Need to see that requirements are traceable, that claims are "
             "evidenced, and that limitations are stated honestly."],
        ]}))

    a(("h2", "2.4 Operating environment"))
    a(("p",
       "Python 3.10+ on Linux for development and deployment, as stated in the "
       "synopsis. SQLite for the development store, with the schema kept portable "
       "to PostgreSQL. Flask serves the dashboard. The development machine is the "
       "8-core / 16 GB configuration in the synopsis hardware requirements; any "
       "malware-adjacent testing happens only in the isolated VM lab."))

    a(("h2", "2.5 Design and implementation constraints"))
    a(("bullets", [
        "The lookup runs on the resolver's hot path, so it must be in-process, "
        "synchronous and allocation-light (NFR-01).",
        "A feed outage must never degrade resolution (NFR-05); correctness of "
        "availability outranks freshness of indicators.",
        "Only licence-cleared sources may be enabled, and no feed content may be "
        "committed to the repository (FEED-13, NFR-07).",
        "The system handles hostile strings by definition; everything rendered or "
        "exported is treated as untrusted input (DASH-10).",
        "The academic calendar is a hard constraint: Review-II is 12–18 October "
        "2026 and the report and manuscripts are due 12–15 November 2026.",
    ]))

    a(("h2", "2.6 Assumptions and dependencies"))
    a(("p",
       "These are stated explicitly because three of them are not yet agreed, and "
       "the schedule depends on them:"))
    a(("table", {
        "cols": ["#", "Assumption or dependency", "Status"],
        "widths": [1.2, 10.3, 4.5],
        "rows": [
            ["A1", "The resolver writes one query_log row per decision, with the "
                   "columns in §6.", "Proposed; awaiting sign-off from PLAN-W10-S "
                                     "(Saksham). See L5."],
            ["A2", "The detectors expose a predict-style call returning a label, "
                   "a score in [0,1] and a model version.",
             "Proposed; awaiting sign-off from PLAN-W10-A (Abhishek). See L6."],
            ["A3", "At least one domain blocklist is licence-cleared for this use.",
             "Not yet true. Blocks PLAN-W10-G. See L3."],
            ["A4", "A reachable TAXII 2.1 endpoint, public or local, exists for "
                   "testing.", "Not yet confirmed. See L4."],
            ["A5", "Captures used in passive mode are lawfully obtained from the "
                   "team's own lab network.", "Accepted constraint."],
            ["A6", "Indicator volume stays within roughly one million active "
                   "domains.", "Planning assumption behind NFR-02."],
        ]}))

    # ---- 3
    a(("h1", "3. External interface requirements"))
    a(("h2", "3.1 User interfaces"))
    a(("p",
       "Six screens are specified, given in full in Appendix A: overview (W-01), "
       "query log (W-02), source-IP attribution (W-03), indicator store and "
       "allowlist (W-04), feed health (W-05) and passive analysis (W-06). The "
       "wireframes define layout, information hierarchy and interaction; visual "
       "styling is deliberately left open."))

    a(("h2", "3.2 Software interfaces"))
    a(("table", {
        "cols": ["ID", "Interface", "Direction", "Contract"],
        "widths": [1.2, 3.6, 2.6, 8.6],
        "rows": [
            ["IF-1", "Resolver → feed lookup", "inbound call",
             "lookup(domain) returns action, reason_code, indicator_id, source, "
             "confidence, matched_pattern. Synchronous, in-process, no network "
             "I/O, no exceptions on the hot path."],
            ["IF-2", "Resolver → query log", "inbound write",
             "One row per decision using the §6 column set. Append-only. The "
             "writer owns correctness of ts, client_ip, action and latency_ms."],
            ["IF-3", "Detectors → query log fields", "inbound data",
             "model_name and model_score populated when a model decided; NULL "
             "otherwise. Score range [0,1]."],
            ["IF-4", "Feed subsystem → TAXII server", "outbound HTTPS",
             "TAXII 2.1: discovery, API root, collections, objects with "
             "added_after and pagination. Media type "
             "application/taxii+json;version=2.1."],
            ["IF-5", "Feed subsystem → blocklist host", "outbound HTTPS",
             "GET with ETag / If-Modified-Since; 304 handled as success."],
            ["IF-6", "Passive analyser → findings", "inbound write",
             "One passive_run row plus aggregated passive_finding rows, reusing "
             "the same reason-code vocabulary as the live path."],
        ]}))

    a(("h2", "3.3 Communications interfaces"))
    a(("p",
       "All outbound feed traffic uses HTTPS with certificate verification "
       "enabled, a configured timeout and a bounded retry policy. The dashboard "
       "is served over HTTP locally and must be placed behind TLS in any "
       "deployment beyond the lab."))

    # ---- 4
    a(("h1", "4. Functional requirements"))
    a(("p",
       "Priorities follow MoSCoW: Must is required for the project to meet its "
       "stated brief, Should is required for a complete submission, Could is "
       "desirable if time allows. Each requirement states the acceptance "
       "criterion that will be used to verify it (Section 8)."))
    a(("h2", "4.1 Threat Intelligence Feed subsystem"))
    a(("reqtable", FEED_REQS))
    a(("h2", "4.2 Monitoring Dashboard"))
    a(("reqtable", DASH_REQS))

    # ---- 5
    a(("h1", "5. Non-functional requirements"))
    a(("p",
       "Every figure below is a design target. None has been measured; see "
       "limitation L2."))
    a(("table", {
        "cols": ["ID", "Attribute", "Requirement", "Basis"],
        "widths": [1.5, 2.8, 8.2, 3.5],
        "rows": [[i, n, r, b] for i, n, r, b in NFRS]}))

    # ---- 6
    a(("h1", "6. Storage concept"))
    a(("h2", "6.1 Conceptual model"))
    a(("p",
       "Eight entities cover both subsystems. Four concerns are kept deliberately "
       "separate: where an indicator came from (feed_source, indicator_source), "
       "what is currently believed malicious (indicator), what the resolver "
       "actually did (query_log), and what offline analysis found (passive_run, "
       "passive_finding). The allowlist stands apart because it is an "
       "evaluation-order rule, not a kind of indicator. The full diagram is "
       "Figure A-8 in Appendix A."))

    a(("h2", "6.2 Design decisions worth defending in the viva"))
    a(("table", {
        "cols": ["Decision", "Reason"],
        "widths": [4.6, 11.4],
        "rows": [
            ["Store the reversed domain (com.example.www) next to the domain.",
             "\"Block this domain and everything under it\" becomes an indexed "
             "prefix scan rather than a full table scan or a suffix LIKE, which "
             "no index can serve. This is the single change that makes NFR-01 "
             "plausible at a million indicators."],
            ["Deduplicate into one indicator row, but keep a provenance row per "
             "source.",
             "Deduplication is what keeps the store small enough to stay in "
             "memory; provenance is what lets an analyst answer \"which feed said "
             "so?\" and lets one source be withdrawn without losing the indicator."],
            ["Expire by deactivating, never deleting.",
             "A block recorded last week must stay explainable this week. "
             "Deleting the indicator would orphan the log row and destroy the "
             "audit trail."],
            ["Keep the allowlist in its own table, checked before any lookup.",
             "Precedence becomes a property of the algorithm rather than of the "
             "data, so it cannot be accidentally defeated by a higher-confidence "
             "indicator."],
            ["One wide query_log table rather than normalised event tables.",
             "Every dashboard view is a filter or an aggregate over one table, so "
             "reads need no joins on the hot path. The cost is controlled "
             "redundancy, which the retention job (DASH-11) bounds."],
            ["ISO-8601 UTC strings for time in SQLite.",
             "SQLite has no datetime type; ISO-8601 sorts lexicographically, so "
             "ordinary indexes serve range scans correctly, and the same column "
             "maps to TIMESTAMPTZ in PostgreSQL."],
        ]}))

    a(("h2", "6.3 Physical schema"))
    a(("p",
       "The executable DDL is maintained at docs/design/storage/schema.sql and is "
       "generated from the same model as the diagram, so the two cannot drift. It "
       "has been checked by executing it against an in-memory SQLite database: "
       "eight tables, three views and twelve indexes are created without error. "
       "That check proves the SQL is valid; it proves nothing about performance."))

    a(("h2", "6.4 Query patterns and indexing"))
    a(("table", {
        "cols": ["Access path", "Serving index", "Where used"],
        "widths": [6.0, 5.2, 4.8],
        "rows": [
            ["Exact domain lookup", "indicator.domain (unique)", "FEED-11"],
            ["Parent-domain / subdomain match",
             "idx_indicator_reversed (prefix scan)", "FEED-11"],
            ["Active, unexpired indicators only", "idx_indicator_active",
             "FEED-06, FEED-11"],
            ["Query log newest-first", "idx_qlog_ts", "DASH-01"],
            ["Everything one host asked for", "idx_qlog_client_ts", "DASH-04"],
            ["Blocked events in a time range", "idx_qlog_action_ts", "DASH-02/03"],
            ["Latest run per feed", "idx_syncrun_source", "DASH-06"],
        ]}))

    a(("h2", "6.5 Volume and retention"))
    a(("p",
       "At an assumed sustained 200 queries per second, a day of lab traffic is "
       "roughly 17 million query_log rows. Raw rows are therefore kept for a "
       "configurable window, 30 days by default, and rolled into daily summaries "
       "before deletion (DASH-11). Both the rate and the window are planning "
       "assumptions; see L8."))

    # ---- 7
    a(("h1", "7. Requirements traceability"))
    a(("p",
       "Every requirement in this document exists because the project brief asks "
       "for it. The reverse mapping is given below; the brief's numbering is the "
       "ten-point list in the project handoff."))
    a(("table", {
        "cols": ["Project requirement", "Satisfied by", "Source document",
                 "Literature support"],
        "widths": [5.2, 3.6, 3.8, 3.4],
        "rows": [list(r) for r in TRACE]}))

    # ---- 8
    a(("h1", "8. Verification plan"))
    a(("p",
       "No requirement is considered met until the stated evidence exists and has "
       "been reviewed. A due date passing is not evidence."))
    a(("table", {
        "cols": ["Method", "Requirements", "Evidence produced"],
        "widths": [3.0, 5.6, 7.4],
        "rows": [list(r) for r in VERIFICATION]}))

    # ---- 9
    a(("h1", "9. Limitations and open issues"))
    a(("p",
       "This section exists so that nothing in this document is read as a claim "
       "of completed work."))
    a(("limtable", LIMITS))

    a(("h2", "9.1 What has to happen next"))
    a(("table", {
        "cols": ["Action", "Owner", "Blocks"],
        "widths": [8.8, 3.6, 3.6],
        "rows": [
            ["Agree the query_log column set (A1 / L5)",
             "Gayatri with Saksham", "PLAN-W10-G, PLAN-W10-S"],
            ["Agree the model score contract (A2 / L6)",
             "Gayatri with Abhishek", "PLAN-W11-G"],
            ["Complete the feed licence review and approve one source (FEED-13 / L3)",
             "Gayatri, approved by the guide", "PLAN-W10-G"],
            ["Stand up or identify a TAXII 2.1 test endpoint (L4)",
             "Gayatri", "PLAN-W11-G, FEED-09"],
            ["Confirm the actual Presentation-II slot with the coordinator (L7)",
             "Gayatri", "M05"],
            ["Obtain guide review and signature on this SRS",
             "Gayatri", "Review-II (12–18 Oct)"],
        ]}))

    # ---- Appendices
    a(("pagebreak", None))
    a(("landscape", None))
    a(("h1", "Appendix A — Conceptual design, wireframes and data model"))
    a(("p",
       "Figure A-1 is the conceptual architecture. Figures A-2 to A-7 are "
       "mid-fidelity wireframes: they fix layout, information hierarchy and "
       "interaction, not visual styling. Every figure and domain shown is "
       "illustrative fixture data used only to size the interface — none of it is "
       "a measured result. Example domains use the reserved TLDs .example, .test "
       "and .invalid so that nothing shown can resolve to a real host; example "
       "clients use RFC 1918 private addresses."))
    a(("p",
       "All figures are generated by scripts in tools/ and are reproducible with "
       "a single command. They carry fine detail, so zoom in when reading on "
       "screen; the SVG sources under docs/design/ scale without loss and are the "
       "better choice for printing or for pasting into slides."))

    a(("image", {"path": os.path.join(DD, "context_diagram.png"),
                 "caption": "Figure A-1 — System context and conceptual "
                            "architecture. Components are shaded by owner; the "
                            "teal components are the ones specified by this "
                            "document. Interfaces IF-1 to IF-6 are defined in "
                            "Section 3.",
                 "width_cm": 24.0}))

    figs = [
        ("W01_overview.png", "Figure A-2 — W-01 Overview. Satisfies DASH-03 and "
                             "DASH-06; the entry point for an analyst."),
        ("W02_query_log.png", "Figure A-3 — W-02 Query log. Satisfies DASH-01, "
                              "DASH-02 and DASH-07."),
        ("W03_source_ip_detail.png",
         "Figure A-4 — W-03 Source-IP attribution. Satisfies DASH-04, the direct "
         "answer to project requirement 10."),
        ("W04_indicators.png", "Figure A-5 — W-04 Indicator store, provenance and "
                               "allowlist. Satisfies DASH-05 and exposes FEED-04 "
                               "and FEED-07."),
        ("W05_feeds_health.png", "Figure A-6 — W-05 Feed health and sync audit. "
                                 "Satisfies DASH-06; renders FEED-10 and FEED-12."),
        ("W06_passive_analysis.png",
         "Figure A-7 — W-06 Passive PCAP / Zeek analysis. Satisfies DASH-08."),
    ]
    for fn, cap in figs:
        a(("image", {"path": os.path.join(WF, fn), "caption": cap, "width_cm": 24.0}))

    a(("image", {"path": os.path.join(ST, "er_diagram.png"),
                 "caption": "Figure A-8 — Entity–relationship model for the "
                            "indicator store and dashboard analytics "
                            "(Section 6). Generated from the same model as "
                            "schema.sql.",
                 "width_cm": 24.0}))

    a(("pagebreak", None))
    a(("h1", "Appendix B — Presentation II content pack"))
    a(("p",
       "The official Presentation-II content is \"SRS, Conceptual Design, "
       "Progress of Paper-I\" (academic schedule row 5). The deck has been built "
       "from this document and is at docs/presentations/"
       "DNS_Filtering_Presentation_II.pptx — 8 slides, speaker notes on every "
       "slide, in the same template as the approved synopsis deck. The table "
       "below is the slide-by-slide mapping back to the sections of this SRS, so "
       "that the two cannot drift apart."))
    a(("p",
       "Note limitation L7: the scheduled window has passed, so the actual slot "
       "must be confirmed with the project coordinator. The deck does not print "
       "this on a slide; it is spoken from the slide-8 notes and recorded here and in \u00a79."))
    a(("table", {
        "cols": ["Slide", "Content", "What to say", "Source"],
        "widths": [1.6, 4.4, 10.4, 7.6],
        "rows": [list(r) for r in PRESENTATION_II]}))

    a(("pagebreak", None))
    a(("h1", "Appendix C — Candidate feed licence register (FEED-13)"))
    a(("p",
       "This register is REQUIRED BY FEED-13 and is deliberately incomplete. No "
       "licence below has been verified and no source is approved for use. A "
       "source may only be enabled after its terms have been read, recorded here "
       "and accepted by the guide. Feed contents must not be committed to the "
       "repository in any case."))
    a(("table", {
        "cols": ["Candidate source", "Kind", "Licence / terms", "Decision"],
        "widths": [7.0, 2.6, 3.4, 11.0],
        "rows": [list(r) for r in FEEDS_APPENDIX]}))
    a(("p",
       "Columns to complete before PLAN-W10-G can proceed: exact source URL, "
       "licence name and URL, whether redistribution is permitted, whether "
       "attribution is required, date checked, and who approved it."))

    a(("portrait", None))
    a(("h1", "Appendix D — Document control"))
    a(("table", {
        "cols": ["Version", "Date", "Author", "Change", "Reviewed by"],
        "widths": [1.7, 2.3, 2.8, 6.8, 3.0],
        "rows": [
            ["1.0", DOC_DATE, "Gayatri Patil",
             "First issue. Feed and dashboard requirements, storage concept, six "
             "wireframes, traceability, verification plan, limitations.",
             "Pending — guide review not yet held"],
        ]}))
    a(("signature", None))
    return B


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------
def render_md(blocks, path):
    L = []
    a = L.append
    for kind, payload in blocks:
        if kind == "title":
            a(f"# {payload}\n")
        elif kind == "subtitle":
            a(f"## {payload}\n")
        elif kind == "meta":
            a(f"**Project:** {PROJECT}  ")
            a(f"**Course:** {COURSE} · **Group:** {GROUP}  ")
            a(f"**Institute:** {INSTITUTE}, {UNIVERSITY}  ")
            a(f"**{DEPARTMENT}**  ")
            a(f"**Author:** {AUTHOR} — Threat Intelligence & Dashboard Lead  ")
            a(f"**Guide:** {GUIDE}  ")
            a(f"**Version:** {VERSION} · **Date:** {DOC_DATE} · "
              f"**Task reference:** PLAN-W09-G\n")
        elif kind == "status":
            a("> **DOCUMENT STATUS**  ")
            for line in payload:
                a(f"> {line}  ")
            a("")
        elif kind == "toc":
            a("---\n")
        elif kind == "h1":
            a(f"\n## {payload}\n")
        elif kind == "h2":
            a(f"\n### {payload}\n")
        elif kind == "p":
            a(f"{payload}\n")
        elif kind == "bullets":
            for b in payload:
                a(f"- {b}")
            a("")
        elif kind == "numbered":
            for i, b in enumerate(payload, 1):
                a(f"{i}. {b}")
            a("")
        elif kind == "asciibox":
            a("```")
            for line in payload:
                a(line)
            a("```\n")
        elif kind == "deftable":
            a("| Term | Meaning |")
            a("|---|---|")
            for t, d in payload:
                a(f"| **{t}** | {d} |")
            a("")
        elif kind == "table":
            cols = payload["cols"]
            a("| " + " | ".join(cols) + " |")
            a("|" + "|".join(["---"] * len(cols)) + "|")
            for row in payload["rows"]:
                a("| " + " | ".join(str(c).replace("\n", " ") for c in row) + " |")
            a("")
        elif kind == "reqtable":
            a("| ID | Requirement | Priority |")
            a("|---|---|---|")
            for rid, title, pri, desc, ac in payload:
                a(f"| **{rid}** | **{title}** — {desc} <br>*Acceptance: {ac}* "
                  f"| {pri} |")
            a("")
        elif kind == "limtable":
            for lid, title, body in payload:
                a(f"**{lid} — {title}**  ")
                a(f"{body}\n")
        elif kind == "image":
            cap = payload["caption"]
            rel = os.path.relpath(payload["path"], os.path.dirname(path))
            a(f"![{cap}]({rel.replace(os.sep, '/')})")
            a(f"*{cap}*\n")
        elif kind == "signature":
            a("\n\n| Prepared by | Reviewed by (Project Guide) |")
            a("|---|---|")
            a(f"| {AUTHOR} | {GUIDE} |")
            a("| Date: ____________ | Date: ____________ |")
            a("\n*Signature blocks are intentionally blank. This document has not "
              "yet been reviewed or signed.*")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return path


# ---------------------------------------------------------------------------
# DOCX renderer
# ---------------------------------------------------------------------------
def render_docx(blocks, path):
    from docx import Document
    from docx.shared import Pt, Cm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.section import WD_ORIENT, WD_SECTION
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    INK = RGBColor(0x1E, 0x2A, 0x3A)
    MUTED = RGBColor(0x5A, 0x64, 0x72)
    TEAL = RGBColor(0x0F, 0x7A, 0x7A)
    CORAL = RGBColor(0xC0, 0x3A, 0x28)

    doc = Document()

    # page setup (A4 portrait)
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    for m, v in (("top", 2.0), ("bottom", 2.0), ("left", 2.4), ("right", 2.0)):
        setattr(sec, f"{m}_margin", Cm(v))

    # base styles
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(11)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15

    for name, size, colour in (("Heading 1", 15, INK), ("Heading 2", 12.5, TEAL),
                               ("Heading 3", 11.5, INK)):
        st = doc.styles[name]
        st.font.name = "Times New Roman"
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = colour
        st.paragraph_format.space_before = Pt(12)
        st.paragraph_format.space_after = Pt(5)

    def shade(cell, hex_fill):
        el = OxmlElement("w:shd")
        el.set(qn("w:val"), "clear")
        el.set(qn("w:fill"), hex_fill)
        cell._tc.get_or_add_tcPr().append(el)

    def set_cell(cell, text, bold=False, size=9, colour=None, italic=False):
        cell.text = ""
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.space_before = Pt(2)
        r = p.add_run(str(text))
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.italic = italic
        r.font.name = "Times New Roman"
        if colour is not None:
            r.font.color.rgb = colour
        return p

    def add_table(cols, rows, widths, head=True, size=9):
        t = doc.add_table(rows=1, cols=len(cols))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        for i, c in enumerate(cols):
            set_cell(t.rows[0].cells[i], c, bold=True, size=size)
            shade(t.rows[0].cells[i], "E8EEF3")
        for row in rows:
            cells = t.add_row().cells
            for i, val in enumerate(row):
                set_cell(cells[i], val, size=size)
        for r in t.rows:
            for i, w in enumerate(widths):
                r.cells[i].width = Cm(w)
        doc.add_paragraph()
        return t

    def field(par, instr):
        r = par.add_run()
        fc = OxmlElement("w:fldChar"); fc.set(qn("w:fldCharType"), "begin")
        it = OxmlElement("w:instrText"); it.set(qn("xml:space"), "preserve")
        it.text = instr
        fc2 = OxmlElement("w:fldChar"); fc2.set(qn("w:fldCharType"), "separate")
        t = OxmlElement("w:t"); t.text = "…"
        fc3 = OxmlElement("w:fldChar"); fc3.set(qn("w:fldCharType"), "end")
        for el in (fc, it, fc2, t, fc3):
            r._r.append(el)

    # footer with page numbers
    def add_footer(section):
        p = section.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(f"DNS Filtering Service · SRS v{VERSION} · "
                      f"Feed & Dashboard · ")
        r.font.size = Pt(8)
        r.font.color.rgb = MUTED
        r.font.name = "Times New Roman"
        field(p, " PAGE ")
        for run in p.runs:
            run.font.size = Pt(8)
            run.font.color.rgb = MUTED

    add_footer(sec)

    for kind, payload in blocks:
        if kind == "title":
            for line in (UNIVERSITY, INSTITUTE, DEPARTMENT):
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                r = p.add_run(line)
                r.font.size = Pt(11 if line != UNIVERSITY else 12)
                r.font.bold = line == UNIVERSITY
                r.font.color.rgb = INK
                p.paragraph_format.space_after = Pt(1)
            doc.add_paragraph()
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r = p.add_run(payload)
            r.font.size = Pt(18); r.font.bold = True; r.font.color.rgb = INK
        elif kind == "subtitle":
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r = p.add_run(payload)
            r.font.size = Pt(13); r.font.color.rgb = TEAL; r.font.bold = True
            p.paragraph_format.space_after = Pt(14)
        elif kind == "meta":
            add_table(["Field", "Value"], [
                ["Project", PROJECT],
                ["Course / Group", f"{COURSE} · Group {GROUP}"],
                ["Document", f"Software Requirements Specification — "
                             f"Threat Intelligence Feed Subsystem and "
                             f"Monitoring Dashboard"],
                ["Version / Date", f"{VERSION} · {DOC_DATE}"],
                ["Task reference", "PLAN-W09-G  ·  not a Jira issue key (per the task plan)"],
                ["Author", f"{AUTHOR} — Threat Intelligence & Dashboard Lead"],
                ["Project Guide", GUIDE],
                ["Status", "Draft for guide review — not reviewed, not signed"],
            ], [3.6, 12.4], size=10)
        elif kind == "status":
            t = doc.add_table(rows=1, cols=1)
            t.style = "Table Grid"
            c = t.rows[0].cells[0]
            c.text = ""
            shade(c, "FDF0ED")
            p0 = c.paragraphs[0]
            r = p0.add_run(payload[0])
            r.font.bold = True; r.font.size = Pt(10); r.font.color.rgb = CORAL
            r.font.name = "Times New Roman"
            for line in payload[1:]:
                p = c.add_paragraph()
                rr = p.add_run(line)
                rr.font.size = Pt(9.5); rr.font.color.rgb = INK
                rr.font.name = "Times New Roman"
            c.width = Cm(16.0)
            doc.add_paragraph()
        elif kind == "toc":
            doc.add_page_break()
            p = doc.add_paragraph()
            r = p.add_run("Contents")
            r.font.size = Pt(15); r.font.bold = True; r.font.color.rgb = INK
            p2 = doc.add_paragraph()
            field(p2, r' TOC \o "1-2" \h \z \u ')
            note = doc.add_paragraph()
            rn = note.add_run("If the contents list above shows a placeholder, "
                              "open it in Word and press Ctrl+A then F9 to "
                              "populate page numbers.")
            rn.font.size = Pt(8.5); rn.font.italic = True; rn.font.color.rgb = MUTED
            doc.add_page_break()
        elif kind == "h1":
            doc.add_heading(payload, level=1)
        elif kind == "h2":
            doc.add_heading(payload, level=2)
        elif kind == "p":
            p = doc.add_paragraph(payload)
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        elif kind == "bullets":
            for b in payload:
                doc.add_paragraph(b, style="List Bullet")
        elif kind == "numbered":
            for b in payload:
                doc.add_paragraph(b, style="List Number")
        elif kind == "asciibox":
            for line in payload:
                p = doc.add_paragraph()
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.0
                r = p.add_run(line)
                r.font.name = "Consolas"
                r.font.size = Pt(7.5)
                r._element.rPr.rFonts.set(qn("w:ascii"), "Consolas")
                r._element.rPr.rFonts.set(qn("w:hAnsi"), "Consolas")
            doc.add_paragraph()
        elif kind == "deftable":
            add_table(["Term", "Meaning"], [list(x) for x in payload], [3.8, 12.2])
        elif kind == "table":
            add_table(payload["cols"], payload["rows"], payload["widths"])
        elif kind == "reqtable":
            t = doc.add_table(rows=1, cols=3)
            t.style = "Table Grid"
            t.autofit = False
            for i, c in enumerate(["ID", "Requirement and acceptance criterion",
                                   "Pri."]):
                set_cell(t.rows[0].cells[i], c, bold=True, size=9)
                shade(t.rows[0].cells[i], "E8EEF3")
            for rid, title, pri, desc, ac in payload:
                cells = t.add_row().cells
                set_cell(cells[0], rid, bold=True, size=9)
                cells[1].text = ""
                p1 = cells[1].paragraphs[0]
                p1.paragraph_format.space_after = Pt(2)
                rt = p1.add_run(f"{title}. ")
                rt.font.bold = True; rt.font.size = Pt(9)
                rt.font.name = "Times New Roman"
                rd = p1.add_run(desc)
                rd.font.size = Pt(9); rd.font.name = "Times New Roman"
                p2 = cells[1].add_paragraph()
                ra = p2.add_run(f"Acceptance — {ac}")
                ra.font.size = Pt(8.5); ra.font.italic = True
                ra.font.color.rgb = MUTED; ra.font.name = "Times New Roman"
                set_cell(cells[2], pri, size=9,
                         bold=(pri == "Must"),
                         colour=CORAL if pri == "Must" else None)
            for r in t.rows:
                r.cells[0].width = Cm(1.9)
                r.cells[1].width = Cm(12.5)
                r.cells[2].width = Cm(1.6)
            doc.add_paragraph()
        elif kind == "limtable":
            t = doc.add_table(rows=1, cols=2)
            t.style = "Table Grid"
            for i, c in enumerate(["#", "Limitation"]):
                set_cell(t.rows[0].cells[i], c, bold=True, size=9)
                shade(t.rows[0].cells[i], "E8EEF3")
            for lid, title, body in payload:
                cells = t.add_row().cells
                set_cell(cells[0], lid, bold=True, size=9)
                cells[1].text = ""
                p1 = cells[1].paragraphs[0]
                p1.paragraph_format.space_after = Pt(2)
                rt = p1.add_run(title + " ")
                rt.font.bold = True; rt.font.size = Pt(9)
                rt.font.name = "Times New Roman"
                rb = p1.add_run(body)
                rb.font.size = Pt(9); rb.font.name = "Times New Roman"
            for r in t.rows:
                r.cells[0].width = Cm(1.3)
                r.cells[1].width = Cm(14.7)
            doc.add_paragraph()
        elif kind == "pagebreak":
            doc.add_page_break()
        elif kind == "landscape":
            ns = doc.add_section(WD_SECTION.NEW_PAGE)
            ns.orientation = WD_ORIENT.LANDSCAPE
            ns.page_width, ns.page_height = Cm(29.7), Cm(21.0)
            ns.top_margin, ns.bottom_margin = Cm(1.6), Cm(1.6)
            ns.left_margin, ns.right_margin = Cm(2.0), Cm(2.0)
            add_footer(ns)
        elif kind == "portrait":
            ns = doc.add_section(WD_SECTION.NEW_PAGE)
            ns.orientation = WD_ORIENT.PORTRAIT
            ns.page_width, ns.page_height = Cm(21.0), Cm(29.7)
            ns.top_margin, ns.bottom_margin = Cm(2.0), Cm(2.0)
            ns.left_margin, ns.right_margin = Cm(2.4), Cm(2.0)
            add_footer(ns)
        elif kind == "image":
            doc.add_picture(payload["path"], width=Cm(payload["width_cm"]))
            doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r = p.add_run(payload["caption"])
            r.font.size = Pt(9); r.font.italic = True; r.font.color.rgb = MUTED
            p.paragraph_format.space_after = Pt(14)
        elif kind == "signature":
            doc.add_paragraph()
            t = doc.add_table(rows=3, cols=2)
            t.style = "Table Grid"
            set_cell(t.rows[0].cells[0], "Prepared by", bold=True, size=10)
            set_cell(t.rows[0].cells[1], "Reviewed by (Project Guide)",
                     bold=True, size=10)
            set_cell(t.rows[1].cells[0],
                     f"{AUTHOR}\nThreat Intelligence & Dashboard Lead", size=10)
            set_cell(t.rows[1].cells[1], f"{GUIDE}\n{DEPARTMENT}", size=10)
            set_cell(t.rows[2].cells[0], "Signature / date:", size=10)
            set_cell(t.rows[2].cells[1], "Signature / date:", size=10)
            for r in t.rows:
                r.cells[0].width = Cm(8.0)
                r.cells[1].width = Cm(8.0)
            p = doc.add_paragraph()
            rr = p.add_run("Signature blocks are intentionally blank. This "
                           "document has not yet been reviewed or signed.")
            rr.font.size = Pt(8.5); rr.font.italic = True; rr.font.color.rgb = MUTED

    os.makedirs(os.path.dirname(path), exist_ok=True)
    doc.save(path)
    return path


def main():
    blocks = build_blocks()
    md = render_md(blocks, os.path.join(OUT, "SRS_Feed_and_Dashboard.md"))
    dx = render_docx(blocks, os.path.join(
        OUT, f"SRS_Feed_and_Dashboard_v{VERSION}.docx"))
    nreq = len(FEED_REQS) + len(DASH_REQS)
    print(f"  {os.path.relpath(dx, ROOT)}")
    print(f"  {os.path.relpath(md, ROOT)}")
    print(f"\n{nreq} functional requirements "
          f"({len(FEED_REQS)} FEED + {len(DASH_REQS)} DASH), "
          f"{len(NFRS)} non-functional, {len(LIMITS)} limitations.")


if __name__ == "__main__":
    main()
