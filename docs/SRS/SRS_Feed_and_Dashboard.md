# SOFTWARE REQUIREMENTS SPECIFICATION

## Threat Intelligence Feed Subsystem and Monitoring Dashboard

**Project:** Domain Name Server (DNS) Filtering Service using Threat Intelligence Feeds and AI/ML Techniques  
**Course:** Major Project (BTCS706N) · **Group:** G-15  
**Institute:** Shri Vaishnav Institute of Information Technology, Shri Vaishnav Vidyapeeth Vishwavidyalaya, Indore  
**Department of Artificial Intelligence and Data Science**  
**Author:** Gayatri Patil (23100BTCSAII14302) — Threat Intelligence & Dashboard Lead  
**Guide:** Mr. Amit Dangi  
**Version:** 1.0 · **Date:** 06 October 2026 · **Task reference:** PLAN-W09-G

> **DOCUMENT STATUS**  
> This document is a DESIGN SPECIFICATION, not a progress report.  
> As of version 1.0 no part of the feed subsystem, the indicator store or the dashboard has been implemented, populated, measured or tested. Every performance figure is a target; every number and domain in the wireframes is illustrative fixture data. Section 9 lists the limitations and the open dependencies in full.  

---


## 1. Introduction


### 1.1 Purpose

This Software Requirements Specification defines the requirements for two of the five components of the DNS Filtering Service: the Threat Intelligence Feed subsystem and the Monitoring Dashboard. Both are owned by Gayatri Patil, Threat Intelligence and Dashboard Lead.

It is written for the project guide and the internal and external examiners, and for the two teammates who build against its interfaces. It is the requirements input to Review-II (academic schedule row 6, 12–18 October 2026) and the basis for the design chapters of the project report.


### 1.2 Scope

In scope:

- Ingesting domain indicators from blocklists and from STIX 2.1 / TAXII 2.1 threat-intelligence services.
- Normalising, deduplicating, dating, expiring and storing those indicators together with their provenance.
- An allowlist that overrides every block source.
- A fast, in-process lookup the resolver calls on every query.
- Persisting resolver decisions and presenting them through a web dashboard, including attribution of malicious domains to the source IPs that asked for them.
- Presenting the results of offline PCAP / Zeek analysis runs.

Out of scope (specified by teammates, consumed here through interfaces):

- The DNS resolver itself and its UDP, DTLS and DoH transports, its cache and its sinkhole responses — PLAN-W09-S / PLAN-W10-S, Saksham Pathak.
- The DGA classifier and the DNS-tunnelling detector, their training, datasets and evaluation — PLAN-W09-A / PLAN-W10-A, Abhishek Kumrawat.
- The parsing of PCAP and Zeek files; this subsystem consumes the parsed records and displays the findings.


### 1.3 Definitions and abbreviations

| Term | Meaning |
|---|---|
| **Allowlist** | Domains explicitly permitted, overriding every block source. |
| **DGA** | Domain Generation Algorithm — malware technique that generates many pseudo-random domains so blocklists cannot keep up. |
| **DoH / DoT / DTLS** | DNS over HTTPS / over TLS / over DTLS — encrypted DNS transports. |
| **eTLD+1** | The registrable domain, one label below the effective top-level domain, determined using the Public Suffix List. |
| **IoC / Indicator** | Indicator of Compromise — here, a domain name believed malicious. |
| **Provenance** | The record of which source asserted an indicator, and when. |
| **PCAP** | Packet capture file format. |
| **Sinkhole** | Answering a blocked query with a controlled address instead of the real one. |
| **STIX** | Structured Threat Information eXpression — OASIS format for machine-readable threat intelligence. |
| **TAXII** | Trusted Automated eXchange of Intelligence Information — OASIS transport protocol for sharing STIX. |
| **TTL** | Time to live — here, how long an indicator stays enforceable. |
| **Zeek TSV** | Tab-separated log output from the Zeek network monitor (dns.log). |


### 1.4 References

1. Project synopsis — "Domain Name Server (DNS) Filtering Service using Threat Intelligence Feeds and AI/ML Techniques", JUL–DEC 2026 (synopsys.pdf).
2. Major Project Synopsis Presentation, 19 slides (DNS_Filtering.pdf) — the authoritative statement of project scope.
3. SVVV / SVIIT, Project (BTCS706N / BTIT706N) Academic Schedule, notice dated 10 August 2026.
4. SVVV / SVIIT, Mandatory Submission of Two Project Based Research Papers — Instructions, notice dated 10 August 2026.
5. Weekly Progress Report template, BTCS706N syllabus document, 16 July 2026.
6. OASIS, STIX Version 2.1 and TAXII Version 2.1, OASIS Standards.
7. P. Mockapetris, RFC 1034 / RFC 1035, Domain Names — Concepts and Facilities / Implementation and Specification.
8. Project reference [10], "Towards Cyber Threat Intelligence for the IoT", arXiv:2406.13543, 2024 — STIX/TAXII basis for automated feed ingestion.
9. Project reference [6], "From Graphs to Gates: DNS-HyXNet", arXiv:2512.09565, 2025 — basis for the millisecond-scale inference assumption behind NFR-01.
10. Project reference [5], "Domainator", arXiv:2505.22220, 2025 — metadata-sequence analysis informing the passive-analysis view.


### 1.5 Document overview

Section 2 places the two subsystems in the wider system and states the assumptions they rest on. Section 3 defines the external interfaces. Section 4 lists the functional requirements and Section 5 the non-functional ones. Section 6 presents the storage concept. Section 7 traces requirements back to the project brief and Section 8 states how each will be verified. Section 9 records limitations and open issues. The appendices hold the wireframes, the Presentation-II content pack and the feed licence register.


## 2. Overall description


### 2.1 Product perspective

The DNS Filtering Service is a resolver that decides, for every incoming query, whether to answer it. The decision passes through four stages: cache, then allowlist and threat-intelligence lookup, then the machine learning detectors, then forwarding upstream. The two subsystems specified here supply the second stage and the entire observability surface.

The feed subsystem is a library plus a background scheduler. It is not a network service: the resolver calls it in-process, so a feed lookup costs no network round trip. The dashboard is a separate read-mostly web application over the same store.

Figure A-1 in Appendix A gives the full context diagram, with every component shaded by owner and each interface labelled IF-1 to IF-6. In summary: the resolver calls this subsystem at stage 2 of its pipeline (IF-1) and writes one query_log row per decision (IF-2); the feed subsystem refreshes itself from external blocklists and TAXII services (IF-4, IF-5); the passive analyser writes findings through the same vocabulary (IF-6); and the dashboard reads the store.


### 2.2 Product functions

- Keep an accurate, dated, deduplicated set of malicious domains drawn from several sources.
- Answer "is this domain blocked, and why?" fast enough to sit on the query path.
- Let an analyst override any block, deliberately and accountably.
- Record every decision and make it explainable afterwards.
- Attribute malicious lookups to the host that made them.
- Apply the same checks to captured traffic as to live traffic.


### 2.3 User classes

| User class | Characteristics and needs |
|---|---|
| Security / network analyst | Primary user. Needs to see what was blocked, for whom, and why; to trace an infected host; and to clear a false positive quickly. |
| Administrator | Configures sources and schedules, reviews feed health, manages the allowlist, and is accountable for the licence decisions in FEED-13. |
| Researcher | Uses the passive mode over captures and exports data for analysis; needs reproducibility (NFR-08) more than live speed. |
| Guide and examiners | Need to see that requirements are traceable, that claims are evidenced, and that limitations are stated honestly. |


### 2.4 Operating environment

Python 3.10+ on Linux for development and deployment, as stated in the synopsis. SQLite for the development store, with the schema kept portable to PostgreSQL. Flask serves the dashboard. The development machine is the 8-core / 16 GB configuration in the synopsis hardware requirements; any malware-adjacent testing happens only in the isolated VM lab.


### 2.5 Design and implementation constraints

- The lookup runs on the resolver's hot path, so it must be in-process, synchronous and allocation-light (NFR-01).
- A feed outage must never degrade resolution (NFR-05); correctness of availability outranks freshness of indicators.
- Only licence-cleared sources may be enabled, and no feed content may be committed to the repository (FEED-13, NFR-07).
- The system handles hostile strings by definition; everything rendered or exported is treated as untrusted input (DASH-10).
- The academic calendar is a hard constraint: Review-II is 12–18 October 2026 and the report and manuscripts are due 12–15 November 2026.


### 2.6 Assumptions and dependencies

These are stated explicitly because three of them are not yet agreed, and the schedule depends on them:

| # | Assumption or dependency | Status |
|---|---|---|
| A1 | The resolver writes one query_log row per decision, with the columns in §6. | Proposed; awaiting sign-off from PLAN-W10-S (Saksham). See L5. |
| A2 | The detectors expose a predict-style call returning a label, a score in [0,1] and a model version. | Proposed; awaiting sign-off from PLAN-W10-A (Abhishek). See L6. |
| A3 | At least one domain blocklist is licence-cleared for this use. | Not yet true. Blocks PLAN-W10-G. See L3. |
| A4 | A reachable TAXII 2.1 endpoint, public or local, exists for testing. | Not yet confirmed. See L4. |
| A5 | Captures used in passive mode are lawfully obtained from the team's own lab network. | Accepted constraint. |
| A6 | Indicator volume stays within roughly one million active domains. | Planning assumption behind NFR-02. |


## 3. External interface requirements


### 3.1 User interfaces

Six screens are specified, given in full in Appendix A: overview (W-01), query log (W-02), source-IP attribution (W-03), indicator store and allowlist (W-04), feed health (W-05) and passive analysis (W-06). The wireframes define layout, information hierarchy and interaction; visual styling is deliberately left open.


### 3.2 Software interfaces

| ID | Interface | Direction | Contract |
|---|---|---|---|
| IF-1 | Resolver → feed lookup | inbound call | lookup(domain) returns action, reason_code, indicator_id, source, confidence, matched_pattern. Synchronous, in-process, no network I/O, no exceptions on the hot path. |
| IF-2 | Resolver → query log | inbound write | One row per decision using the §6 column set. Append-only. The writer owns correctness of ts, client_ip, action and latency_ms. |
| IF-3 | Detectors → query log fields | inbound data | model_name and model_score populated when a model decided; NULL otherwise. Score range [0,1]. |
| IF-4 | Feed subsystem → TAXII server | outbound HTTPS | TAXII 2.1: discovery, API root, collections, objects with added_after and pagination. Media type application/taxii+json;version=2.1. |
| IF-5 | Feed subsystem → blocklist host | outbound HTTPS | GET with ETag / If-Modified-Since; 304 handled as success. |
| IF-6 | Passive analyser → findings | inbound write | One passive_run row plus aggregated passive_finding rows, reusing the same reason-code vocabulary as the live path. |


### 3.3 Communications interfaces

All outbound feed traffic uses HTTPS with certificate verification enabled, a configured timeout and a bounded retry policy. The dashboard is served over HTTP locally and must be placed behind TLS in any deployment beyond the lab.


## 4. Functional requirements

Priorities follow MoSCoW: Must is required for the project to meet its stated brief, Should is required for a complete submission, Could is desirable if time allows. Each requirement states the acceptance criterion that will be used to verify it (Section 8).


### 4.1 Threat Intelligence Feed subsystem

| ID | Requirement | Priority |
|---|---|---|
| **FEED-01** | **Multi-source feed configuration** — The subsystem shall maintain a registry of indicator sources. Each source records a stable name, a kind (domain list, hosts file, CSV, STIX/TAXII, manual), a URL where applicable, a refresh interval, a default indicator TTL, an enabled flag and a licence/permission note. <br>*Acceptance: Adding, disabling or re-scheduling a source requires a configuration change only — no code change. A disabled source is excluded from both refresh and lookup.* | Must |
| **FEED-02** | **Format parsers** — The subsystem shall parse newline-delimited domain lists, hosts-file format, CSV with a configurable domain column, and STIX 2.1 bundles containing indicator SDOs with domain-name patterns. <br>*Acceptance: Each parser has unit tests over a committed fixture file. Malformed lines are counted and skipped; a malformed line never aborts an ingestion run.* | Must |
| **FEED-03** | **Domain normalisation** — Every ingested value shall be normalised before storage: lowercased; scheme, port, path, leading "*." and trailing dot removed; IDNA/punycode encoded; validated against domain label rules. The reversed-label form (com.example.www) shall be stored alongside. <br>*Acceptance: A documented input/output case table passes as unit tests — including "Example.COM.", "http://example.com/path" and "*.example.com" all normalising to example.com. Values that are not valid domain names are rejected and counted.* | Must |
| **FEED-04** | **Deduplication with provenance** — A domain reported by several sources shall be stored once. Every contributing source shall be recorded separately, with that source's own identifier and asserted confidence. <br>*Acceptance: Ingesting the same domain from three feeds produces exactly one indicator row and three provenance rows. Removing one source does not remove the indicator while another source still asserts it.* | Must |
| **FEED-05** | **Indicator metadata** — Each indicator shall carry threat type, confidence, first-seen, last-seen, validity window and a subdomain-matching flag. <br>*Acceptance: Confidence is the maximum asserted across contributing sources. last_seen advances whenever any source reconfirms the indicator in a later run.* | Must |
| **FEED-06** | **Expiry and deactivation** — The subsystem shall honour a feed-declared expiry, and otherwise apply the source's default TTL. Expired indicators shall be deactivated, never deleted. <br>*Acceptance: An expired indicator stops matching new queries within one refresh cycle, remains visible under the dashboard's Expired tab, and can still explain a block recorded while it was active.* | Must |
| **FEED-07** | **Allowlist precedence** — An allowlist shall be evaluated before any blocklist, feed or model result. Entries support exact and suffix matching, an optional client scope, a mandatory reason and a recorded owner. <br>*Acceptance: A domain present on both the allowlist and a blocklist resolves normally and is logged with reason_code = 'allowlist'. An expired allowlist entry stops overriding.* | Must |
| **FEED-08** | **Scheduled refresh** — Each source shall refresh on its own interval, using conditional requests (ETag / If-Modified-Since) where the server supports them. <br>*Acceptance: A source returning HTTP 304 completes the run without rewriting indicator rows, and the run is logged as successful with zero added/updated counts.* | Must |
| **FEED-09** | **STIX 2.1 / TAXII 2.1 client** — The subsystem shall consume a TAXII 2.1 service: discovery, API root, collection enumeration, and object polling filtered by added_after, following pagination to completion. Domain-name patterns shall be extracted from STIX indicator objects. <br>*Acceptance: Against a documented TAXII test server, a multi-page collection is fully ingested; a second poll using added_after retrieves only objects added since the first. The STIX id of each object is retained for provenance.* | Must |
| **FEED-10** | **Resilient failure handling** — Transient failures shall be retried with exponential backoff. On persistent failure the last good snapshot shall continue to serve lookups and the source shall be marked degraded. A failed refresh shall never empty or partially corrupt the indicator store. <br>*Acceptance: With a source forced to return HTTP 503, lookups continue to use the previous snapshot, the source shows as degraded, and the run is recorded as failed with the HTTP status and error text.* | Must |
| **FEED-11** | **Lookup interface** — The subsystem shall expose a synchronous, in-process lookup returning a decision object: action, reason code, matched indicator id, contributing source, confidence and the pattern that matched. Matching covers the exact name and, where enabled, parent domains. <br>*Acceptance: a.b.evil.example matches an indicator for evil.example when subdomain matching is enabled, and the most specific match wins. The call performs no network I/O.* | Must |
| **FEED-12** | **Synchronisation audit trail** — Every refresh attempt shall be recorded with start and finish times, status, added/updated/expired counts, HTTP status and error text. <br>*Acceptance: The feed-health screen is rendered entirely from the audit trail and the source registry, with no additional bookkeeping.* | Should |
| **FEED-13** | **Source permission record** — Every configured source shall carry a licence/permission note. Only sources whose terms permit this academic use may be enabled, and feed contents shall not be redistributed in the project repository. <br>*Acceptance: Appendix C lists each candidate source with its licence status and the enable/do-not-enable decision, dated and signed off by the guide.* | Must |
| **FEED-14** | **Manual indicator entry** — An authenticated analyst shall be able to add or withdraw an indicator manually, with a mandatory reason. <br>*Acceptance: A manual indicator behaves identically to a feed indicator in lookup and is attributed to the 'manual' source with the analyst's identity.* | Could |


### 4.2 Monitoring Dashboard

| ID | Requirement | Priority |
|---|---|---|
| **DASH-01** | **Query log view** — The dashboard shall list resolver decisions newest-first, showing timestamp, source IP, queried domain, query type, transport, action, reason, model score where applicable, and latency. <br>*Acceptance: Every column is populated from query_log alone. Wireframe W-02 is the reference layout.* | Must |
| **DASH-02** | **Filtering** — The query log shall be filterable by time range, action, reason code, source IP and a domain substring, in any combination. <br>*Acceptance: Each filter maps to an indexed predicate; a combined filter over a 10-million-row log returns within the NFR-04 budget.* | Must |
| **DASH-03** | **Summary statistics** — An overview screen shall show total queries, blocked count and block rate, unique source IPs, active indicator count, feed health, a traffic-vs-blocks time series, a breakdown of blocks by deciding layer, top blocked domains and top source IPs. <br>*Acceptance: All figures derive from query_log and the indicator store for the selected time range. Wireframe W-01 is the reference layout.* | Must |
| **DASH-04** | **Source-IP attribution** — Selecting a source IP shall show every malicious domain that host queried, with category, deciding layer, indicator source, first/last seen and hit count, plus a block-activity timeline. <br>*Acceptance: This directly satisfies project requirement 10 ("malicious domains and the source IPs that generated those queries"). Wireframe W-03 is the reference layout.* | Must |
| **DASH-05** | **Indicator browser** — Analysts shall be able to search and filter the indicator store by domain pattern, source, threat type and status, and inspect one indicator's full provenance including the originating STIX object where available. <br>*Acceptance: A domain contributed by three feeds shows all three with their add times. Wireframe W-04 is the reference layout.* | Must |
| **DASH-06** | **Feed health view** — The dashboard shall show per-source status, last sync time, indicator count, schedule, and a synchronisation history with errors. <br>*Acceptance: A degraded source is visually distinct and states that the last good snapshot is still serving. Wireframe W-05 is the reference layout.* | Must |
| **DASH-07** | **Export** — The current filtered view shall be exportable as CSV and JSON, including the filter definition and generation timestamp. <br>*Acceptance: An exported file reproduces exactly the rows shown, and records which filter produced it.* | Should |
| **DASH-08** | **Passive analysis view** — The dashboard shall accept a PCAP or Zeek TSV capture, run the same feed and model checks offline, and present per-run findings. <br>*Acceptance: A finding reports what the live path would have decided. No domain from a capture is ever resolved. Wireframe W-06 is the reference layout.* | Must |
| **DASH-09** | **Near-real-time refresh** — Live views shall refresh automatically at a configurable interval not exceeding ten seconds, without losing the analyst's filter or scroll position. <br>*Acceptance: Observed by demonstration against a running resolver.* | Should |
| **DASH-10** | **Safe rendering of hostile data** — Domain names originating from threat data or captures shall be rendered as inert text: never hyperlinked, never auto-resolved, never fetched, and escaped so they cannot inject markup. Export may optionally defang. <br>*Acceptance: A crafted indicator containing HTML or a URL renders as literal text; no outbound request is made by the browser or server when it is displayed.* | Must |
| **DASH-11** | **Retention and summarisation** — Raw query log rows shall be retained for a configurable window (default 30 days) and rolled into daily summaries before deletion. <br>*Acceptance: Summary counts for a day survive deletion of that day's raw rows.* | Should |
| **DASH-12** | **Access control** — The dashboard shall be read-only by default. Mutating actions — allowlist edits, manual indicators, forced refresh — shall require an authenticated session and shall be recorded with the acting identity. <br>*Acceptance: An unauthenticated session can view but cannot mutate; every mutation appears in an audit record.* | Should |


## 5. Non-functional requirements

Every figure below is a design target. None has been measured; see limitation L2.

| ID | Attribute | Requirement | Basis |
|---|---|---|---|
| NFR-01 | Lookup latency | A feed lookup shall add no more than 1 ms at the 95th percentile to the resolver's query path, as its contribution to the project-level target of under 100 ms average end-to-end resolution. | Target. Not yet measured — see Limitation L2. |
| NFR-02 | Indicator capacity | The store shall hold at least 1,000,000 active indicators on the specified 16 GB development machine without exceeding the latency budget. | Target. Sizing estimate only. |
| NFR-03 | Ingestion throughput | A one-million-line domain list shall be normalised, deduplicated and committed within 60 s. | Target. |
| NFR-04 | Dashboard responsiveness | A filtered query-log page shall render within 2 s over a 10-million-row log on the development machine. | Target. |
| NFR-05 | Lookup availability | A feed outage, however prolonged, shall not prevent DNS resolution; the last good snapshot continues to serve. | Verifiable by fault injection (FEED-10). |
| NFR-06 | Operational safety | No component shall resolve, fetch or execute content from a domain under analysis. Malware-adjacent testing shall occur only in the isolated VM lab described in the synopsis. | Binding constraint. |
| NFR-07 | Legal and licensing | Only threat-intelligence sources whose terms permit this academic use shall be enabled, and feed contents shall not be committed to the repository or redistributed. | Binding constraint (FEED-13). |
| NFR-08 | Reproducibility | Given the same input snapshot, ingestion shall produce an identical indicator store, so that results quoted in the report can be regenerated. | Required for the manuscripts. |
| NFR-09 | Portability | The schema shall target SQLite for development while remaining portable to PostgreSQL; no SQLite-only construct may be load-bearing. | Verified by inspection of the DDL. |
| NFR-10 | Maintainability | Feed parsers shall be pluggable behind one interface so a new format is added without altering ingestion, storage or lookup. | Verified by adding a parser in a test. |


## 6. Storage concept


### 6.1 Conceptual model

Eight entities cover both subsystems. Four concerns are kept deliberately separate: where an indicator came from (feed_source, indicator_source), what is currently believed malicious (indicator), what the resolver actually did (query_log), and what offline analysis found (passive_run, passive_finding). The allowlist stands apart because it is an evaluation-order rule, not a kind of indicator. The full diagram is Figure A-8 in Appendix A.


### 6.2 Design decisions worth defending in the viva

| Decision | Reason |
|---|---|
| Store the reversed domain (com.example.www) next to the domain. | "Block this domain and everything under it" becomes an indexed prefix scan rather than a full table scan or a suffix LIKE, which no index can serve. This is the single change that makes NFR-01 plausible at a million indicators. |
| Deduplicate into one indicator row, but keep a provenance row per source. | Deduplication is what keeps the store small enough to stay in memory; provenance is what lets an analyst answer "which feed said so?" and lets one source be withdrawn without losing the indicator. |
| Expire by deactivating, never deleting. | A block recorded last week must stay explainable this week. Deleting the indicator would orphan the log row and destroy the audit trail. |
| Keep the allowlist in its own table, checked before any lookup. | Precedence becomes a property of the algorithm rather than of the data, so it cannot be accidentally defeated by a higher-confidence indicator. |
| One wide query_log table rather than normalised event tables. | Every dashboard view is a filter or an aggregate over one table, so reads need no joins on the hot path. The cost is controlled redundancy, which the retention job (DASH-11) bounds. |
| ISO-8601 UTC strings for time in SQLite. | SQLite has no datetime type; ISO-8601 sorts lexicographically, so ordinary indexes serve range scans correctly, and the same column maps to TIMESTAMPTZ in PostgreSQL. |


### 6.3 Physical schema

The executable DDL is maintained at docs/design/storage/schema.sql and is generated from the same model as the diagram, so the two cannot drift. It has been checked by executing it against an in-memory SQLite database: eight tables, three views and twelve indexes are created without error. That check proves the SQL is valid; it proves nothing about performance.


### 6.4 Query patterns and indexing

| Access path | Serving index | Where used |
|---|---|---|
| Exact domain lookup | indicator.domain (unique) | FEED-11 |
| Parent-domain / subdomain match | idx_indicator_reversed (prefix scan) | FEED-11 |
| Active, unexpired indicators only | idx_indicator_active | FEED-06, FEED-11 |
| Query log newest-first | idx_qlog_ts | DASH-01 |
| Everything one host asked for | idx_qlog_client_ts | DASH-04 |
| Blocked events in a time range | idx_qlog_action_ts | DASH-02/03 |
| Latest run per feed | idx_syncrun_source | DASH-06 |


### 6.5 Volume and retention

At an assumed sustained 200 queries per second, a day of lab traffic is roughly 17 million query_log rows. Raw rows are therefore kept for a configurable window, 30 days by default, and rolled into daily summaries before deletion (DASH-11). Both the rate and the window are planning assumptions; see L8.


## 7. Requirements traceability

Every requirement in this document exists because the project brief asks for it. The reverse mapping is given below; the brief's numbering is the ten-point list in the project handoff.

| Project requirement | Satisfied by | Source document | Literature support |
|---|---|---|---|
| Project requirement 2 — blacklists and threat-intelligence feeds with STIX/TAXII support | FEED-01 … FEED-14 | Synopsis §3; synopsis deck slides 9, 12 | Ref [10] arXiv:2406.13543 (STIX/TAXII) |
| Project requirement 5 — allow benign domains to resolve | FEED-07, FEED-11 | Synopsis §3; synopsis deck slide 9 | — |
| Project requirement 7 — scalable, average lookup under 100 ms | NFR-01, NFR-02, NFR-03 | Synopsis §6; synopsis deck slides 11, 18 | Ref [6] arXiv:2512.09565 (0.041 ms/sample inference) |
| Project requirement 9 — passive analysis of PCAP / Zeek TSV | DASH-08 | Synopsis §3; synopsis deck slide 13 | Ref [5] arXiv:2505.22220 (metadata-sequence analysis) |
| Project requirement 10 — web interface showing malicious domains and the source IPs that generated those queries | DASH-01 … DASH-07, DASH-09 … DASH-12 | Synopsis §3; synopsis deck slides 9, 11, 17 | — |
| Project requirements 1, 3, 4, 6, 8 — resolver, DGA/tunnelling models, transports, caching | Out of scope here; consumed via interfaces IF-1 … IF-3 | Companion SRS: PLAN-W09-S (resolver), PLAN-W09-A (detection) | — |


## 8. Verification plan

No requirement is considered met until the stated evidence exists and has been reviewed. A due date passing is not evidence.

| Method | Requirements | Evidence produced |
|---|---|---|
| Unit test | FEED-02, FEED-03, FEED-04, FEED-05, FEED-11, NFR-10 | pytest suite with committed fixtures; no network access. |
| Integration test | FEED-06, FEED-07, FEED-08, FEED-09, FEED-12 | Local TAXII test server plus a static file server; asserts store state after successive runs. |
| Fault injection | FEED-10, NFR-05 | Source forced to 503 / timeout / truncated body; asserts last good snapshot still serves. |
| Benchmark | NFR-01, NFR-02, NFR-03, NFR-04 | Scripted load over a synthetic indicator set and synthetic query log; reports p50/p95 with the hardware stated. |
| Demonstration | DASH-01 … DASH-09 | Walkthrough against the running system, recorded as screenshots for the report (PLAN-W13-G). |
| Inspection / review | FEED-01, FEED-13, DASH-10, DASH-12, NFR-06 … NFR-09 | Guide review and peer review by the two teammates; recorded in the weekly report. |


## 9. Limitations and open issues

This section exists so that nothing in this document is read as a claim of completed work.

**L1 — Nothing in this document is built yet.**  
Version 1.0 is a specification. No part of the feed subsystem, the indicator store or the dashboard has been implemented, populated, measured or tested. Implementation begins with PLAN-W10-G.

**L2 — All performance figures are targets, not measurements.**  
NFR-01 to NFR-04 are derived from the project proposal and from the literature cited in the synopsis. They have not been reproduced on this project's own code or hardware and must not be quoted as results.

**L3 — Feed selection is not finalised.**  
Appendix C lists candidate sources, but no licence has been verified and no source has been approved. FEED-13 blocks enabling any of them until that review is done and recorded.

**L4 — TAXII test endpoint not yet confirmed.**  
FEED-09 assumes an accessible TAXII 2.1 service. No public endpoint has been confirmed available for this project; the fallback is a documented local test server, which must be set up before FEED-09 can be verified.

**L5 — The query_log contract is not yet agreed with the resolver owner.**  
query_log is written by the resolver (PLAN-W10-S, Saksham Pathak). The column set in §6 is a proposal from this subsystem's side and requires his sign-off before either side codes against it.

**L6 — The model-score contract is not yet agreed with the detection owner.**  
model_name and model_score mirror the predict() contract in PLAN-W10-A (Abhishek Kumrawat). The field names and score range here are a proposal pending his sign-off.

**L7 — Presentation II timing.**  
The official Presentation-II window (21–28 September 2026, schedule row 5) has passed as of this document's date. Appendix B is prepared as the content pack for the actual assigned slot. The slot must be confirmed with the project coordinator rather than assumed.

**L8 — Retention default is an assumption.**  
The 30-day raw-log retention and the volume estimate behind it are planning assumptions, not a measured workload.

**L9 — Wireframes are mid-fidelity and use fixture data.**  
Appendix A fixes layout, information hierarchy and interaction, not visual styling. Every number and domain shown is illustrative; example domains use reserved TLDs (.example / .test / .invalid) and example hosts use RFC 1918 addresses.

**L10 — Cited paper metrics were not re-validated here.**  
Figures attributed to the ten project papers are carried over from the existing project documents. They should be checked against the source PDFs before being repeated in the manuscripts (this is task SETUP-03).


### 9.1 What has to happen next

| Action | Owner | Blocks |
|---|---|---|
| Agree the query_log column set (A1 / L5) | Gayatri with Saksham | PLAN-W10-G, PLAN-W10-S |
| Agree the model score contract (A2 / L6) | Gayatri with Abhishek | PLAN-W11-G |
| Complete the feed licence review and approve one source (FEED-13 / L3) | Gayatri, approved by the guide | PLAN-W10-G |
| Stand up or identify a TAXII 2.1 test endpoint (L4) | Gayatri | PLAN-W11-G, FEED-09 |
| Confirm the actual Presentation-II slot with the coordinator (L7) | Gayatri | M05 |
| Obtain guide review and signature on this SRS | Gayatri | Review-II (12–18 Oct) |


## Appendix A — Conceptual design, wireframes and data model

Figure A-1 is the conceptual architecture. Figures A-2 to A-7 are mid-fidelity wireframes: they fix layout, information hierarchy and interaction, not visual styling. Every figure and domain shown is illustrative fixture data used only to size the interface — none of it is a measured result. Example domains use the reserved TLDs .example, .test and .invalid so that nothing shown can resolve to a real host; example clients use RFC 1918 private addresses.

All figures are generated by scripts in tools/ and are reproducible with a single command. They carry fine detail, so zoom in when reading on screen; the SVG sources under docs/design/ scale without loss and are the better choice for printing or for pasting into slides.

![Figure A-1 — System context and conceptual architecture. Components are shaded by owner; the teal components are the ones specified by this document. Interfaces IF-1 to IF-6 are defined in Section 3.](../design/context_diagram.png)
*Figure A-1 — System context and conceptual architecture. Components are shaded by owner; the teal components are the ones specified by this document. Interfaces IF-1 to IF-6 are defined in Section 3.*

![Figure A-2 — W-01 Overview. Satisfies DASH-03 and DASH-06; the entry point for an analyst.](../design/wireframes/W01_overview.png)
*Figure A-2 — W-01 Overview. Satisfies DASH-03 and DASH-06; the entry point for an analyst.*

![Figure A-3 — W-02 Query log. Satisfies DASH-01, DASH-02 and DASH-07.](../design/wireframes/W02_query_log.png)
*Figure A-3 — W-02 Query log. Satisfies DASH-01, DASH-02 and DASH-07.*

![Figure A-4 — W-03 Source-IP attribution. Satisfies DASH-04, the direct answer to project requirement 10.](../design/wireframes/W03_source_ip_detail.png)
*Figure A-4 — W-03 Source-IP attribution. Satisfies DASH-04, the direct answer to project requirement 10.*

![Figure A-5 — W-04 Indicator store, provenance and allowlist. Satisfies DASH-05 and exposes FEED-04 and FEED-07.](../design/wireframes/W04_indicators.png)
*Figure A-5 — W-04 Indicator store, provenance and allowlist. Satisfies DASH-05 and exposes FEED-04 and FEED-07.*

![Figure A-6 — W-05 Feed health and sync audit. Satisfies DASH-06; renders FEED-10 and FEED-12.](../design/wireframes/W05_feeds_health.png)
*Figure A-6 — W-05 Feed health and sync audit. Satisfies DASH-06; renders FEED-10 and FEED-12.*

![Figure A-7 — W-06 Passive PCAP / Zeek analysis. Satisfies DASH-08.](../design/wireframes/W06_passive_analysis.png)
*Figure A-7 — W-06 Passive PCAP / Zeek analysis. Satisfies DASH-08.*

![Figure A-8 — Entity–relationship model for the indicator store and dashboard analytics (Section 6). Generated from the same model as schema.sql.](../design/storage/er_diagram.png)
*Figure A-8 — Entity–relationship model for the indicator store and dashboard analytics (Section 6). Generated from the same model as schema.sql.*


## Appendix B — Presentation II content pack

The official Presentation-II content is "SRS, Conceptual Design, Progress of Paper-I" (academic schedule row 5). The deck has been built from this document and is at docs/presentations/DNS_Filtering_Presentation_II.pptx — 8 slides, speaker notes on every slide, in the same template as the approved synopsis deck. The table below is the slide-by-slide mapping back to the sections of this SRS, so that the two cannot drift apart.

Note limitation L7: the scheduled window has passed, so the actual slot must be confirmed with the project coordinator. The deck does not print this on a slide; it is spoken from the slide-8 notes and recorded here and in §9.

| Slide | Content | What to say | Source |
|---|---|---|---|
| 1 | Title and team | Project title, group G-15, the three members with their lead roles, and the guide. Open by saying plainly that this is a design presentation: nothing has been implemented, every performance number is a target, and every dashboard figure is invented fixture data. Section 9 of this SRS records all ten limitations. | Deck slide 1; §9 |
| 2 | Feed subsystem requirements | FEED-01 to FEED-14 on one slide, two columns. Expand the five that carry design weight: FEED-03 normalisation, FEED-04 dedup with provenance, FEED-07 allowlist precedence, FEED-09 STIX/TAXII, FEED-10 last-good snapshot on failure. Say that no feed licence is cleared yet (L3) and no TAXII endpoint is confirmed (L4). | §4.1; §9 / L3, L4 |
| 3 | Dashboard requirements | DASH-01 to DASH-12 on one slide, two columns, anchored on DASH-04 source-IP attribution because that is point 10 of the project brief. Note DASH-10: hostile domains render as inert text, never as links. The query-log column contract with Saksham is still unsigned (L5). | §4.2; §7; §9 / L5 |
| 4 | Non-functional requirements | The four measurable targets NFR-01 to NFR-04 as headline cards, then the six binding constraints NFR-05 to NFR-10. Say the word "target" out loud for all four: none has been measured (L2). NFR-01 is our ≤1 ms slice of the project-level <100 ms budget, and its feasibility rests on the reversed-domain index, not on optimism. | §5; §9 / L2 |
| 5 | Conceptual design — architecture and data model | Context diagram and ER diagram side by side. Five components, three owners, interfaces IF-1 to IF-6; IF-1 is in-process, so a lookup costs no network hop. Then the three design decisions: reversed domain storage turns a suffix match into an indexed prefix scan, dedup keeps one indicator row with one provenance row per source, and expiry deactivates rather than deletes so an old block stays explainable. State the query-log retention figure as a chosen assumption (L8). | Appendix A, Figures A-1 and A-2; §3.2; §9 / L8 |
| 6 | Conceptual design — dashboard wireframes | All six screens W-01 to W-06 in one grid with the requirement each satisfies. Walk W-01 overview, W-02 query log, W-03 source-IP detail. Every number on every screen is illustrative fixture data (L9) and every domain uses a reserved TLD so nothing real is implicated. | Appendix A, Figures A-3 to A-8; §4.2; §9 / L9 |
| 7 | Progress of Paper I | Ten papers, all published after 2021, in four themes: DGA detection, DNS tunnelling, encrypted DNS, and STIX/TAXII. Then the research gap the paper argues — feeds and models are almost always evaluated separately, and no paper in the set evaluates one resolver running both in a single decision path that records which layer decided. Close with an honest done / in-progress / not-started split. All ten are arXiv preprints and their metrics have not been re-validated (L10). | Appendix D; §9 / L10 |
| 8 | Thank you and asks of the guide | Close with three specific asks: sign this SRS so v1.0 becomes the baseline, approve one threat-intelligence source under FEED-13 so ingestion can legally begin, and confirm the actual Presentation-II slot with the coordinator because the scheduled window has passed (L7). | Deck slide 8; Appendix C; §9 / L7 |


## Appendix C — Candidate feed licence register (FEED-13)

This register is REQUIRED BY FEED-13 and is deliberately incomplete. No licence below has been verified and no source is approved for use. A source may only be enabled after its terms have been read, recorded here and accepted by the guide. Feed contents must not be committed to the repository in any case.

| Candidate source | Kind | Licence / terms | Decision |
|---|---|---|---|
| Public aggregated domain blocklist | domain_list | Not verified | Candidate — do not enable until FEED-13 review |
| Community phishing feed | csv | Not verified | Candidate — do not enable until FEED-13 review |
| Hosts-file style blocklist | hosts | Not verified | Candidate — do not enable until FEED-13 review |
| Malware-domain tracker | domain_list | Not verified | Candidate — do not enable until FEED-13 review |
| TAXII 2.1 interoperability / test collection | stix_taxii | Not verified | Needed for FEED-09 verification (see L4) |
| Public Suffix List (supporting data, not a threat feed) | support | Not verified | Required for correct eTLD+1 handling in FEED-03 |
| Local manual entries | manual | N/A — created by the team | Enable; the only source usable today |

Columns to complete before PLAN-W10-G can proceed: exact source URL, licence name and URL, whether redistribution is permitted, whether attribution is required, date checked, and who approved it.


## Appendix D — Document control

| Version | Date | Author | Change | Reviewed by |
|---|---|---|---|---|
| 1.0 | 06 October 2026 | Gayatri Patil | First issue. Feed and dashboard requirements, storage concept, six wireframes, traceability, verification plan, limitations. | Pending — guide review not yet held |



| Prepared by | Reviewed by (Project Guide) |
|---|---|
| Gayatri Patil (23100BTCSAII14302) | Mr. Amit Dangi |
| Date: ____________ | Date: ____________ |

*Signature blocks are intentionally blank. This document has not yet been reviewed or signed.*
