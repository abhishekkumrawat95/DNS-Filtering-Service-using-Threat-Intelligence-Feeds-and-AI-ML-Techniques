#!/usr/bin/env python3
"""
Build the resolver SRS for the DNS Filtering Service.

Task:  DNSF-3 / PLAN-W09-S — resolver requirements and conceptual design.
Owner: Saksham Pathak — DNS Backend & Integration Lead.

Outputs:
    docs/SRS/SRS_Resolver_v1.0.md
    docs/SRS/SRS_Resolver_v1.0.docx        (embeds Figure R-1, R-2, R-3)
    docs/SRS/interface_review_record.md     (L5 / L6 review + sign-off sheet)
    docs/design/storage/schema_resolver_amendments.sql

The document is generated from one block model so the .md and .docx cannot
drift apart, and so the figures and the tables always come from the same
source of truth.

Usage:  python3 tools/build_resolver_srs.py
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

from docx import Document  # noqa: E402
from docx.shared import Pt, Cm, RGBColor  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH  # noqa: E402
from docx.enum.section import WD_ORIENT  # noqa: E402

OUT_SRS = os.path.join(ROOT, "docs", "SRS")
OUT_DESIGN = os.path.join(ROOT, "docs", "design")

INK = RGBColor(0x1E, 0x2A, 0x3A)
MUTED = RGBColor(0x5A, 0x64, 0x72)
CORAL = RGBColor(0xF0, 0x52, 0x3D)
TEAL = RGBColor(0x0F, 0xA3, 0xA3)
BLUE = RGBColor(0x3D, 0x7B, 0xEA)

DOC_DATE = "18 October 2026"
OWNER = "Saksham Pathak"
OWNER_ROLE = "DNS Backend & Integration Lead"
PROJECT = ("Domain Name Server (DNS) Filtering Service using Threat Intelligence "
           "Feeds and AI/ML Techniques")

# ===========================================================================
# § 3.2  Software interfaces
# ===========================================================================
INTERFACES = [
    ("IF-R-1", "Client → Resolver, DNS over UDP or TCP",
     "inbound",
     "RFC 1035 wire format on port 53 (and 5353 in the test lab). One query per "
     "datagram; TCP used for responses over 512 bytes and for truncated replies "
     "(RFC 7766). The resolver must accept EDNS(0) (RFC 6891)."),
    ("IF-R-2", "Client → Resolver, DNS over HTTPS",
     "inbound",
     "RFC 8484. HTTPS on port 443, HTTP/2 mandatory, media type "
     "application/dns-message. Both GET (?dns=<base64url>) and POST (raw wire "
     "format) must be supported. A resolver that refuses POST breaks the "
     "Firefox and Chrome secure-DNS modes."),
    ("IF-R-3", "Client → Resolver, DNS over DTLS",
     "inbound",
     "RFC 8094. DTLS on port 853, connection-oriented, one query per flight. "
     "Client certificate optional; when presented it is recorded for attribution."),
    ("IF-R-4", "Resolver → Upstream resolver",
     "outbound",
     "Configurable pool of upstream resolvers. DoT (RFC 7858) and DoH (RFC 8484) "
     "are preferred, plain UDP is the fallback. The resolver applies 0x20 case "
     "randomisation (RFC 8482) and QNAME minimisation (RFC 9156) on egress."),
    ("IF-R-5", "Resolver → Threat-intelligence subsystem",
     "inbound call",
     "IF-1 in the feed / dashboard SRS: lookup(domain) returns action, reason_code, "
     "indicator_id, source, confidence, matched_pattern. Synchronous, in-process, "
     "no network I/O, no exceptions on the hot path."),
    ("IF-R-6", "Resolver → query_log",
     "outbound write",
     "IF-2 and IF-3 in the feed / dashboard SRS. One row per decision, append-only, "
     "using the Appendix B column contract. The writer owns the "
     "correctness of ts, "
     "client_ip, action and latency_ms."),
    ("IF-R-7", "Resolver → Detection models",
     "outbound call",
     "Defined in this document, Appendix B. Two call shapes — a per-domain call for "
     "DGA scoring and a per-window call for tunnelling scoring. Synchronous, "
     "in-process, bounded by a timeout budget, and must never raise an exception "
     "into the resolver."),
    ("IF-R-8", "Passive analyser → findings",
     "outbound write",
     "IF-6 in the feed / dashboard SRS. One passive_run row plus aggregated "
     "passive_finding rows, reusing the same reason-code vocabulary as the live path."),
]

# ===========================================================================
# § 4  Functional requirements
# ===========================================================================
FUNCTIONAL = [
    ("4.1 Transport and protocol handling", "RES-T", [
        ("RES-T-01", "UDP listener",
         "The resolver must accept DNS queries over UDP on the configured port "
         "(53 in production, 5353 in the isolated test lab) and must set the "
         "source port of the reply to the port the query arrived on.",
         "Unit test: query sent from an ephemeral port receives a reply on that port."),
        ("RES-T-02", "TCP fallback",
         "When a UDP response would exceed the negotiated EDNS(0) buffer size, the "
         "resolver must retry the same query over TCP rather than truncate. A "
         "truncated response must set the TC bit and the client is expected to "
         "retry over TCP; the resolver must then serve the TCP response from cache "
         "when the answer is already known.",
         "Unit test: a response larger than the EDNS buffer is delivered intact over TCP."),
        ("RES-T-03", "EDNS(0)",
         "The resolver must support EDNS(0) (RFC 6891), must honour the client "
         "advertised UDP payload size (default 1232 bytes when absent) and must "
         "return an OPT record with the DO bit set when the DNSSEC OK bit was "
         "requested and the answer is DNSSEC-signed.",
         "Unit test: a query without EDNS is answered without an OPT record; a query "
         "with EDNS receives an OPT record."),
        ("RES-T-04", "DoH transport",
         "The resolver must expose a DNS over HTTPS endpoint per RFC 8484: HTTP/2, "
         "media type application/dns-message, and both the GET (base64url in the "
         "dns parameter) and POST (raw wire format) request forms.",
         "Integration test: one GET and one POST query return byte-identical answers."),
        ("RES-T-05", "DTLS transport",
         "The resolver must expose a DNS over DTLS endpoint per RFC 8094 and must "
         "handle a DTLS client certificate when one is presented, recording the "
         "certificate identity for attribution.",
         "Integration test: a query over a DTLS session returns a valid answer; a "
         "client certificate is reflected in the log row."),
        ("RES-T-06", "0x20 case randomisation",
         "The resolver must randomise the case of the query name in the outgoing "
         "query to an upstream resolver (RFC 8482) and must return the answer with "
         "the case the client used, so the client's own 0x20 check succeeds.",
         "Unit test: the upstream receives a name whose case differs from the "
         "client's; the reply preserves the client's case."),
        ("RES-T-07", "QNAME minimisation",
         "On egress the resolver must send only the labels needed to reach the "
         "authoritative servers (RFC 9156), and must restore the full name before "
         "the answer is cached or logged.",
         "Unit test: the upstream query contains fewer labels than the client's name "
         "and the cache key is the full name."),
        ("RES-T-08", "Concurrency",
         "The resolver must process queries concurrently using asyncio, and must "
         "support at least the number of concurrent in-flight queries named in the "
         "deployment configuration without degrading to a serial path.",
         "Load test: the configured concurrency target is sustained with a p95 "
         "latency inside the NFR-R-01 budget."),
        ("RES-T-09", "Transport identification",
         "Every query must be tagged with the transport it arrived on, and that tag "
         "must be written to the query log. The resolver must never attribute a "
         "query to a transport it did not observe.",
         "Unit test: a query on each of the three transports produces a log row with "
         "the matching transport value."),
    ]),

    ("4.2 Cache", "RES-C", [
        ("RES-C-01", "Positive and negative caching",
         "The resolver must cache both successful answers and negative answers "
         "(NXDOMAIN, NODATA). A negative entry must be stored with a TTL derived "
         "from the SOA MINIMUM of the authority section, or from the SOA TTL, and "
         "must never be stored longer than the configured negative-TTL ceiling.",
         "Unit test: an NXDOMAIN answered from cache on a second query and no "
         "second upstream call is made."),
        ("RES-C-02", "Cache key",
         "The cache key must be the tuple (normalised qname, qtype, qclass, DO bit). "
         "A different value of any element is a different cache entry. The DO bit "
         "is part of the key because it changes the answer.",
         "Unit test: the same name queried with the DO bit set and clear produces "
         "two separate entries."),
        ("RES-C-03", "TTL bounds",
         "The resolver must clamp every stored TTL to a configured minimum and a "
         "configured maximum, so that a hostile or broken authority cannot pin an "
         "entry in the cache indefinitely or expire a good answer immediately.",
         "Unit test: a response with TTL 0 and a response with TTL 86400 are both "
         "clamped to the configured range."),
        ("RES-C-04", "Eviction",
         "The cache must be bounded by a maximum entry count and must evict the "
         "least recently used entry when the bound is reached. The resolver must "
         "not exhaust memory because of a flood of unique names.",
         "Unit test: inserting max_entries + 1 entries evicts the least recently "
         "used one and the resident count never exceeds the bound."),
        ("RES-C-05", "Policy invalidation",
         "When the threat-intelligence subsystem reports a policy change — a new "
         "blocklist entry, an expiry, an allowlist change — the resolver must "
         "re-evaluate every cached decision that was an ALLOW for the affected "
         "domain, and must evict the entry if the new policy would block it. A "
         "cached ALLOW must never survive a policy change that would block it.",
         "Integration test: cache an allowed name, then publish it as malicious, "
         "then re-query and confirm the block takes effect without waiting for TTL "
         "expiry."),
        ("RES-C-06", "Block entries",
         "A block decision may be cached, but only as a negative entry with a short "
         "configurable TTL, and a block entry must be invalidated by any policy "
         "change in the same way as RES-C-05.",
         "Unit test: a blocked name is answered from cache within the block TTL and "
         "is re-evaluated after a policy change."),
        ("RES-C-07", "Cache hit accounting",
         "The resolver must record whether each decision was served from the cache "
         "or not, in a dedicated field that is independent of the reason for the "
         "decision. A blocked answer served from the cache is both a cache hit and "
         "a feed match, and the log must be able to express both.",
         "Unit test: a cached block produces a log row with cache_state = HIT and "
         "the original reason code intact."),
    ]),

    ("4.3 Decision pipeline and policy", "RES-D", [
        ("RES-D-01", "Normative stage order",
         "Every query must pass through the four stages in this order: "
         "(1) cache, (2) allowlist and threat-intelligence lookup, (3) machine "
         "learning detection, (4) forwarding upstream. The order is normative: it "
         "is what makes the cache effective, it keeps the threat-intelligence "
         "lookup off the network path, and it matches the system context diagram.",
         "Unit test: a query blocked by the feed must not reach stage 3 or 4; a "
         "query answered from the cache must not reach stage 2, 3 or 4."),
        ("RES-D-02", "Allowlist precedence",
         "An allowlist entry takes precedence over a blocklist entry for the same "
         "name, regardless of which feed or model produced the match. The "
         "allowlist is the administrator's explicit override.",
         "Unit test: a name present in both the allowlist and a feed is allowed, "
         "and the log records the allowlist as the reason."),
        ("RES-D-03", "Threat-intelligence lookup",
         "The resolver must call the feed subsystem through IF-R-5 with the "
         "normalised query name and must treat the result as authoritative for "
         "stage 2. The call must not perform network I/O and must not raise an "
         "exception into the query path.",
         "Unit test: a feed match blocks the query with the indicator id and "
         "matched pattern recorded."),
        ("RES-D-04", "Detector invocation",
         "The resolver must call the detection models through IF-R-7. The DGA "
         "detector is called per domain; the tunnelling detector is called with "
         "the per-client window maintained by the resolver. A detector that "
         "returns a score at or above its configured threshold causes a block.",
         "Unit test: a score above the threshold blocks the query and records "
         "model_name and model_score."),
        ("RES-D-05", "Per-client window",
         "The resolver must maintain a bounded per-client window of recent query "
         "metadata — timestamp, qname length, label entropy, query type — and must "
         "pass it to the tunnelling detector. The window is resolver state because "
         "tunnelling is a property of a client's behaviour over time, not of a "
         "single name.",
         "Unit test: the window passed to the detector contains the expected number "
         "of recent events for that client and none for another client."),
        ("RES-D-06", "Fail-open policy",
         "If a detector times out, raises, or is unavailable, the resolver must "
         "apply the configured fail-open or fail-closed policy. The default is "
         "fail-open, because a resolver that refuses every query during a model "
         "outage is a worse failure than one that briefly misses a threat. Every "
         "fail-open must be recorded in the log so the miss is auditable.",
         "Fault-injection test: a detector that always times out still produces "
         "answers, and each answer carries a recorded model miss."),
        ("RES-D-07", "Block response",
         "A blocked query must be answered with the configured block RCODE and an "
         "RFC 8914 Extended DNS Error identifying the policy that caused the "
         "block. The resolver must not contact an upstream resolver for a blocked "
         "name.",
         "Unit test: a blocked query returns the configured RCODE with an EDE "
         "option and no upstream traffic is generated."),
        ("RES-D-08", "Upstream selection",
         "The resolver must select an upstream from a configured pool, skipping an "
         "upstream that is failing, and must fall through to the next upstream on a "
         "timeout or a SERVFAIL.",
         "Unit test: with the first upstream failing, the query is served by the "
         "second and the log records which upstream answered."),
        ("RES-D-09", "Upstream transport",
         "The resolver must prefer an encrypted upstream transport (DoT or DoH) and "
         "must fall back to plain UDP only when no encrypted upstream is "
         "configured or all encrypted upstreams fail. Plain-UDP fallback must be "
         "a deliberate configuration decision, not a silent default.",
         "Unit test: with an encrypted upstream configured, no plain-UDP query is "
         "emitted."),
        ("RES-D-10", "Answer handling",
         "A successful upstream answer must be stored in the cache with the TTL "
         "clamped per RES-C-03, and must be returned to the client with the case "
         "the client used, per RES-T-06.",
         "Unit test: the answer in the cache and the answer returned to the client "
         "both match the expected records."),
    ]),

    ("4.4 Error handling and RCODE semantics", "RES-E", [
        ("RES-E-01", "RCODE mapping",
         "The resolver must map each outcome to exactly one RCODE, and the mapping "
         "must be configurable rather than hard-coded per call site. The default "
         "mapping is given in the table below.",
         "Unit test: each outcome in the mapping table produces the specified RCODE."),
        ("RES-E-02", "Malformed query",
         "A query that cannot be parsed must be answered with FORMERR if a reply "
         "is possible, and must otherwise be dropped. A malformed query must never "
         "raise an exception into the event loop.",
         "Fuzz test: a corpus of malformed queries produces no unhandled exception "
         "and no crash."),
        ("RES-E-03", "Unsupported query type",
         "A query for a type the resolver does not support must be answered with "
         "NOTIMP. A type the resolver does support but for which the name has no "
         "records must be answered with NOERROR and an empty answer section "
         "(NODATA), not NXDOMAIN.",
         "Unit test: an unsupported type returns NOTIMP; a supported type with no "
         "record returns NOERROR with zero answers."),
        ("RES-E-04", "Upstream timeout",
         "A timeout on an upstream query must cause the resolver to try the next "
         "upstream. When every upstream has failed, the resolver must return "
         "SERVFAIL and must record the failure in the log.",
         "Fault-injection test: all upstreams time out; the client receives "
         "SERVFAIL and the log records the failure."),
        ("RES-E-05", "Upstream refusal",
         "A REFUSED or SERVFAIL rcode from one upstream must be treated as a "
         "failure of that upstream for this query, and the next upstream must be "
         "tried. The rcode the client receives is governed by RES-E-04, not copied "
         "blindly from the upstream.",
         "Fault-injection test: the first upstream returns REFUSED; the client "
         "receives the answer from the second upstream."),
        ("RES-E-06", "Negative answers",
         "NXDOMAIN and NODATA from an upstream must be propagated to the client "
         "unchanged and cached as negative entries per RES-C-01. The resolver must "
         "not convert a negative answer into a block.",
         "Unit test: an upstream NXDOMAIN reaches the client as NXDOMAIN and is "
         "served from cache on a repeat query."),
        ("RES-E-07", "Truncation",
         "A truncated UDP response must set the TC bit and must not be cached as a "
         "complete answer. The resolver must not cache a truncated response.",
         "Unit test: a truncated upstream response is not present in the cache "
         "afterwards."),
        ("RES-E-08", "Flood protection",
         "The resolver must apply a per-client and per-source rate limit. A query "
         "over the limit must be dropped without generating an upstream query and "
         "without generating a large volume of error replies. A rate-limited query "
         "must be recorded in the log with a distinct reason code.",
         "Load test: a client exceeding the configured rate receives no upstream "
         "traffic and the log shows the rate-limit reason."),
        ("RES-E-09", "Feed subsystem unavailable",
         "If the feed subsystem is unavailable, the resolver must continue to "
         "serve queries using stages 1, 3 and 4, and must record that the "
         "threat-intelligence stage did not produce a result. The resolver must "
         "not fail open or closed on the whole query because one stage is down.",
         "Fault-injection test: the feed subsystem raises; queries are still "
         "answered and each log row records the feed miss."),
        ("RES-E-10", "Extended DNS Errors",
         "The resolver must attach an RFC 8914 Extended DNS Error to responses "
         "where the plain RCODE does not explain the outcome, including blocked "
         "queries, filtered queries, and upstream failures. The EDE code used for "
         "a block must be configurable.",
         "Unit test: a blocked query carries an EDE option with the configured code."),
        ("RES-E-11", "No internal disclosure",
         "An error returned to a client must not reveal the identity of the "
         "upstream resolver, an internal hostname, a file path, or a stack trace. "
         "Detail belongs in the resolver's own log only.",
         "Unit test: a forced internal error returns a bare RCODE with no "
         "internal identifiers in the response."),
    ]),

    ("4.5 Logging and observability", "RES-L", [
        ("RES-L-01", "One row per decision",
         "The resolver must write exactly one query_log row for every query it "
         "decides, including queries that are blocked, that fail, that are rate "
         "limited, and that are answered from the cache.",
         "Unit test: N queries produce exactly N log rows."),
        ("RES-L-02", "Append-only",
         "The log must be append-only. A row, once written, must never be updated "
         "or deleted by the resolver, and a retention policy may remove rows but "
         "must never modify them.",
         "Test: a full query cycle followed by a policy change leaves the "
         "existing row byte-identical."),
        ("RES-L-03", "Non-blocking write",
         "The log write must not delay the response to the client. The resolver "
         "must use a bounded queue and a background writer; when the queue is "
         "full the resolver must drop the oldest pending row and increment a "
         "counter, and must never fail a query because the log is behind.",
         "Load test: with the sink stalled, queries are still answered inside the "
         "latency budget and a drop counter increments."),
        ("RES-L-04", "Latency measurement",
         "The recorded latency_ms must be the total time the resolver spent "
         "handling the query, measured from accepting the query to returning the "
         "response, and must be the value used to demonstrate NFR-R-01.",
         "Unit test: the recorded latency is positive and is less than the "
         "measured wall-clock time for the same query."),
        ("RES-L-05", "Metrics",
         "The resolver must expose counters for each action and reason code, a "
         "histogram of query latency, a gauge of cache occupancy and hit ratio, "
         "and counters for upstream failures, model timeouts and dropped log "
         "rows.",
         "Test: after a scripted workload, every counter is present and the cache "
         "gauge matches the resident entry count."),
        ("RES-L-06", "Attribution data",
         "The log must record the source IP of the client and the transport it "
         "used, so that a blocked domain can be attributed to a client. This is "
         "the only source of the attribution the dashboard presents.",
         "Test: a query from a known address produces a row whose client_ip is "
         "that address."),
        ("RES-L-07", "Data minimisation",
         "The resolver must not write the DNS payload of a response, the contents "
         "of a TXT record, or any packet capture to the query log. The query name "
         "and the decision are sufficient for the stated purposes.",
         "Test: a TXT query with a distinctive payload does not appear in the "
         "log row."),
    ]),

    ("4.6 Passive analysis", "RES-P", [
        ("RES-P-01", "Capture ingestion",
         "The passive analyser must read a PCAP file and a Zeek TSV log from disk "
         "and must extract the DNS query metadata it needs. It must not open a "
         "live socket and must not send a single packet.",
         "Integration test: a capture is processed and produces findings; no "
         "network traffic is generated during the run."),
        ("RES-P-02", "Shared detection logic",
         "The passive analyser must reuse the same detection logic and the same "
         "reason-code vocabulary as the live path, so that a finding offline and a "
         "block online are directly comparable. A separate offline-only model "
         "would make the passive results untrustworthy.",
         "Test: a capture that the live path would block produces a passive "
         "finding with the same reason code."),
        ("RES-P-03", "Offline only",
         "Passive analysis must be a separate, explicitly invoked operation. It "
         "must not run continuously and it must not write to the live cache or to "
         "the live decision path.",
         "Test: running a passive analysis leaves the live cache population "
         "unchanged."),
        ("RES-P-04", "Safe handling of hostile input",
         "The analyser must treat a capture file as untrusted input: it must parse "
         "defensively, it must never execute or reconstruct a payload, and it must "
         "not resolve the names it finds. Passive analysis is run against "
         "material that may contain live malware infrastructure, so it must never "
         "generate traffic.",
         "Test: a malformed or hostile capture produces a clean error, not a "
         "crash, and the run generates no DNS traffic."),
        ("RES-P-05", "Run and finding records",
         "The analyser must record one passive_run row describing the input and "
         "the outcome, and one aggregated passive_finding row per distinct finding, "
         "with the client address, the query name, the detection, the score, the "
         "first and last timestamp and the hit count.",
         "Integration test: a capture produces exactly one run row and one row per "
         "distinct finding, with the correct hit count."),
        ("RES-P-06", "Determinism",
         "The same capture file processed twice must produce the same findings, "
         "the same scores and the same row counts. This makes the analyser "
         "testable and makes a reported result reproducible.",
         "Test: two runs over the same file produce byte-identical finding rows."),
    ]),
]

# ===========================================================================
# § 5  Non-functional requirements
# ===========================================================================
NFR = [
    ("NFR-R-01", "Average lookup latency",
     "The average end-to-end lookup time must stay under 100 ms.",
     "Target. Not yet measured. Instrumented from the resolver's own latency_ms.",
     "Load test with a scripted query mix; report mean and p95."),
    ("NFR-R-02", "Tail latency",
     "The 95th percentile lookup time must stay under 250 ms.",
     "Target. Not yet measured.", "Same load test as NFR-R-01."),
    ("NFR-R-03", "Cache hit path",
     "A query answered from the cache must complete within 2 ms at the 95th "
     "percentile, measured inside the resolver.",
     "Target. Not yet measured.",
     "Micro-benchmark that pre-populates the cache and measures the hit path only."),
    ("NFR-R-04", "Inference budget",
     "A detection call must not take more than 5 ms at the 95th percentile, and "
     "the resolver must enforce that budget with a timeout rather than waiting "
     "indefinitely for a model.",
     "Target. Not yet measured. The budget is derived from the 0.041 ms per-sample "
     "figure reported for DNS-HyXNet, with a large margin for a general-purpose "
     "implementation.",
     "Benchmark of the detector call in isolation, plus a fault-injection test "
     "that proves the timeout fires."),
    ("NFR-R-05", "Throughput",
     "The resolver must sustain the configured concurrent query rate without "
     "falling behind on the event loop.",
     "Target. Not yet measured. The rate is a deployment configuration value, not "
     "yet chosen for this project.",
     "Load test with a configurable arrival rate; record the sustained rate and the "
     "event-loop lag."),
    ("NFR-R-06", "Availability",
     "The resolver must remain available under a sustained load, and a failure in "
     "any single stage must not take the whole resolver down.",
     "Target. Not yet measured. The fail-open behaviour of RES-E-09 and "
     "RES-D-06 is what makes this achievable.",
     "Fault injection at each stage, with the availability of the other stages "
     "observed throughout."),
    ("NFR-R-07", "Bounded memory",
     "The resolver's memory use must be bounded regardless of query volume, and "
     "the cache must respect its configured entry limit.",
     "Target. Not yet measured.",
     "Soak test with a high cardinality of unique names; watch the resident set."),
    ("NFR-R-08", "Runtime",
     "Python 3.10 or later, asyncio for concurrency, and a DNS library that "
     "supports UDP, TCP, DoT and DoH. The implementation stack is Python.",
     "Constraint from the project brief.",
     "Recorded here; verified by the implementation in PLAN-W10-S."),
    ("NFR-R-09", "Reproducibility",
     "A configuration file, a versioned policy and a fixed random seed must be "
     "sufficient to reproduce a measured result exactly.",
     "Constraint. Required for the project report and for the manuscripts.",
     "A test that re-runs a recorded workload and asserts an identical result."),
    ("NFR-R-10", "Safety of the test environment",
     "All testing must run against a synthetic or fixture dataset and an isolated "
     "virtual lab. No live malware, no live command-and-control infrastructure and "
     "no public feed may be enabled during development.",
     "Constraint from the project brief and from the institute's own instruction "
     "that safe, authorised data and environments are used.",
     "Reviewed configuration; the passive analyser and the feed subsystem both "
     "default to fixtures."),
    ("NFR-R-11", "Data minimisation",
     "The resolver must not persist DNS payloads and must not retain packet "
     "captures after analysis.",
     "Constraint. Reinforced by RES-L-07 and RES-P-04.",
     "Test as in RES-L-07 and RES-P-04."),
    ("NFR-R-12", "Change safety",
     "A change to the log schema, to the interface contracts or to the policy "
     "format must be versioned, and a change to a shared contract must be agreed "
     "by every workstream that implements it.",
     "Constraint. This is the rule behind the L5 and L6 sign-off in Appendix B.",
     "Documented sign-off; a contract change without a sign-off is a review "
     "failure."),
]

# ===========================================================================
# § 6.3  RCODE mapping
# ===========================================================================
RCODES = [
    ("Allowed, answered from cache", "NOERROR (0)", "The cached answer is returned.", "cache_hit"),
    ("Allowed, resolved upstream", "NOERROR (0)", "The upstream answer is returned and cached.", "upstream"),
    ("Allowed by the allowlist", "NOERROR (0)", "The name is explicitly permitted; the upstream is still queried.", "allowlist"),
    ("Blocked by a threat feed", "Configured block RCODE", "Default REFUSED (5), with an EDE option.", "feed_match"),
    ("Blocked by a detection model", "Configured block RCODE", "Same default as a feed block.", "dga_model / tunnel_model"),
    ("Blocked by local policy", "Configured block RCODE", "For example a locally configured deny list.", "policy"),
    ("Name does not exist", "NXDOMAIN (3)", "Propagated from the upstream and cached negatively.", "upstream"),
    ("Name exists, no records of the type", "NOERROR (0)", "Empty answer section, with a SOA in the authority section.", "upstream"),
    ("Unsupported query type", "NOTIMP (4)", "The query type is not supported.", "policy"),
    ("Query could not be parsed", "FORMERR (1)", "The query is malformed.", "policy"),
    ("Every upstream failed", "SERVFAIL (2)", "After the upstream pool has been exhausted.", "upstream"),
    ("Client rate limit exceeded", "No reply", "The query is dropped to avoid an amplification storm.", "rate_limit"),
    ("Model unavailable, fail-open", "As the query would otherwise resolve", "The miss is recorded in the log.", "policy"),
]

# ===========================================================================
# Appendix B — the two cross-team contracts
# ===========================================================================
L5_BASELINE = [
    ("id", "INTEGER", "NOT NULL", "Primary key. Assigned by the store."),
    ("ts", "TEXT", "NOT NULL", "ISO-8601 UTC, millisecond precision. The moment the decision was made, not the moment the query arrived."),
    ("client_ip", "TEXT", "NOT NULL", "Source address of the client as observed on the wire."),
    ("qname", "TEXT", "NOT NULL", "'normalised query name' — the rule is not written down here. See L5-A5."),
    ("qtype", "TEXT", "NOT NULL", "A, AAAA, TXT, MX, HTTPS, …"),
    ("transport", "TEXT", "NOT NULL", "CHECK (transport IN ('udp','tcp','dot','doh','dtls')), as observed on the wire."),
    ("action", "TEXT", "NOT NULL", "CHECK (action IN ('allowed','blocked'))."),
    ("reason_code", "TEXT", "NOT NULL", "cache_hit | allowlist | feed_match | dga_model | tunnel_model | policy | upstream. The first value describes how the answer was obtained, not why the decision was taken. See L5-A2."),
    ("matched_indicator_id", "INTEGER", "NULL", "REFERENCES indicator(id) ON DELETE SET NULL. See L5-A4."),
    ("model_name", "TEXT", "NULL", "The model that decided. NULL when no model ran."),
    ("model_score", "REAL", "NULL", "The model score in [0,1]. NULL when no model ran."),
    ("latency_ms", "REAL", "NOT NULL", "Total resolver handling time in milliseconds. The NFR-R-01 evidence."),
    ("upstream_rcode", "TEXT", "NULL", "The RCODE the upstream returned. NULL when the upstream was never contacted."),
]

L5_AMENDMENTS = [
    ("L5-A1", "Add rcode",
     "rcode  TEXT  NOT NULL",
     "The RCODE actually returned to the client.",
     "The proposed schema has no way to record what the client received. "
     "upstream_rcode is NULL on every block, because a blocked name never reaches "
     "an upstream, and the block RCODE is the single most important fact about a "
     "blocked query. Without this column the log cannot answer 'what did the "
     "client get', and the dashboard's blocked-query view cannot show the outcome "
     "it produced."),
    ("L5-A2", "Split cache_state out of reason_code",
     "cache_state  TEXT  NOT NULL",
     "hit | miss | bypass | stale.",
     "The proposed reason_code enum mixes two different questions: why the "
     "decision was taken, and how the answer was obtained. 'cache_hit' is the "
     "only value of that enum that describes the second question. A blocked answer "
     "served from the cache is simultaneously a cache hit and a feed match, and "
     "the proposed schema cannot express that. Splitting the field keeps the "
     "reason codes meaningful and lets the dashboard compute a real hit ratio."),
    ("L5-A3", "Add qclass",
     "qclass  TEXT  NOT NULL",
     "The query class, normally IN.",
     "A DNS query carries a class. The proposed schema cannot distinguish an IN "
     "query from a CH or HS query, so two different queries can collide in a "
     "query-name analysis and the row is ambiguous."),
    ("L5-A4", "Protect the log from the foreign key",
     "matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE RESTRICT",
     "The indicator reference must not be silently nulled.",
     "IF-2 in the feed / dashboard SRS states that the log is append-only, but "
     "ON DELETE SET NULL means that deleting an indicator rewrites historical log "
     "rows. That is a direct contradiction between the interface contract and the "
     "schema, and it would silently destroy the audit trail the whole log "
     "exists to provide. RESTRICT makes the conflict explicit; a retention job "
     "that trims indicators must not be able to reach back into the log."),
    ("L5-A5", "Define the normalisation rule once",
     "norm_qname(q) = lowercase(q), strip the trailing dot, convert to punycode "
     "(IDNA A-label) if it is not already.",
     "One function, used by the resolver, by the feed subsystem and by the log "
     "writer.",
     "indicator.domain is documented as 'lowercase, no trailing dot, punycode' "
     "but query_log.qname is only documented as 'normalised query name'. Two "
     "different definitions of the same word is how a match succeeds in the feed "
     "subsystem and then fails to join in the dashboard. The rule has to be "
     "written down once and used everywhere, including for the reverse form used "
     "by the suffix index."),
    ("L5-A6", "Record which upstream answered",
     "upstream  TEXT  NULL",
     "The identity of the upstream that produced the answer. NULL when the answer "
     "came from the cache.",
     "upstream_rcode is non-NULL only when an upstream was contacted, but the "
     "proposed schema does not say which one. With a pool of upstreams, an "
     "operator cannot tell a slow upstream from a broken one, and NFR-R-01 cannot "
     "be attributed to a hop."),
    ("L5-A7", "Keep the 'dot' transport value reserved",
     "transport CHECK (transport IN ('udp','tcp','dot','doh','dtls'))",
     "Retained, with a note.",
     "The project scope is UDP, DTLS and DoH. DNS over TLS is not in scope but the "
     "value is already in the proposed enum and DoT is a trivial addition on the "
     "same listener. Rather than remove a value another workstream has already "
     "written against, this contract records it as reserved and out of scope for "
     "v1.0."),
]

L6_CONTRACT = [
    ("Shape A — per domain", "DGA classification",
     "predict_domain(domain: str) -> Prediction",
     "One normalised domain name.",
     "label: dga | benign; score in [0,1]; model_name; model_version."),
    ("Shape B — per window", "Tunnelling classification",
     "predict_window(client_id: str, window: list[QueryEvent]) -> Prediction",
     "The resolver's per-client window: timestamp, qname length, label entropy, "
     "query type, and the count of distinct subdomains. The window is owned and "
     "assembled by the resolver.",
     "label: tunnel | benign; score in [0,1]; model_name; model_version."),
]

L6_RULES = [
    ("L6-01", "Score range",
     "The score is a real number in the closed interval [0,1], where a larger "
     "value means more likely malicious. The resolver treats a score greater than "
     "or equal to the configured threshold as a block."),
    ("L6-02", "No exceptions",
     "A detector call must not raise an exception into the resolver. An internal "
     "failure must be reported as a failure to score, which the resolver applies "
     "the fail-open or fail-closed policy to, per RES-D-06."),
    ("L6-03", "Timeout budget",
     "A detector call must complete within the budget set by NFR-R-04, and the "
     "resolver enforces the budget with its own timeout. A detector that exceeds "
     "the budget is abandoned, not awaited."),
    ("L6-04", "Determinism",
     "The same input must produce the same output, for the same model version. A "
     "detector that is not deterministic cannot be regression tested and its "
     "results cannot be defended in a viva."),
    ("L6-05", "Versioning",
     "Every result carries model_name and model_version. The resolver records "
     "model_name and model_score in the log; model_version is recorded in the "
     "configuration so that a logged score can be traced to the exact model that "
     "produced it."),
    ("L6-06", "Model ownership",
     "The detection owner maintains the model, the training data, the feature "
     "extraction and the evaluation. The resolver owns the window, the timeout, "
     "the threshold and the logging. Neither side may change the other's part "
     "without the sign-off recorded in this appendix."),
    ("L6-07", "No training-time coupling",
     "The live path must not retrain, reload or mutate a model. A model is "
     "loaded at start-up and swapped only through a controlled restart, so that "
     "the behaviour of a running resolver is explainable after the fact."),
]

# ===========================================================================
# § 9  Limitations
# ===========================================================================
LIMITATIONS = [
    ("L1", "Nothing in this document is built yet.",
     "Version 1.0 is a specification. No part of the resolver, the cache, the "
     "policy engine, the passive analyser or the log writer has been implemented, "
     "measured or tested. Implementation begins with PLAN-W10-S."),
    ("L2", "All performance figures are targets, not measurements.",
     "NFR-R-01 to NFR-R-07 come from the project proposal and from the literature "
     "cited in the synopsis. They have not been reproduced on this project's own "
     "code or hardware and must not be quoted as results."),
    ("L3", "The query_log contract is agreed in principle but not yet signed.",
     "Appendix B specifies the L5 contract in full and proposes seven "
     "amendments to "
     "the column set that the feed / dashboard SRS proposed. The amendments need "
     "the store owner's agreement before either side codes against them. Until "
     "then the contract is a proposal, not an agreement."),
    ("L4", "The model-score contract is specified but unsigned.",
     "Appendix B specifies the L6 contract in full. It needs the detection "
     "owner's sign-off. The resolver cannot be coded against a model interface "
     "that is still a proposal."),
    ("L5", "No feed licence is verified, so no feed may be enabled.",
     "The feed / dashboard SRS records the same limitation. Until a licence is "
     "cleared, every feed lookup in testing runs against a fixture, and the "
     "resolver's block path can be tested but not its live intelligence."),
    ("L6", "The presentation slot is not confirmed.",
     "Appendix C records the state of the Presentation-II window. The content "
     "exists, but the slot itself has to be confirmed with the coordinator, and "
     "no slot has been assumed."),
    ("L7", "The diagrams are drawn, not executed.",
     "Figures R-1, R-2 and R-3 are hand-built from this specification. They have "
     "not been validated against running code, because there is no running code. "
     "They are expected to change when the implementation starts."),
    ("L8", "The upstream behaviour is assumed, not observed.",
     "RES-E-05, RES-E-08 and the upstream pool behaviour assume a conventional "
     "recursive resolver. The behaviour of the specific upstreams the project will "
     "use has not been characterised."),
    ("L9", "The passive analyser has never seen a hostile capture.",
     "RES-P-04 is written from the principle that a capture is untrusted input, "
     "but the defensive parsing rules have not been tested against a real "
     "adversarial capture. This is a known gap, not a solved problem."),
    ("L10", "Cited paper metrics were not re-validated here.",
     "The 0.041 ms per-sample figure used to derive the NFR-R-04 budget is "
     "carried over from the project literature. It should be checked against the "
     "source PDF before it is repeated in a manuscript."),
]

NEXT_STEPS = [
    ("Agree the amended query_log column set (Appendix B, L5-A1 … L5-A7)",
     "Saksham Pathak with Gayatri Patil", "PLAN-W10-S, PLAN-W10-G"),
    ("Agree the model-score contract (Appendix B, IF-R-7)",
     "Abhishek Kumrawat with Saksham Pathak", "PLAN-W11-G, PLAN-W11-S"),
    ("Apply the seven L5 amendments to the storage schema",
     "Gayatri Patil", "PLAN-W10-G"),
    ("Stand up a fixture feed so the block path can be tested without a licence",
     "Gayatri Patil", "PLAN-W10-S"),
    ("Confirm the actual presentation slot with the coordinator",
     "Saksham Pathak with the coordinator", "M05, M07"),
    ("Obtain guide review and signature on this SRS",
     "Saksham Pathak", "Review-II (12-18 Oct 2026)"),
]

# ===========================================================================
# § 7  Traceability
# ===========================================================================
TRACEABILITY = [
    ("Project brief requirement 1 — secure resolver that blocks malicious names",
     "RES-D-01 … RES-D-10, RES-E-01, RES-E-10", "Partly covered. The decision "
     "logic is specified; the implementation does not exist."),
    ("Project brief requirement 2 — blacklists and threat feeds with STIX/TAXII",
     "RES-D-03, RES-E-09, IF-R-5, L5-A1 … L5-A6",
     "The resolver's side is specified. The feed subsystem and STIX/TAXII are "
     "specified in the feed / dashboard SRS."),
    ("Project brief requirement 3 — AI/ML detection of DGA and botnet domains",
     "RES-D-04, RES-D-05, RES-D-06, IF-R-7, NFR-R-04",
     "The resolver's side is specified, including the window ownership and the "
     "timeout budget. The models themselves belong to the detection workstream."),
    ("Project brief requirement 4 — detect DNS tunnelling",
     "RES-D-04, RES-D-05, RES-P-02, IF-R-7",
     "Specified, including the ownership of the per-client window."),
    ("Project brief requirement 5 — allow benign, block malicious",
     "RES-D-02, RES-D-07, RES-E-06, § 6.3 RCODE mapping", "Specified."),
    ("Project brief requirement 6 — DNS over UDP, DTLS and HTTPS",
     "RES-T-01 … RES-T-09, IF-R-1 … IF-R-3",
     "Specified. The transports share one pipeline and one log path."),
    ("Project brief requirement 7 — scalable, average lookup under 100 ms",
     "NFR-R-01, NFR-R-02, NFR-R-05, NFR-R-07, RES-C-01 … RES-C-04",
     "Specified as targets. Not measured, and must not be quoted as results."),
    ("Project brief requirement 8 — DNS caching",
     "RES-C-01 … RES-C-07, NFR-R-03", "Specified."),
    ("Project brief requirement 9 — active and passive analysis",
     "RES-P-01 … RES-P-06, IF-R-8", "Specified. Passive analysis is offline "
     "only and reuses the live detection logic."),
    ("Project brief requirement 10 — web interface showing domains and source IPs",
     "RES-L-01 … RES-L-07, L5-A1, L5-A2, L5-A6",
     "The resolver's side of the data contract is specified. The dashboard itself "
     "belongs to the feed / dashboard SRS."),
]

# ===========================================================================
# § 8  Verification plan
# ===========================================================================
VERIFICATION = [
    ("Transport", "RES-T-01 … RES-T-09",
     "Unit tests for the protocol normaliser; integration tests against a local "
     "listener for each of the three transports; a round-trip test that the same "
     "query over UDP, TCP, DoH and DTLS yields the same answer.",
     "A test per requirement, all runnable offline against a local upstream stub."),
    ("Cache", "RES-C-01 … RES-C-07",
     "Unit tests with a controlled clock for the TTL behaviour, a fixture test "
     "for the eviction bound, and a policy-change test that proves a cached allow "
     "is revoked.",
     "The policy-change test is the important one; it is the behaviour the "
     "dashboard's accuracy depends on."),
    ("Decision pipeline", "RES-D-01 … RES-D-10",
     "Unit tests with a stubbed feed and a stubbed detector, asserting the stage "
     "order by recording the call sequence.",
     "The stage-order assertion is the one that protects the design."),
    ("Error handling", "RES-E-01 … RES-E-11",
     "A table-driven test over the RCODE mapping, fault injection at each "
     "dependency, a malformed-input fuzz corpus, and a leak test that inspects a "
     "forced error response for internal identifiers.",
     "The fuzz corpus is generated, not hand-written, so it grows with the parser."),
    ("Logging", "RES-L-01 … RES-L-07",
     "A count test that N queries produce N rows, a sink-stall test that proves "
     "the response path is not blocked, and a minimisation test that asserts a "
     "TXT payload never reaches the log.",
     "The count test is the one that proves the dashboard can be trusted."),
    ("Passive analysis", "RES-P-01 … RES-P-06",
     "A fixture capture processed twice for determinism, a malformed capture for "
     "defensive parsing, and a network-capture assertion that the run generates "
     "no traffic.",
     "The no-traffic assertion is enforced by running the test with outbound "
     "network access denied."),
    ("Non-functional", "NFR-R-01 … NFR-R-07",
     "A load generator with a fixed arrival rate and a fixed query mix, reporting "
     "mean, p50, p95 and p99 latency, the hit ratio and the event-loop lag.",
     "The query mix and the arrival rate are recorded with the result so that a "
     "number can be reproduced."),
    ("Contracts", "L5-A1 … L5-A7, IF-R-7",
     "A contract test that runs against the other workstream's implementation of "
     "the shared interface, plus a schema check that the amended columns exist "
     "with the agreed types and constraints.",
     "This is the test that turns a signed contract into an enforced one."),
]

# ===========================================================================
# Appendix C — presentation slot
# ===========================================================================
SLOT_ROWS = [
    ("Presentation-I (M02)", "24-31 Aug 2026", "CLOSED",
     "The deck exists. No in-window delivery evidence.",
     "Audit verdict MISSED. The delivery record must come from the coordinator."),
    ("Presentation-II (M05)", "21-28 Sep 2026", "CLOSED",
     "The content exists in the feed / dashboard SRS and the Presentation-II "
     "deck. The slot itself was not used.",
     "Audit verdict NOT MET. The content is carried to the next assigned slot."),
    ("Presentation-III (M07)", "19-26 Oct 2026", "OPEN",
     "Requires detail design, implementation and testing, and the progress of "
     "Paper-I and Paper-II.",
     "This SRS supplies the detail design. The implementation and testing "
     "content is PLAN-W12-S and PLAN-W13-S, and does not yet exist."),
    ("Review-II (M06)", "12-18 Oct 2026", "CLOSING",
     "Requires the project report and the progress of Manuscript-I and II.",
     "This SRS is offered as the resolver's contribution to the requirements "
     "chapter. The manuscripts are a separate deliverable and are not drafted."),
]


# ===========================================================================
# Document body — one block list, rendered to both .md and .docx
# ===========================================================================
def build_blocks():
    B = []
    add = B.append

    # ---------------- cover ----------------
    add(("title", "SOFTWARE REQUIREMENTS SPECIFICATION"))
    add(("subtitle", "DNS Filtering Resolver — transports, cache, decision pipeline, "
                     "error semantics and passive analysis"))
    add(("meta", [
        ("Project", PROJECT),
        ("Course", "BTCS706N / BTIT706N  ·  Major Project  ·  Group G-15"),
        ("Institute", "Shri Vaishnav Vidyapeeth Vishwavidyalaya, Indore — "
                      "Shri Vaishnav Institute of Information Technology"),
        ("Document", "SRS_Resolver_v1.0  ·  PLAN-W09-S (DNSF-3)"),
        ("Owner", f"{OWNER} — {OWNER_ROLE}"),
        ("Version / date", f"1.0  ·  {DOC_DATE}"),
        ("Status", "Draft for guide review — nothing in this document is implemented "
                   "or measured"),
    ]))
    add(("callout", "h",
     "DOCUMENT STATUS — READ FIRST"))
    add(("callout", "p",
     "This is a specification. No part of the resolver described here has been "
     "implemented, populated, measured or tested. Every performance figure in §5 is "
     "a target, not a result, and must not be quoted as one. Two cross-team "
     "contracts are specified in full in Appendix B and still need a signature "
     "from the workstream that owns the other half."))
    add(("toc",))

    # ---------------- 1 introduction ----------------
    add(("h1", "1. Introduction"))
    add(("h2", "1.1 Purpose"))
    add(("p", "This document specifies the DNS Filtering Resolver: the component "
              "that accepts a DNS query, decides whether it may be answered, answers "
              "it, and records what it did. It covers the three transports the "
              "project requires, the cache, the four-stage decision pipeline, the "
              "error semantics, the decision log, and the passive analysis mode."))
    add(("p", "It is the resolver-side counterpart to the Threat Intelligence Feed "
              "and Monitoring Dashboard SRS. The two documents describe one system "
              "split across three workstreams, and they meet at the interfaces in "
              "§3.2. Where this document and that one disagree, that one has not "
              "been updated yet — the disagreement is recorded in Appendix B "
              "rather than resolved silently."))

    add(("h2", "1.2 Scope"))
    add(("h3", "In scope"))
    for t in [
        "The resolver front end: DNS over UDP, DNS over DTLS and DNS over HTTPS.",
        "The protocol normaliser and the four-stage decision pipeline.",
        "The cache, including TTL handling, eviction and policy invalidation.",
        "The error model: RCODE mapping, Extended DNS Errors, rate limiting and "
        "the behaviour of each dependency when it fails.",
        "The decision log: the columns written, their semantics, and the two "
        "cross-team contracts that the log depends on.",
        "The passive analysis mode for PCAP and Zeek TSV input.",
        "The interfaces this component exposes and consumes.",
    ]:
        add(("bullet", t))
    add(("h3", "Out of scope"))
    for t in [
        "The threat-intelligence subsystem, the indicator store and the dashboard — "
        "specified in the feed / dashboard SRS.",
        "The detection models, their training and their evaluation — owned by the "
        "detection workstream. This document specifies only the contract the "
        "resolver calls them through (IF-R-7).",
        "Upstream resolver selection policy beyond a configurable pool.",
        "Any content-filtering or parental-control product. This resolver answers "
        "or refuses; it does not rewrite.",
    ]:
        add(("bullet", t))

    add(("h2", "1.3 Definitions and abbreviations"))
    add(("table", ["Term", "Meaning"], [
        ("Resolver", "The component specified here. It receives queries, applies "
                     "the decision pipeline, and answers or refuses."),
        ("Stub resolver", "The client-side component that asks this resolver a "
                         "question on the user's behalf."),
        ("Upstream", "A resolver this one forwards to when it needs an answer it "
                     "cannot produce itself."),
        ("0x20", "RFC 8482 — randomising the case of the query name so that an "
                 "off-path attacker cannot forge a response."),
        ("QNAME minimisation", "RFC 9156 — sending only the labels needed to reach "
                               "the authoritative servers."),
        ("EDNS(0)", "RFC 6891 — the DNS extension mechanism that carries the "
                    "advertised UDP payload size and the DNSSEC OK bit."),
        ("EDE", "RFC 8914 — Extended DNS Errors, an OPT option that explains a "
                "response beyond the RCODE."),
        ("RCODE", "The four-bit response code in a DNS response. NOERROR, "
                  "NXDOMAIN, SERVFAIL, REFUSED, NOTIMP, FORMERR and the rest."),
        ("DGA", "Domain Generation Algorithm — a method of producing large numbers "
                "of candidate domains so that a static blocklist cannot keep up."),
        ("Tunnelling", "Carrying data inside DNS queries, usually by encoding it "
                       "into subdomain labels."),
        ("Window", "The bounded set of recent query metadata the resolver keeps "
                   "for one client, used to judge behaviour over time rather than "
                   "one name at a time."),
        ("Fail-open", "When a dependency is unavailable, continue without it and "
                      "record the miss, rather than refuse the query."),
        ("Fail-closed", "When a dependency is unavailable, refuse the query."),
    ], [3.6, 13.8]))

    add(("h2", "1.4 References"))
    add(("table", ["Ref", "Document or standard", "Relationship"], [
        ("[SRS-F]", "SRS — Threat Intelligence Feed Subsystem and Monitoring "
                    "Dashboard v1.0 (Gayatri Patil)",
         "Defines IF-1 … IF-6, the indicator store and the query_log table."),
        ("[CTX]", "System Context and Conceptual Architecture (Figure C-1)",
         "Defines the four-stage pipeline and the component ownership colours "
         "reproduced in Figure R-2."),
        ("[RFC 1035]", "Domain Names — Implementation and Specification",
         "The DNS message format this resolver parses."),
        ("[RFC 7766]", "DNS Transport Recommendations",
         "TCP fallback for truncated responses."),
        ("[RFC 8482]", "0x20 Encoding of DNS Names",
         "Case randomisation on egress."),
        ("[RFC 9156]", "DNS Queries Minimization",
         "QNAME minimisation on egress."),
        ("[RFC 8484]", "DNS Queries over HTTPS (DoH)",
         "The DoH transport."),
        ("[RFC 8094]", "DNS over Datagram Transport Security (DTLS)",
         "The DTLS transport."),
        ("[RFC 8914]", "Extended DNS Errors",
         "The EDE option used to explain a block or a filter."),
        ("[RFC 7858]", "DNS over TLS (DoT)",
         "The preferred encrypted upstream transport."),
        ("[RFC 6891]", "Extension Mechanisms for DNS (EDNS(0))",
         "Advertised buffer size and the DO bit."),
        ("[1]", "LLMs for Domain Generation Algorithm Detection, arXiv:2411.03307",
         "Cited in the synopsis for DGA detection accuracy."),
        ("[3]", "C2 Traffic Detection via DGA Classification, arXiv:2512.07866",
         "Cited for lexical and entropy features."),
        ("[5]", "Domainator, arXiv:2505.22220",
         "Cited for tunnelling detection from metadata sequences."),
        ("[6]", "DNS-HyXNet, arXiv:2512.09565",
         "Cited for the 0.041 ms per-sample inference figure that sizes the "
         "NFR-R-04 budget."),
    ], [2.0, 7.4, 8.0]))

    add(("h2", "1.5 Document overview"))
    add(("p", "§2 places the resolver in the system. §3 states the interfaces it "
              "exposes and consumes. §4 states the functional requirements, "
              "grouped by the subsystem they constrain. §5 states the non-"
              "functional requirements. §6 presents the conceptual design — the "
              "use-case model, the component model, the query sequence and the "
              "RCODE mapping. §7 traces the requirements back to the project "
              "brief. §8 states how each group will be verified. §9 states the "
              "limitations. Appendices A to D carry the figures, the two "
              "cross-team contracts with their sign-off blocks, the presentation "
              "slot status and the document control."))

    # ---------------- 2 overall description ----------------
    add(("h1", "2. Overall description"))
    add(("h2", "2.1 Product perspective"))
    add(("p", "The DNS Filtering Service is a resolver that decides, for every "
              "incoming query, whether to answer it. The decision passes through "
              "four stages: cache, then allowlist and threat-intelligence lookup, "
              "then the machine learning detectors, then forwarding upstream."))
    add(("p", "This document specifies stages 1 and 4, the machinery that carries a "
              "query between them, and the two stages that are owned by other "
              "workstreams but that the resolver calls. Figure R-2 shows the "
              "component model; Figure C-1 in the feed / dashboard SRS shows the "
              "same pipeline in its wider context."))
    add(("h2", "2.2 Product functions"))
    for t in [
        "Accept a DNS query over UDP, TCP, DoH or DTLS and normalise it into one "
        "internal query object.",
        "Answer from the cache when the answer is still fresh, and re-evaluate the "
        "cache when the policy underneath it changes.",
        "Ask the threat-intelligence subsystem whether a name is known-bad, and "
        "apply the allowlist override.",
        "Ask the detection models whether a name looks machine-generated, and "
        "whether a client's recent behaviour looks like tunnelling.",
        "Forward the query upstream when nothing objects, and cache the answer.",
        "Refuse a query with a configured RCODE and an Extended DNS Error when "
        "something objects.",
        "Record every decision, with enough detail for an analyst to attribute a "
        "blocked domain to a client.",
        "Analyse a PCAP or Zeek capture offline using the same detection logic.",
    ]:
        add(("bullet", t))
    add(("h2", "2.3 User classes"))
    add(("table", ["Class", "How it interacts with the resolver", "Interface"], [
        ("End user / application", "Indirectly. The stub resolver issues the "
         "query; the user never sees the resolver.",
         "IF-R-1, IF-R-2, IF-R-3"),
        ("Network administrator", "Configures the policy, the allowlist and the "
         "upstream pool. Rarely interacts with the query path.",
         "Configuration; UC-05, UC-04"),
        ("Security analyst", "Reads the decision log to attribute a blocked domain "
         "to a client, through the dashboard.",
         "IF-R-6, then the dashboard"),
        ("Upstream resolver", "Provides the answer when the resolver has no "
         "cached answer and no objection.", "IF-R-4"),
        ("Passive analysis operator", "Runs an offline analysis over a capture "
         "file.", "IF-R-8"),
    ], [3.4, 9.0, 5.0]))
    add(("h2", "2.4 Operating environment"))
    add(("p", "The resolver runs as a long-lived process on a Linux server, either "
              "directly or in a container. It holds no persistent state of its own "
              "except the in-memory cache, which is lost on restart by design. It "
              "reads a versioned configuration file at start-up and reloads policy "
              "on change. It writes the decision log through the shared store, and "
              "exposes metrics on a local endpoint."))
    add(("h2", "2.5 Design and implementation constraints"))
    for t in [
        "Python 3.10 or later, with asyncio for concurrency.",
        "The four-stage order is fixed. It is not a configuration option.",
        "The threat-intelligence lookup and the detector calls are in-process "
        "library calls. A network round trip on the query path would put the "
        "100 ms budget at risk and is not permitted.",
        "The cache is in-process. A shared cache is out of scope for v1.0.",
        "The decision log is written through a bounded queue and a background "
        "writer, so that a slow store can never slow a response.",
    ]:
        add(("bullet", t))
    add(("h2", "2.6 Assumptions and dependencies"))
    add(("table", ["Depends on", "Owner", "If it is not available"], [
        ("Feed subsystem (IF-R-5)", "Gayatri Patil",
         "The resolver continues without stage 2 and records the miss. See "
         "RES-E-09."),
        ("Detection models (IF-R-7)", "Abhishek Kumrawat",
         "The resolver continues without stage 3 and records the miss. See "
         "RES-D-06."),
        ("query_log store (IF-R-6)", "Gayatri Patil",
         "Decisions are still made and returned. Log rows queue and then drop "
         "with a counter. See RES-L-03."),
        ("Upstream resolver (IF-R-4)", "External",
         "The resolver retries the pool, then returns SERVFAIL. See RES-E-04."),
        ("An agreed query_log schema", "Both, via Appendix B",
         "This is the blocking dependency. The resolver cannot be coded against "
         "the log until the contract is signed."),
    ], [4.0, 3.4, 10.0]))

    # ---------------- 3 interfaces ----------------
    add(("h1", "3. External interface requirements"))
    add(("h2", "3.1 User interfaces"))
    add(("p", "The resolver has no end-user interface. Its human-facing surface is "
              "limited to a metrics and health endpoint for operators (UC-06) and "
              "the configuration file, which is not a user interface in the "
              "interactive sense. Everything an analyst sees is delivered through "
              "the dashboard, which belongs to the feed / dashboard SRS."))
    add(("h2", "3.2 Software interfaces"))
    add(("p", "IF-R-1 to IF-R-4 are the transports this component exposes. IF-R-5 "
              "to IF-R-8 are the contracts it depends on; three of them are defined "
              "in the feed / dashboard SRS and are restated here so that this "
              "document stands on its own. IF-R-7 is new and is specified in full "
              "in Appendix B."))
    add(("table", ["ID", "Interface", "Direction", "Contract"],
          [(a, b, c, d) for a, b, c, d in INTERFACES], [1.6, 4.2, 2.0, 9.6]))
    add(("h2", "3.3 Communications interfaces"))
    add(("table", ["Leg", "Protocol", "Port", "Notes"], [
        ("Client → Resolver", "UDP / TCP (DNS)", "53", "5353 in the isolated test "
         "lab. TCP for responses over the EDNS buffer and for truncated replies."),
        ("Client → Resolver", "HTTPS (DoH)", "443", "HTTP/2, "
         "application/dns-message, GET and POST."),
        ("Client → Resolver", "DTLS", "853", "RFC 8094. Client certificate "
         "optional."),
        ("Resolver → Upstream", "DoT / DoH / UDP", "853 / 443 / 53", "Encrypted "
         "transports preferred; plain UDP only as a deliberate configuration."),
        ("Resolver → feed subsystem", "in-process", "—", "No network I/O on the "
         "query path."),
        ("Resolver → detectors", "in-process", "—", "No network I/O on the query "
         "path."),
        ("Resolver → query_log", "store client", "—", "Bounded queue, background "
         "writer, never on the response path."),
    ], [4.0, 3.4, 3.0, 7.0]))

    # ---------------- 4 functional ----------------
    add(("h1", "4. Functional requirements"))
    add(("p", "Each requirement has an identifier, a statement of what the resolver "
              "must do, and a way to tell whether it did. The verification column "
              "names the check; the full plan is in §8."))
    for section, _prefix, reqs in FUNCTIONAL:
        add(("h2", section))
        for rid, name, text, verify in reqs:
            add(("req", rid, name, text, verify))

    # ---------------- 5 non-functional ----------------
    add(("h1", "5. Non-functional requirements"))
    add(("p", "Every figure in this section is a target carried over from the "
              "project proposal and the cited literature. None of them has been "
              "reproduced on this project's own code or hardware. They must not be "
              "quoted as results."))
    add(("table", ["ID", "Requirement", "Statement", "Status", "Verification"],
          [(a, b, c, d, e) for a, b, c, d, e in NFR], [1.5, 2.8, 6.0, 3.0, 4.1]))

    # ---------------- 6 conceptual design ----------------
    add(("h1", "6. Conceptual design"))
    add(("h2", "6.1 Use-case model"))
    add(("p", "Figure R-1 shows the use cases. The two columns are not a "
              "prioritisation: the left column holds the use cases the resolver "
              "performs for itself, and the right column holds the use cases that "
              "end in a call to another workstream. The border colour of each "
              "ellipse names the workstream that owns it."))
    add(("figure", "docs/design/resolver/use_case_diagram.png",
         "Figure R-1 — Resolver use-case model. UC-01 … UC-12.", 17.0))
    add(("h2", "6.2 Component model"))
    add(("p", "Figure R-2 shows the resolver's internals. The pipeline runs down "
              "the middle so that every interface to another workstream is a "
              "straight horizontal line. The per-client query window is drawn "
              "inside the resolver because it is resolver state: tunnelling is a "
              "property of a client's behaviour over time, and a detector cannot "
              "be handed a window that only the resolver is in a position to "
              "keep."))
    add(("figure", "docs/design/resolver/component_diagram.png",
         "Figure R-2 — Resolver component model. The stage order 1→4 is "
         "normative.", 17.0))
    add(("h2", "6.3 Query sequence"))
    add(("p", "Figure R-3 shows one query through the resolver, with the four "
              "points at which the outcome is decided. The block path is drawn out "
              "separately because it is the case that is easiest to get wrong: a "
              "blocked query never reaches stage 4, so the log has to distinguish "
              "an upstream RCODE from the RCODE the client actually received."))
    add(("figure", "docs/design/resolver/query_sequence.png",
         "Figure R-3 — Resolver query sequence, with the four decision points and "
         "the terminal block path.", 17.0))
    add(("h2", "6.4 Response semantics"))
    add(("p", "Every outcome maps to exactly one RCODE. The mapping is "
              "configurable, but the default below is what the resolver does out "
              "of the box, and it is what the dashboard's blocked-query view "
              "assumes."))
    add(("table", ["Outcome", "RCODE returned to the client", "Detail", "reason_code"],
          [(a, b, c, d) for a, b, c, d in RCODES], [4.6, 4.0, 6.4, 2.4]))

    # ---------------- 7 traceability ----------------
    add(("h1", "7. Requirements traceability"))
    add(("p", "Each requirement in the project brief is traced to the requirements "
              "in this document and to the requirement in the other SRS, with an "
              "honest statement of how far the specification goes."))
    add(("table", ["Project brief requirement", "Covered by", "Note"],
          [(a, b, c) for a, b, c in TRACEABILITY], [5.6, 4.6, 7.2]))

    # ---------------- 8 verification ----------------
    add(("h1", "8. Verification plan"))
    add(("p", "Every group of requirements has a named verification approach. The "
              "plan is written now so that the implementation in PLAN-W10-S is "
              "written against a test rather than against a hope."))
    add(("table", ["Group", "Requirements", "Verification", "Note"],
          [(a, b, c, d) for a, b, c, d in VERIFICATION], [2.4, 3.2, 6.0, 5.8]))

    # ---------------- 9 limitations ----------------
    add(("h1", "9. Limitations and open issues"))
    add(("p", "This section exists so that nothing in this document is read as a "
              "claim of completed work."))
    for lid, title, text in LIMITATIONS:
        add(("lim", lid, title, text))
    add(("h2", "9.1 What has to happen next"))
    add(("table", ["Action", "Owner", "Blocks"],
          [(a, b, c) for a, b, c in NEXT_STEPS], [8.4, 4.4, 4.6]))

    # ---------------- appendices ----------------
    add(("h1", "Appendix A — Conceptual design figures"))
    add(("p", "The three figures are the deliverables of this task. They are "
              "reproduced inline in §6 and are generated from code rather than "
              "drawn by hand, so that a correction can be re-rendered instead of "
              "redrawn. The table below is the index: it says which file each "
              "figure is, what produced it, and which requirements it carries."))
    add(("table", ["Figure", "File", "What it shows", "Requirements"], [
        ("R-1", "docs/design/resolver/use_case_diagram.svg / .png",
         "The resolver's use cases, the actors, and the ownership of each use "
         "case by workstream.",
         "RES-D-01 … RES-D-07, RES-L-01, RES-P-01, RES-E-01"),
        ("R-2", "docs/design/resolver/component_diagram.svg / .png",
         "The resolver's components and the four-stage decision pipeline, with "
         "each interface to another workstream drawn as a straight line.",
         "RES-T-01 … RES-T-09, RES-C-01 … RES-C-07, RES-D-01 … RES-D-10, "
         "RES-L-01 … RES-L-07, IF-R-1 … IF-R-8"),
        ("R-3", "docs/design/resolver/query_sequence.svg / .png",
         "One query through the resolver, the four points at which the outcome "
         "is decided, and the terminal block path.",
         "RES-E-01 … RES-E-11, RES-D-07, RES-L-01 … RES-L-04"),
    ], [1.4, 5.0, 5.6, 5.0]))
    add(("p", "All three are produced by tools/build_resolver_design.py, which "
              "uses the shared drawing toolkit in tools/svgkit.py. The pipeline "
              "order shown in R-2 is the same order shown in the system context "
              "diagram, Figure C-1."))

    add(("h1", "Appendix B — Cross-team interface contracts and sign-off"))
    add(("p", "Two contracts in this project were recorded as open blockers in the "
              "feed / dashboard SRS: L5, the query_log column contract, which is "
              "written by this resolver and was waiting for the resolver owner's "
              "sign-off; and L6, the model-score contract, which belongs to the "
              "detection owner. Both are specified in full below, so that the "
              "sign-off is a decision about a concrete proposal rather than an "
              "agreement in principle."))
    add(("h2", "B.1 L5 — the query_log column contract (resolver owner signs)"))
    add(("p", "The baseline below is the column set proposed in the feed / "
              "dashboard SRS §6. It is reproduced so that the amendments can be "
              "read against it."))
    add(("table", ["Column", "Type", "Null", "Semantics"],
          [(a, b, c, d) for a, b, c, d in L5_BASELINE], [3.4, 2.2, 1.6, 10.2]))
    add(("h3", "B.1.1 Amendments required before the resolver is coded"))
    add(("p", "Each amendment below is a defect or an ambiguity in the proposed "
              "column set, not a preference. The right-hand column says what "
              "breaks without it."))
    for aid, title, ddl, semantics, why in L5_AMENDMENTS:
        add(("amend", aid, title, ddl, semantics, why))
    add(("h3", "B.1.2 The amended table"))
    add(("p", "With all seven amendments applied, query_log has seventeen "
              "columns instead of thirteen: four are new (rcode, cache_state, "
              "qclass, upstream), one foreign-key action changes, one "
              "normalisation rule becomes normative, and one transport value is "
              "documented as reserved. The DDL for the change is in "
              "docs/design/storage/schema_resolver_amendments.sql, which amends "
              "the existing schema rather than rewriting it — "
              "docs/design/storage/schema.sql is the store owner's artefact and "
              "has not been edited."))
    add(("h2", "B.2 L6 — the model-score contract (detection owner signs)"))
    add(("p", "The resolver calls the detection models at stage 3. The contract "
              "below is what the resolver expects, and what the detection owner "
              "is being asked to agree to. It covers two call shapes, because the "
              "two detection problems are not the same shape of problem."))
    add(("table", ["Shape", "Purpose", "Call", "Input", "Output"],
          [(a, b, c, d, e) for a, b, c, d, e in L6_CONTRACT], [3.0, 3.0, 4.2, 3.6, 3.6]))
    add(("h3", "B.2.1 Rules"))
    for lid, title, text in L6_RULES:
        add(("lim", lid, title, text))
    add(("h2", "B.3 Sign-off"))
    add(("p", "These blocks are deliberately blank. A contract that is signed by "
              "the party that wrote it is not an agreement."))
    add(("table", ["Contract", "Role", "Name", "Disposition", "Signature", "Date"], [
        ("L5 — query_log", "Resolver owner (writer)", "Saksham Pathak", "", "", ""),
        ("L5 — query_log", "Store owner (schema)", "Gayatri Patil", "", "", ""),
        ("L6 — model score", "Detection owner (producer)", "Abhishek Kumrawat", "", "", ""),
        ("L6 — model score", "Resolver owner (consumer)", "Saksham Pathak", "", "", ""),
        ("Overall document", "Project guide", "Mr. Amit Dangi", "", "", ""),
    ], [3.0, 3.8, 3.2, 2.4, 2.8, 2.2]))

    add(("h1", "Appendix C — Presentation slot status"))
    add(("p", "The task this document belongs to requires the presentation slot to "
              "be confirmed. The table records the official windows exactly as "
              "they stand in the institute notice, and what the repository can "
              "evidence. The slot has not been assumed; the content pack has been "
              "prepared instead."))
    add(("table", ["Milestone", "Official window", "State", "Evidence", "Position"],
          [(a, b, c, d, e) for a, b, c, d, e in SLOT_ROWS], [3.0, 2.8, 1.8, 5.0, 4.8]))
    add(("callout", "p",
     "The Presentation-II slot (21–28 Sep 2026) was not used. Its content now "
     "exists — the feed / dashboard SRS, the conceptual design and the "
     "Presentation-II deck — but it exists in the repository, not in the slot. "
     "This document is the resolver's contribution to the next assigned slot and "
     "is offered with the same caveat: the slot itself must be confirmed with the "
     "coordinator."))

    add(("h1", "Appendix D — Document control"))
    add(("table", ["Field", "Value"], [
        ("Title", "SRS — DNS Filtering Resolver"),
        ("Reference", "SRS_Resolver_v1.0"),
        ("Task", "PLAN-W09-S (DNSF-3) — resolver SRS and conceptual architecture"),
        ("Owner", f"{OWNER} — {OWNER_ROLE}"),
        ("Version", "1.0"),
        ("Date", DOC_DATE),
        ("Supersedes", "Nothing. This is the first version."),
        ("Related", "SRS_Feed_and_Dashboard_v1.0; Figure C-1 system context; "
                    "SETUP-02 progress audit"),
        ("Source", "Generated by tools/build_resolver_srs.py. The .md and the "
                   ".docx are produced from one source, so they cannot disagree."),
        ("Status", "Draft for guide review. Not implemented, not measured, not signed."),
    ], [3.0, 14.4]))
    return B


# ===========================================================================
# Renderers — one block model, two back-ends
# ===========================================================================
VERSION = "1.0"
UNIVERSITY = "Shri Vaishnav Vidyapeeth Vishwavidyalaya, Indore"
INSTITUTE = "Shri Vaishnav Institute of Information Technology"
DEPARTMENT = "Department of Artificial Intelligence and Data Science"
COURSE = "Major Project (BTCS706N / BTIT706N)"
GROUP = "G-15"
GUIDE = "Mr. Amit Dangi"
AUTHOR_LINE = f"{OWNER} (23100BTCSAII14315)"


def _md_cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def render_md(blocks, path):
    out = []
    md_dir = os.path.dirname(os.path.abspath(path))
    prev = None
    bi = 0
    while bi < len(blocks):
        b = blocks[bi]
        kind = b[0]
        if kind == "callout":
            # gather the run of consecutive callout blocks into one quote
            run = []
            while bi < len(blocks) and blocks[bi][0] == "callout":
                run.append(blocks[bi])
                bi += 1
            quote = []
            for cb in run:
                if cb[1] == "h":
                    quote.append(f"> **{cb[2]}**")
                    quote.append(">")
                else:
                    quote.append(f"> {cb[2]}")
            out += quote
            out += [""]
            prev = "callout"
            continue
        bi += 1
        if prev == "bullet" and kind != "bullet":
            out += [""]
        if kind == "title":
            out += [f"# {b[1]}", ""]
        elif kind == "subtitle":
            out += [f"**{b[1]}**", ""]
        elif kind == "meta":
            out += ["| Field | Value |", "| --- | --- |"]
            for k, v in b[1]:
                out.append(f"| **{_md_cell(k)}** | {_md_cell(v)} |")
            out += ["", ]
        elif kind == "toc":
            toc_items = [
                ("1. Introduction", "1-introduction"),
                ("2. Overall description", "2-overall-description"),
                ("3. External interface requirements",
                 "3-external-interface-requirements"),
                ("4. Functional requirements", "4-functional-requirements"),
                ("5. Non-functional requirements",
                 "5-non-functional-requirements"),
                ("6. Conceptual design", "6-conceptual-design"),
                ("7. Requirements traceability", "7-requirements-traceability"),
                ("8. Verification plan", "8-verification-plan"),
                ("9. Limitations and open issues",
                 "9-limitations-and-open-issues"),
                ("Appendix A — Conceptual design figures",
                 "appendix-a--conceptual-design-figures"),
                ("Appendix B — Cross-team interface contracts and sign-off",
                 "appendix-b--cross-team-interface-contracts-and-sign-off"),
                ("Appendix C — Presentation slot status",
                 "appendix-c--presentation-slot-status"),
                ("Appendix D — Document control",
                 "appendix-d--document-control"),
            ]
            out += ["## Contents", "",
                    "<!-- Word builds this list from the heading styles when the "
                    ".docx is opened; the .md is navigated by the editor. -->"]
            for label, anchor in toc_items:
                out.append(f"- [{label}](#{anchor})")
            out += [""]
        elif kind == "h1":
            out += [f"## {b[1]}", ""]
        elif kind == "h2":
            out += [f"### {b[1]}", ""]
        elif kind == "h3":
            out += [f"#### {b[1]}", ""]
        elif kind == "p":
            out += [b[1], ""]
        elif kind == "bullet":
            out += [f"- {b[1]}"]
        elif kind == "table":
            cols, rows, widths = b[1], b[2], b[3]
            out += ["| " + " | ".join(_md_cell(c) for c in cols) + " |",
                    "| " + " | ".join("---" for _ in cols) + " |"]
            for r in rows:
                out.append("| " + " | ".join(_md_cell(c) for c in r) + " |")
            out += [""]
        elif kind == "req":
            rid, name, text, verify = b[1], b[2], b[3], b[4]
            out += [f"**{rid} — {name}.**  ", text, "",
                    f"> *Verification —* {verify}", ""]
        elif kind == "figure":
            rel = os.path.relpath(os.path.join(ROOT, b[1]), md_dir)
            out += [f"![{b[2]}]({rel})", "", f"*{b[2]}*", ""]
        elif kind == "lim":
            lid, title, text = b[1], b[2], b[3]
            if not title.rstrip().endswith("."):
                title = title.rstrip() + "."
            out += [f"**{lid} — {title}**  {text}", ""]
        elif kind == "amend":
            aid, title, ddl, semantics, why = b[1], b[2], b[3], b[4], b[5]
            out += [f"**{aid} — {title}.**  ",
                    f"`{ddl}`", "",
                    f"*Semantics:* {semantics}", "",
                    f"*Effect if not adopted:* {why}", ""]
        elif kind == "pagebreak":
            out += ["---", ""]
        prev = kind
    text = "\n".join(out).rstrip() + "\n"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def render_docx(blocks, path):
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    for m, v in (("top", 2.0), ("bottom", 2.0), ("left", 2.2), ("right", 1.8)):
        setattr(sec, f"{m}_margin", Cm(v))

    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(10.5)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.12

    for name, size, colour in (("Heading 1", 15, INK), ("Heading 2", 12.5, TEAL),
                               ("Heading 3", 11, INK)):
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

    def set_cell(cell, text, bold=False, size=9, colour=None, italic=False,
                 mono=False):
        cell.text = ""
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.space_before = Pt(2)
        r = p.add_run(str(text))
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.italic = italic
        r.font.name = "Consolas" if mono else "Times New Roman"
        if mono:
            r._element.rPr.rFonts.set(qn("w:ascii"), "Consolas")
            r._element.rPr.rFonts.set(qn("w:hAnsi"), "Consolas")
        if colour is not None:
            r.font.color.rgb = colour
        return p

    USABLE_CM = 17.0

    def norm(widths):
        """Scale the column widths so the table never exceeds the text width."""
        total = float(sum(widths))
        if total <= 0:
            return list(widths)
        if abs(total - USABLE_CM) < 0.02:
            return list(widths)
        return [w * USABLE_CM / total for w in widths]

    def add_table(cols, rows, widths, head=True, size=9, head_fill="E8EEF3"):
        t = doc.add_table(rows=1, cols=len(cols))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        if head:
            for i, c in enumerate(cols):
                set_cell(t.rows[0].cells[i], c, bold=True, size=size)
                shade(t.rows[0].cells[i], head_fill)
        else:
            t._tbl.remove(t.rows[0]._tr)
        for row in rows:
            cells = t.add_row().cells
            for i, val in enumerate(row):
                set_cell(cells[i], val, size=size)
        widths = norm(widths)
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

    def add_footer(section):
        p = section.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(f"DNS Filtering Service · SRS v{VERSION} · Resolver · ")
        r.font.size = Pt(8)
        r.font.color.rgb = MUTED
        r.font.name = "Times New Roman"
        field(p, " PAGE ")
        for run in p.runs:
            run.font.size = Pt(8)
            run.font.color.rgb = MUTED
            run.font.name = "Times New Roman"

    add_footer(sec)

    for b in blocks:
        kind = b[0]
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
            r = p.add_run(b[1])
            r.font.size = Pt(18); r.font.bold = True; r.font.color.rgb = INK
        elif kind == "subtitle":
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r = p.add_run(b[1])
            r.font.size = Pt(12.5); r.font.color.rgb = TEAL; r.font.bold = True
            p.paragraph_format.space_after = Pt(14)
        elif kind == "meta":
            add_table(["Field", "Value"], [[k, v] for k, v in b[1]],
                      [3.6, 13.4], size=10)
        elif kind == "callout":
            t = doc.add_table(rows=1, cols=1)
            t.style = "Table Grid"
            c = t.rows[0].cells[0]
            c.text = ""
            shade(c, "FDF0ED")
            p0 = c.paragraphs[0]
            if b[1] == "h":
                r = p0.add_run(b[2])
                r.font.bold = True; r.font.size = Pt(10.5); r.font.color.rgb = CORAL
                r.font.name = "Times New Roman"
            else:
                r = p0.add_run(b[2])
                r.font.size = Pt(9.5); r.font.color.rgb = INK
                r.font.name = "Times New Roman"
            c.width = Cm(17.0)  # text width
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
            doc.add_heading(b[1], level=1)
        elif kind == "h2":
            doc.add_heading(b[1], level=2)
        elif kind == "h3":
            doc.add_heading(b[1], level=3)
        elif kind == "p":
            p = doc.add_paragraph(b[1])
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        elif kind == "bullet":
            p = doc.add_paragraph(b[1], style="List Bullet")
            p.paragraph_format.space_after = Pt(3)
        elif kind == "table":
            cols, rows, widths = b[1], b[2], b[3]
            add_table(cols, [list(r) for r in rows], widths)
        elif kind == "req":
            rid, name, text, verify = b[1], b[2], b[3], b[4]
            t = doc.add_table(rows=1, cols=3)
            t.style = "Table Grid"
            t.autofit = False
            for i, c in enumerate(["ID", "Requirement", "Verification"]):
                set_cell(t.rows[0].cells[i], c, bold=True, size=9)
                shade(t.rows[0].cells[i], "E8EEF3")
            cells = t.add_row().cells
            set_cell(cells[0], rid, bold=True, size=9)
            cells[1].text = ""
            p1 = cells[1].paragraphs[0]
            p1.paragraph_format.space_after = Pt(2)
            rt = p1.add_run(f"{name}. ")
            rt.font.bold = True; rt.font.size = Pt(9)
            rt.font.name = "Times New Roman"
            rd = p1.add_run(text)
            rd.font.size = Pt(9); rd.font.name = "Times New Roman"
            p2 = cells[1].add_paragraph()
            ra = p2.add_run(f"Verification — {verify}")
            ra.font.size = Pt(8.5); ra.font.italic = True
            ra.font.color.rgb = MUTED; ra.font.name = "Times New Roman"
            cells[2].text = ""
            p3 = cells[2].paragraphs[0]
            p3.paragraph_format.space_after = Pt(2)
            rv = p3.add_run(verify)
            rv.font.size = Pt(8.5); rv.font.color.rgb = MUTED
            rv.font.name = "Times New Roman"
            for r in t.rows:
                r.cells[0].width = Cm(1.7)
                r.cells[1].width = Cm(11.3)
                r.cells[2].width = Cm(4.0)
            doc.add_paragraph()
        elif kind == "figure":
            img = os.path.join(ROOT, b[1])
            if os.path.exists(img):
                doc.add_picture(img, width=Cm(b[3]))
                doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r = p.add_run(b[2])
            r.font.size = Pt(9); r.font.italic = True; r.font.color.rgb = MUTED
            p.paragraph_format.space_after = Pt(12)
        elif kind == "lim":
            lid, title, text = b[1], b[2], b[3]
            t = doc.add_table(rows=1, cols=2)
            t.style = "Table Grid"
            t.autofit = False
            set_cell(t.rows[0].cells[0], lid, bold=True, size=9)
            shade(t.rows[0].cells[0], "E8EEF3")
            cells = t.add_row().cells
            set_cell(cells[0], lid, bold=True, size=9)
            cells[1].text = ""
            p1 = cells[1].paragraphs[0]
            p1.paragraph_format.space_after = Pt(2)
            rt = p1.add_run(title if title.rstrip().endswith(".") else title + ".")
            rt.font.bold = True; rt.font.size = Pt(9)
            rt.font.name = "Times New Roman"
            rb = p1.add_run(" " + text)
            rb.font.size = Pt(9); rb.font.name = "Times New Roman"
            for r in t.rows:
                r.cells[0].width = Cm(1.4)
                r.cells[1].width = Cm(15.6)
            doc.add_paragraph()
        elif kind == "amend":
            aid, title, ddl, semantics, why = b[1], b[2], b[3], b[4], b[5]
            t = doc.add_table(rows=1, cols=2)
            t.style = "Table Grid"
            t.autofit = False
            cells = t.add_row().cells
            set_cell(cells[0], aid, bold=True, size=9)
            shade(cells[0], "E8EEF3")
            cells[1].text = ""
            p1 = cells[1].paragraphs[0]
            p1.paragraph_format.space_after = Pt(2)
            rt = p1.add_run(title)
            rt.font.bold = True; rt.font.size = Pt(9)
            rt.font.name = "Times New Roman"
            p2 = cells[1].add_paragraph()
            p2.paragraph_format.space_after = Pt(2)
            rm = p2.add_run(ddl)
            rm.font.size = Pt(8); rm.font.name = "Consolas"
            rm._element.rPr.rFonts.set(qn("w:ascii"), "Consolas")
            rm._element.rPr.rFonts.set(qn("w:hAnsi"), "Consolas")
            p3 = cells[1].add_paragraph()
            p3.paragraph_format.space_after = Pt(2)
            rs = p3.add_run("Semantics: ")
            rs.font.bold = True; rs.font.size = Pt(8.5)
            rs.font.name = "Times New Roman"
            rsv = p3.add_run(semantics)
            rsv.font.size = Pt(8.5); rsv.font.name = "Times New Roman"
            p4 = cells[1].add_paragraph()
            rw = p4.add_run("Effect if not adopted: ")
            rw.font.bold = True; rw.font.size = Pt(8.5); rw.font.italic = True
            rw.font.name = "Times New Roman"
            rwt = p4.add_run(why)
            rwt.font.size = Pt(8.5); rwt.font.italic = True
            rwt.font.color.rgb = MUTED; rwt.font.name = "Times New Roman"
            for r in t.rows:
                r.cells[0].width = Cm(1.4)
                r.cells[1].width = Cm(15.6)
            doc.add_paragraph()
        elif kind == "pagebreak":
            doc.add_page_break()

    os.makedirs(os.path.dirname(path), exist_ok=True)
    doc.save(path)
    return path


# ===========================================================================
# Appendix artefacts — the interface review record and the SQL amendment file
# ===========================================================================
REVIEW_DIR = os.path.join(ROOT, "docs", "design", "resolver")
AMEND_SQL = os.path.join(ROOT, "docs", "design", "storage",
                         "schema_resolver_amendments.sql")


def build_review_blocks():
    """The peer-review record for the L5 and L6 contracts, plus the
    presentation-slot confirmation. Deliberately unsigned."""
    B = []
    add = B.append
    add(("title", "INTERFACE REVIEW RECORD"))
    add(("subtitle", "L5 query_log contract · L6 model-score contract · "
                     "presentation-slot confirmation"))
    add(("meta", [
        ("Project", PROJECT),
        ("Course", "Major Project (BTCS706N / BTIT706N) · Group G-15"),
        ("Document", "Interface review record — PLAN-W09-S (DNSF-3)"),
        ("Convenor", f"{OWNER} — {OWNER_ROLE}"),
        ("Reviewers", "Abhishek Kumrawat (detection) · Gayatri Patil (feed / store)"),
        ("Date", "Not yet held — see Part 4"),
        ("Status", "Open. The contracts are written; they have not been reviewed "
                   "or agreed."),
    ]))
    add(("callout", "h", "HOW TO READ THIS RECORD"))
    add(("callout", "p",
     "Part 1 and Part 2 are the two contracts that the feed / dashboard SRS "
     "recorded as open blockers. Part 3 is the presentation-slot confirmation, "
     "which is not a contract between the team and the code but a piece of "
     "schedule that only the coordinator can settle. Every disposition and "
     "signature field below is blank on purpose. A review record filled in by "
     "the author of the proposal is not a review record."))

    add(("h1", "Part 1 — L5: the query_log column contract"))
    add(("p", "The query_log table is the one table in the schema that grows "
              "without bound and the one that every dashboard view depends on. It "
              "is also the one table whose proposed column set has never been "
              "signed off by the component that writes it. The review below is "
              "about whether the seven amendments are accepted, because without "
              "them the resolver cannot be coded against the log."))
    add(("h2", "1.1 The amendments on the table"))
    for aid, title, ddl, semantics, why in L5_AMENDMENTS:
        add(("amend", aid, title, ddl, semantics, why))
    add(("h2", "1.2 The question the review has to answer"))
    for t in [
        "Are the seven amendments necessary, or does the resolver work around "
        "them? Each one names a concrete failure that the unamended schema "
        "permits, so the answer is expected to be yes or no per amendment, not "
        "in general.",
        "Is the normative normalisation rule in L5-A5 the same rule the feed "
        "subsystem already applies to indicator.domain? If not, one of the two "
        "has to change, and that is a decision for the store owner.",
        "Is ON DELETE RESTRICT (L5-A4) acceptable to the store owner given that "
        "it constrains the indicator retention job? The alternative — a soft "
        "delete — is worse, but it is a real trade-off and the store owner "
        "should make it.",
        "Is the reserved 'dot' transport value (L5-A7) acceptable, or should the "
        "enum be narrowed to the transports actually in scope?",
    ]:
        add(("bullet", t))
    add(("h2", "1.3 Disposition"))
    add(("p", "One row per amendment. The Disposition and Reviewer columns are "
              "filled in during the review, not before it."))
    add(("table", ["ID", "Amendment", "Disposition", "Reviewer", "Date"],
          [(a, b, "", "", "") for a, b, *_ in L5_AMENDMENTS],
          [1.5, 7.0, 3.0, 3.0, 2.5]))
    add(("h2", "1.4 Effect of the amendments on the store"))
    add(("table", ["Object", "Before", "After"], [
        ("query_log columns", "13", "17 (+ rcode, cache_state, qclass, upstream)"),
        ("Foreign key on matched_indicator_id", "ON DELETE SET NULL",
         "ON DELETE RESTRICT (requires a table rebuild in SQLite)"),
        ("Indexes on query_log", "4", "6 (+ action/reason_code, + client/rcode)"),
        ("qname normalisation", "Described in two places, differently",
         "One normative function, norm_qname(q), used by every writer"),
        ("Rows already written", "n/a", "New columns are backfilled with a "
         "documented default and the old rows are marked as pre-migration"),
    ], [4.2, 5.6, 7.2]))

    add(("h1", "Part 2 — L6: the model-score contract"))
    add(("p", "Stage 3 of the resolver pipeline calls the detection models. The "
              "contract below is the resolver's side of that call. It is written "
              "from the consumer's side, so the detection owner should read it "
              "as a proposal, not a constraint that has been decided."))
    add(("table", ["Shape", "Purpose", "Call", "Input", "Output"],
          [(a, b, c, d, e) for a, b, c, d, e in L6_CONTRACT], [3.0, 3.0, 4.2, 3.6, 3.6]))
    add(("h2", "2.1 The rules"))
    for lid, title, text in L6_RULES:
        add(("lim", lid, title, text))
    add(("h2", "2.2 The questions the review has to answer"))
    for t in [
        "Is the two-shape contract right? The DGA detector is a per-name "
        "problem; the tunnelling detector is a per-client-window problem, and "
        "the resolver is the only component positioned to keep that window.",
        "Is the fail-open default correct for a security product? The resolver's "
        "position is that a detector outage must not take the network down, but "
        "that decision belongs to the team and to the guide, not to the "
        "consumer of the contract.",
        "Is the inference budget in NFR-R-04 workable for a per-window call, or "
        "does the window have to be shorter than the specification assumes?",
        "Is model_version really required in the log, or is model_name plus a "
        "registry enough? The resolver records what it is told; it cannot "
        "invent a version number that the model owner does not supply.",
    ]:
        add(("bullet", t))
    add(("h2", "2.3 Disposition"))
    add(("table", ["ID", "Rule", "Disposition", "Reviewer", "Date"],
          [(a, b, "", "", "") for a, b, _ in L6_RULES],
          [1.5, 7.0, 3.0, 3.0, 2.5]))

    add(("h1", "Part 3 — Presentation slot"))
    add(("p", "The task this record belongs to requires the presentation slot to "
              "be confirmed. The official windows below are transcribed from the "
              "institute notice and are reproduced here unchanged. The right-hand "
              "column states what the repository can evidence and, more "
              "importantly, what it cannot."))
    add(("table", ["Milestone", "Official window", "State", "Evidence", "Position"],
          [(a, b, c, d, e) for a, b, c, d, e in SLOT_ROWS],
          [3.0, 2.8, 1.8, 5.0, 4.8]))
    add(("callout", "p",
     "No slot is confirmed. The Presentation-II slot (21–28 Sep 2026) closed "
     "before the work that belonged in it was committed, and the next slot "
     "(Presentation-III, 19–26 Oct 2026) requires detail design, an "
     "implementation and a testing result, none of which exists. This record "
     "does not assume a slot. The action in Part 5 asks the coordinator to "
     "confirm one, and until that happens the position is 'no confirmed slot'."))

    add(("h1", "Part 4 — Review session"))
    add(("p", "This part is filled in when the review actually happens."))
    add(("table", ["Field", "Value"], [
        ("Date and time", ""),
        ("Venue / channel", ""),
        ("Chair", ""),
        ("Attendees", ""),
        ("Documents tabled", "SRS_Resolver_v1.0 (Appendix B); "
                             "schema_resolver_amendments.sql"),
        ("Agenda", "L5 amendments; L6 rules; presentation slot; "
                   "unresolved points"),
        ("Minutes recorded by", ""),
    ], [3.6, 13.4]))
    add(("h2", "4.1 Sign-off"))
    add(("p", "Blank by design."))
    add(("table", ["Role", "Name", "What they are signing", "Signature", "Date"], [
        ("Resolver owner (L5 writer)", "Saksham Pathak",
         "The L5 contract as written, and that the resolver will be coded "
         "against it.", "", ""),
        ("Detection owner (L6 producer)", "Abhishek Kumrawat",
         "The L6 contract as written, and that the detectors will meet it.",
         "", ""),
        ("Store owner (L5 counterparty)", "Gayatri Patil",
         "The L5 amendments as they affect the store and the indicator "
         "retention job.", "", ""),
        ("Project guide", "Mr. Amit Dangi",
         "The document as a whole, and the resolution of the open points "
         "recorded above.", "", ""),
    ], [3.2, 3.0, 5.4, 3.2, 2.2]))
    add(("callout", "p",
     "No signature has been applied to this record. The blocks stay empty until "
     "the people named above have actually read and agreed to the text."))

    add(("h1", "Part 5 — Actions"))
    add(("table", ["Action", "Owner", "Blocks"],
          [(a, b, c) for a, b, c in NEXT_STEPS], [8.4, 4.4, 4.6]))
    add(("h2", "5.1 The presentation-slot action, in full"))
    add(("p", "Ask the coordinator, in writing, to confirm which slot the "
              "resolver SRS and conceptual design are to be presented in, and "
              "whether the Presentation-II material that now exists in the "
              "repository is to be presented late against the closed window or "
              "is to be carried forward to Presentation-III. Record the answer "
              "here, with the date, and cite the message."))
    add(("p", "Until that answer is recorded, the correct statement of the "
              "project's position is that the resolver specification is "
              "complete as a document and unplaced as a presentation."))

    add(("h1", "Part 6 — Evidence and limitations"))
    add(("h2", "6.1 Evidence available at the time of writing"))
    for t in [
        "SRS_Resolver_v1.0.md and .docx — the specification itself.",
        "Figure R-1, R-2 and R-3 — use-case, component and sequence diagrams, "
        "generated from tools/build_resolver_design.py.",
        "schema_resolver_amendments.sql — the proposed change to the store, "
        "written as a separate file so that the store owner's own artefact is "
        "not edited without agreement.",
        "The SETUP-02 progress audit and evidence register, which recorded L5 "
        "and L6 as open blockers and L7 as a slot to be confirmed.",
        "schema_resolver_amendments_check.md — a dry run of the proposed SQL "
        "against a throwaway copy of the store owner's schema, with the "
        "results of every Section E verification query. It shows that the SQL "
        "is mechanically sound; it does not show that the contract is agreed.",
    ]:
        add(("bullet", t))
    add(("h2", "6.2 Limitations of this record"))
    for lid, title, text in LIMITATIONS:
        add(("lim", lid, title, text))
    return B


def render_amendments_sql(path):
    """Write the proposed query_log amendments as a standalone SQL file.

    The file is a PROPOSAL. It is not applied to any database, and it does not
    modify docs/design/storage/schema.sql, which belongs to the store owner.
    """
    L = []
    A = L.append
    A("-- =========================================================================")
    A("-- query_log amendments — PROPOSAL, NOT APPLIED")
    A("--")
    A("-- Task:   PLAN-W09-S (DNSF-3) — resolver SRS and conceptual architecture")
    A("-- Owner:  Saksham Pathak — DNS Backend & Integration Lead")
    A("-- Date:   18 October 2026")
    A("--")
    A("-- This file proposes the changes to query_log that the resolver needs in")
    A("-- order to log a decision correctly. It is a separate file on purpose:")
    A("-- docs/design/storage/schema.sql is the store owner's artefact and has")
    A("-- NOT been edited. Nothing here has been run against a live database.")
    A("--")
    A("-- Contract:  Appendix B.1 of docs/SRS/SRS_Resolver_v1.0.md (L5).")
    A("-- Status:    Unsigned. The store owner (Gayatri Patil) and the detection")
    A("--            owner (Abhishek Kumrawat) have not yet agreed these")
    A("--            amendments. Applying this file before that happens would")
    A("--            change a schema that two other components read from.")
    A("--")
    A("-- Target:    SQLite (the dialect used by docs/design/storage/schema.sql).")
    A("-- =========================================================================")
    A("")
    A("-- ---------------------------------------------------------------------")
    A("-- SECTION 0 — guard")
    A("--")
    A("-- This file is a proposal, and it is written so that running it by")
    A("-- accident fails instead of changing anything. The gate below aborts the")
    A("-- script unless the operator has deliberately armed it, which takes one")
    A("-- extra statement and is the only way past it:")
    A("--")
    A("--   sqlite3 -bail db.sqlite")
    A("--   sqlite> PRAGMA user_version = 42;")
    A("--   sqlite> .read schema_resolver_amendments.sql")
    A("--")
    A("-- The -bail flag matters: without it the sqlite3 command line carries on")
    A("-- past a failing statement and the amendments would be applied after the")
    A("-- gate had already failed. A Python driver (sqlite3.Connection.executescript)")
    A("-- stops at the first error on its own.")
    A("--")
    A("-- The file resets user_version to 0 as it passes the gate, so it cannot be")
    A("-- run twice by accident either.")
    A("-- ---------------------------------------------------------------------")
    A("")
    A("DROP TABLE IF EXISTS _amendment_gate;  -- harmless; a previous failed run may have left it")
    A("CREATE TEMP TABLE _amendment_gate (armed INTEGER NOT NULL CHECK (armed = 1));")
    A("INSERT INTO _amendment_gate(armed)")
    A("SELECT CASE WHEN (SELECT user_version FROM pragma_user_version) = 42")
    A("       THEN 1 ELSE 0 END;  -- ABORTS unless the file has been armed")
    A("DROP TABLE _amendment_gate;")
    A("PRAGMA user_version = 0;")
    A("")
    A("-- ---------------------------------------------------------------------")
    A("-- SECTION A — additive changes")
    A("--")
    A("-- These are safe to apply to a populated table. Each new column is")
    A("-- nullable or carries a default, so existing rows stay valid.")
    A("-- ---------------------------------------------------------------------")
    A("")
    A("-- A.1  L5-A1 — record the RCODE the client actually received.")
    A("--      upstream_rcode is NULL on every blocked query, because a blocked")
    A("--      name never reaches an upstream. Without this column the log")
    A("--      cannot say what the client was given.")
    A("ALTER TABLE query_log ADD COLUMN rcode TEXT;")
    A("")
    A("-- A.2  L5-A2 — split the cache state out of reason_code.")
    A("--      reason_code keeps its original meaning (why the decision was")
    A("--      taken). cache_state records how the answer was obtained, so that")
    A("--      a blocked answer served from the cache is representable.")
    A("ALTER TABLE query_log ADD COLUMN cache_state TEXT;")
    A("")
    A("-- A.3  L5-A3 — record the query class. A DNS query carries a class;")
    A("--      without it an IN query and a CH query are indistinguishable.")
    A("ALTER TABLE query_log ADD COLUMN qclass TEXT;")
    A("")
    A("-- A.4  L5-A6 — record which upstream produced the answer.")
    A("--      NULL when the answer came from the cache.")
    A("ALTER TABLE query_log ADD COLUMN upstream TEXT;")
    A("")
    A("-- ---------------------------------------------------------------------")
    A("-- SECTION B — backfill")
    A("--")
    A("-- The new columns are backfilled from what the old columns already")
    A("-- contain, so that historical rows are not left NULL. The cache_state")
    A("-- backfill reads the one reason_code value that described the cache")
    A("-- rather than the decision, which is the ambiguity L5-A2 removes.")
    A("-- ---------------------------------------------------------------------")
    A("")
    A("UPDATE query_log SET cache_state = 'hit'  WHERE reason_code = 'cache_hit';")
    A("UPDATE query_log SET cache_state = 'miss' WHERE cache_state IS NULL;")
    A("UPDATE query_log SET qclass    = 'IN'   WHERE qclass IS NULL;")
    A("UPDATE query_log SET upstream  = NULL  WHERE upstream IS NULL;")
    A("")
    A("-- Rows written before the migration have no client-facing RCODE, because")
    A("-- it was never recorded. They are left NULL rather than guessed, and")
    A("-- the dashboard must treat NULL rcode as 'not recorded' rather than as")
    A("-- NOERROR.")
    A("")
    A("-- ---------------------------------------------------------------------")
    A("-- SECTION C — changes that SQLite cannot make with ALTER TABLE")
    A("--")
    A("-- C.1  L5-A4 — protect the log from the foreign key.")
    A("--")
    A("--      The proposed schema says ON DELETE SET NULL. IF-2 in the feed /")
    A("--      dashboard SRS says the log is append-only. SET NULL means that")
    A("--      deleting an indicator rewrites historical log rows, which")
    A("--      contradicts the contract and destroys the audit trail.")
    A("--")
    A("--      SQLite cannot change a foreign key action in place, so the table")
    A("--      has to be rebuilt. The block below is the standard SQLite")
    A("--      table-rebuild procedure, specialised to this table.")
    A("--")
    A("--      Two things depend on query_log and have to be dropped before the")
    A("--      rebuild and recreated after it: the four query_log indexes, and")
    A("--      the dashboard view v_blocked_by_source_ip. SQLite refuses the")
    A("--      DROP while the view exists, because the view's schema cannot be")
    A("--      re-parsed once the table it selects from has gone. That refusal")
    A("--      is not a guess — it is what the first attempt at this rebuild")
    A("--      actually did, in tools/check_resolver_amendments.py, before the")
    A("--      view and the indexes were added to the procedure.")
    A("--")
    A("--      The block is commented out. Uncomment it, or paste it into a")
    A("--      SQLite client, and run it against a COPY of the database first.")
    A("--      The dry-run script applies exactly this block; it does not run a")
    A("--      hand-written approximation of it.")
    A("--")
    A("--      >>> BEGIN EXECUTABLE")
    A("--      PRAGMA foreign_keys=OFF;")
    A("--      BEGIN TRANSACTION;")
    A("--")
    A("--      DROP VIEW IF EXISTS v_blocked_by_source_ip;")
    A("--      DROP INDEX IF EXISTS idx_qlog_ts;")
    A("--      DROP INDEX IF EXISTS idx_qlog_client_ts;")
    A("--      DROP INDEX IF EXISTS idx_qlog_action_ts;")
    A("--      DROP INDEX IF EXISTS idx_qlog_qname;")
    A("--")
    A("--      CREATE TABLE query_log_new (")
    A("--          id                    INTEGER  PRIMARY KEY AUTOINCREMENT,")
    A("--          ts                    TEXT     NOT NULL,")
    A("--          client_ip             TEXT     NOT NULL,")
    A("--          qname                 TEXT     NOT NULL,")
    A("--          qtype                 TEXT     NOT NULL,")
    A("--          transport             TEXT     NOT NULL CHECK (transport IN ('udp','tcp','dot','doh','dtls')),")
    A("--          action                TEXT     NOT NULL CHECK (action IN ('allowed','blocked')),")
    A("--          reason_code           TEXT     NOT NULL,")
    A("--          matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE RESTRICT,")
    A("--          model_name            TEXT,")
    A("--          model_score           REAL,")
    A("--          latency_ms            REAL     NOT NULL,")
    A("--          upstream_rcode        TEXT,")
    A("--          rcode                 TEXT,")
    A("--          cache_state           TEXT,")
    A("--          qclass                TEXT,")
    A("--          upstream              TEXT")
    A("--      );")
    A("--      INSERT INTO query_log_new SELECT id, ts, client_ip, qname, qtype,")
    A("--          transport, action, reason_code, matched_indicator_id,")
    A("--          model_name, model_score, latency_ms, upstream_rcode,")
    A("--          rcode, cache_state, qclass, upstream FROM query_log;")
    A("--      DROP TABLE query_log;")
    A("--      ALTER TABLE query_log_new RENAME TO query_log;")
    A("--")
    A("--      CREATE INDEX IF NOT EXISTS idx_qlog_ts ON query_log(ts DESC);")
    A("--      CREATE INDEX IF NOT EXISTS idx_qlog_client_ts ON query_log(client_ip, ts DESC);")
    A("--      CREATE INDEX IF NOT EXISTS idx_qlog_action_ts ON query_log(action, ts DESC);")
    A("--      CREATE INDEX IF NOT EXISTS idx_qlog_qname ON query_log(qname);")
    A("--")
    A("--      CREATE VIEW IF NOT EXISTS v_blocked_by_source_ip AS")
    A("--      SELECT client_ip,")
    A("--             COUNT(*)                                   AS queries,")
    A("--             SUM(CASE WHEN action='blocked' THEN 1 END) AS blocked,")
    A("--             COUNT(DISTINCT CASE WHEN action='blocked' THEN qname END) AS distinct_bad,")
    A("--             MIN(ts) AS first_seen,")
    A("--             MAX(ts) AS last_seen")
    A("--      FROM   query_log")
    A("--      GROUP  BY client_ip;")
    A("--")
    A("--      PRAGMA foreign_key_check;")
    A("--      COMMIT;")
    A("--      PRAGMA foreign_keys=ON;")
    A("--      <<< END EXECUTABLE")
    A("")
    A("--      C.2  L5-A7 — the transport CHECK constraint.")
    A("--")
    A("--      The proposed enum is ('udp','tcp','dot','doh','dtls'). The project")
    A("--      scope is UDP, DTLS and DoH. 'dot' is retained as a reserved")
    A("--      value rather than removed, because another workstream has")
    A("--      already written against it, and it is recorded here as")
    A("--      reserved and out of scope for v1.0. No change to the CHECK is")
    A("--      required; the note is the deliverable.")
    A("")
    A("--      C.3  L5-A5 — the normalisation rule.")
    A("--")
    A("--      norm_qname(q) = lowercase(q), strip the trailing dot, convert to")
    A("--      punycode (IDNA A-label) if it is not already.")
    A("--")
    A("--      This is a definition, not SQL. It has to be written down once and")
    A("--      used by the resolver, the feed subsystem and the log writer, or a")
    A("--      match will succeed in one component and fail to join in another.")
    A("--      SQLite has no portable built-in for it; the resolver implements")
    A("--      it once and every writer calls it.")
    A("")
    A("-- SECTION D — indexes for the new columns")
    A("--")
    A("-- The dashboard's blocked-query view filters on action and reason_code")
    A("-- and groups by client, so both of the existing query_log indexes are")
    A("-- too coarse for it.")
    A("-- ---------------------------------------------------------------------")
    A("")
    A("CREATE INDEX IF NOT EXISTS idx_qlog_action_reason ON query_log(action, reason_code, ts DESC);")
    A("CREATE INDEX IF NOT EXISTS idx_qlog_client_rcode  ON query_log(client_ip, rcode, ts DESC);")
    A("")
    A("-- ---------------------------------------------------------------------")
    A("-- SECTION E — verification queries")
    A("--")
    A("-- Run these after the migration. The expected results are stated beside")
    A("-- them so that a reviewer can check the outcome rather than trust it.")
    A("-- ---------------------------------------------------------------------")
    A("")
    A("-- E.1  Every row now has a cache_state. Expected: 0 rows.")
    A("-- SELECT COUNT(*) FROM query_log WHERE cache_state IS NULL;")
    A("")
    A("-- E.2  Every row now has a qclass. Expected: 0 rows.")
    A("-- SELECT COUNT(*) FROM query_log WHERE qclass IS NULL;")
    A("")
    A("-- E.3  Blocked rows that reached an upstream. Expected: 0 rows.")
    A("--      A blocked name is refused before stage 4, so upstream_rcode must")
    A("--      be NULL for every blocked row.")
    A("-- SELECT COUNT(*) FROM query_log")
    A("--   WHERE action = 'blocked' AND upstream_rcode IS NOT NULL;")
    A("")
    A("-- E.4  Blocked rows that never recorded a client RCODE. Expected: 0")
    A("--      rows once the resolver is live. Non-zero before the migration,")
    A("--      because the column did not exist.")
    A("-- SELECT COUNT(*) FROM query_log")
    A("--   WHERE action = 'blocked' AND rcode IS NULL;")
    A("")
    A("-- E.5  Rows whose model fields are inconsistent with IF-3.")
    A("--      Expected: 0 rows. A row must carry both model_name and")
    A("--      model_score, or neither.")
    A("-- SELECT COUNT(*) FROM query_log")
    A("--   WHERE (model_name IS NULL) <> (model_score IS NULL);")
    A("")
    A("-- E.6  Model scores outside the contract range. Expected: 0 rows.")
    A("--      L6 requires score in [0,1].")
    A("-- SELECT COUNT(*) FROM query_log")
    A("--   WHERE model_score IS NOT NULL AND (model_score < 0 OR model_score > 1);")
    A("")
    A("-- E.7  The foreign key still protects history. Expected: the delete")
    A("--      below FAILS with a foreign key constraint error. If it succeeds,")
    A("--      the ON DELETE RESTRICT change was not applied.")
    A("-- DELETE FROM indicator WHERE id = (SELECT MIN(id) FROM indicator);")
    A("")
    A("-- ---------------------------------------------------------------------")
    A("-- SECTION F — status")
    A("--")
    A("-- Not applied.  Not signed.  Not verified.")
    A("--")
    A("-- The resolver is blocked on this until L5 is agreed. The three things")
    A("-- that have to happen, in order:")
    A("--")
    A("--   1. The store owner confirms that the rebuild in Section C is")
    A("--      acceptable, and that RESTRICT is compatible with the indicator")
    A("--      retention job.")
    A("--   2. The guide confirms the normalisation rule in C.3 as the single")
    A("--      definition to be used by every writer.")
    A("--   3. The store owner applies Sections A, B, D and (if agreed) C")
    A("--      against a copy, runs Section E, and records the results.")
    A("--")
    A("-- Until step 3 has happened and the results of Section E have been")
    A("-- recorded, the query_log contract is not closed, and the resolver")
    A("-- cannot be coded against it. See the limitations in")
    A("-- docs/SRS/SRS_Resolver_v1.0.md §9.")
    A("-- =========================================================================")
    text = "\n".join(L) + "\n"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def main():
    blocks = build_blocks()
    md = render_md(blocks, os.path.join(OUT_SRS, "SRS_Resolver_v1.0.md"))
    dx = render_docx(blocks, os.path.join(
        OUT_SRS, "SRS_Resolver_v1.0.docx"))

    rb = build_review_blocks()
    rmd = render_md(rb, os.path.join(REVIEW_DIR, "interface_review.md"))
    rdx = render_docx(rb, os.path.join(REVIEW_DIR, "interface_review.docx"))

    sql = render_amendments_sql(AMEND_SQL)

    nreq = sum(len(r) for _, _, r in FUNCTIONAL)
    for p in (md, dx, rmd, rdx, sql):
        print(f"  {os.path.relpath(p, ROOT)}")
    print(f"\n{nreq} functional requirements, {len(NFR)} non-functional, "
          f"{len(LIMITATIONS)} limitations, "
          f"{len(L5_AMENDMENTS)} L5 amendments, {len(L6_RULES)} L6 rules.")


if __name__ == "__main__":
    main()
