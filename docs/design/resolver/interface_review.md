# INTERFACE REVIEW RECORD

**L5 query_log contract · L6 model-score contract · presentation-slot confirmation**

| Field | Value |
| --- | --- |
| **Project** | Domain Name Server (DNS) Filtering Service using Threat Intelligence Feeds and AI/ML Techniques |
| **Course** | Major Project (BTCS706N / BTIT706N) · Group G-15 |
| **Document** | Interface review record — PLAN-W09-S (DNSF-3) |
| **Convenor** | Saksham Pathak — DNS Backend & Integration Lead |
| **Reviewers** | Abhishek Kumrawat (detection) · Gayatri Patil (feed / store) |
| **Date** | Not yet held — see Part 4 |
| **Status** | Open. The contracts are written; they have not been reviewed or agreed. |

> **HOW TO READ THIS RECORD**
>
> Part 1 and Part 2 are the two contracts that the feed / dashboard SRS recorded as open blockers. Part 3 is the presentation-slot confirmation, which is not a contract between the team and the code but a piece of schedule that only the coordinator can settle. Every disposition and signature field below is blank on purpose. A review record filled in by the author of the proposal is not a review record.

## Part 1 — L5: the query_log column contract

The query_log table is the one table in the schema that grows without bound and the one that every dashboard view depends on. It is also the one table whose proposed column set has never been signed off by the component that writes it. The review below is about whether the seven amendments are accepted, because without them the resolver cannot be coded against the log.

### 1.1 The amendments on the table

**L5-A1 — Add rcode.**  
`rcode  TEXT  NOT NULL`

*Semantics:* The RCODE actually returned to the client.

*Effect if not adopted:* The proposed schema has no way to record what the client received. upstream_rcode is NULL on every block, because a blocked name never reaches an upstream, and the block RCODE is the single most important fact about a blocked query. Without this column the log cannot answer 'what did the client get', and the dashboard's blocked-query view cannot show the outcome it produced.

**L5-A2 — Split cache_state out of reason_code.**  
`cache_state  TEXT  NOT NULL`

*Semantics:* hit | miss | bypass | stale.

*Effect if not adopted:* The proposed reason_code enum mixes two different questions: why the decision was taken, and how the answer was obtained. 'cache_hit' is the only value of that enum that describes the second question. A blocked answer served from the cache is simultaneously a cache hit and a feed match, and the proposed schema cannot express that. Splitting the field keeps the reason codes meaningful and lets the dashboard compute a real hit ratio.

**L5-A3 — Add qclass.**  
`qclass  TEXT  NOT NULL`

*Semantics:* The query class, normally IN.

*Effect if not adopted:* A DNS query carries a class. The proposed schema cannot distinguish an IN query from a CH or HS query, so two different queries can collide in a query-name analysis and the row is ambiguous.

**L5-A4 — Protect the log from the foreign key.**  
`matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE RESTRICT`

*Semantics:* The indicator reference must not be silently nulled.

*Effect if not adopted:* IF-2 in the feed / dashboard SRS states that the log is append-only, but ON DELETE SET NULL means that deleting an indicator rewrites historical log rows. That is a direct contradiction between the interface contract and the schema, and it would silently destroy the audit trail the whole log exists to provide. RESTRICT makes the conflict explicit; a retention job that trims indicators must not be able to reach back into the log.

**L5-A5 — Define the normalisation rule once.**  
`norm_qname(q) = lowercase(q), strip the trailing dot, convert to punycode (IDNA A-label) if it is not already.`

*Semantics:* One function, used by the resolver, by the feed subsystem and by the log writer.

*Effect if not adopted:* indicator.domain is documented as 'lowercase, no trailing dot, punycode' but query_log.qname is only documented as 'normalised query name'. Two different definitions of the same word is how a match succeeds in the feed subsystem and then fails to join in the dashboard. The rule has to be written down once and used everywhere, including for the reverse form used by the suffix index.

**L5-A6 — Record which upstream answered.**  
`upstream  TEXT  NULL`

*Semantics:* The identity of the upstream that produced the answer. NULL when the answer came from the cache.

*Effect if not adopted:* upstream_rcode is non-NULL only when an upstream was contacted, but the proposed schema does not say which one. With a pool of upstreams, an operator cannot tell a slow upstream from a broken one, and NFR-R-01 cannot be attributed to a hop.

**L5-A7 — Keep the 'dot' transport value reserved.**  
`transport CHECK (transport IN ('udp','tcp','dot','doh','dtls'))`

*Semantics:* Retained, with a note.

*Effect if not adopted:* The project scope is UDP, DTLS and DoH. DNS over TLS is not in scope but the value is already in the proposed enum and DoT is a trivial addition on the same listener. Rather than remove a value another workstream has already written against, this contract records it as reserved and out of scope for v1.0.

### 1.2 The question the review has to answer

- Are the seven amendments necessary, or does the resolver work around them? Each one names a concrete failure that the unamended schema permits, so the answer is expected to be yes or no per amendment, not in general.
- Is the normative normalisation rule in L5-A5 the same rule the feed subsystem already applies to indicator.domain? If not, one of the two has to change, and that is a decision for the store owner.
- Is ON DELETE RESTRICT (L5-A4) acceptable to the store owner given that it constrains the indicator retention job? The alternative — a soft delete — is worse, but it is a real trade-off and the store owner should make it.
- Is the reserved 'dot' transport value (L5-A7) acceptable, or should the enum be narrowed to the transports actually in scope?

### 1.3 Disposition

One row per amendment. The Disposition and Reviewer columns are filled in during the review, not before it.

| ID | Amendment | Disposition | Reviewer | Date |
| --- | --- | --- | --- | --- |
| L5-A1 | Add rcode |  |  |  |
| L5-A2 | Split cache_state out of reason_code |  |  |  |
| L5-A3 | Add qclass |  |  |  |
| L5-A4 | Protect the log from the foreign key |  |  |  |
| L5-A5 | Define the normalisation rule once |  |  |  |
| L5-A6 | Record which upstream answered |  |  |  |
| L5-A7 | Keep the 'dot' transport value reserved |  |  |  |

### 1.4 Effect of the amendments on the store

| Object | Before | After |
| --- | --- | --- |
| query_log columns | 13 | 17 (+ rcode, cache_state, qclass, upstream) |
| Foreign key on matched_indicator_id | ON DELETE SET NULL | ON DELETE RESTRICT (requires a table rebuild in SQLite) |
| Indexes on query_log | 4 | 6 (+ action/reason_code, + client/rcode) |
| qname normalisation | Described in two places, differently | One normative function, norm_qname(q), used by every writer |
| Rows already written | n/a | New columns are backfilled with a documented default and the old rows are marked as pre-migration |

## Part 2 — L6: the model-score contract

Stage 3 of the resolver pipeline calls the detection models. The contract below is the resolver's side of that call. It is written from the consumer's side, so the detection owner should read it as a proposal, not a constraint that has been decided.

| Shape | Purpose | Call | Input | Output |
| --- | --- | --- | --- | --- |
| Shape A — per domain | DGA classification | predict_domain(domain: str) -> Prediction | One normalised domain name. | label: dga \| benign; score in [0,1]; model_name; model_version. |
| Shape B — per window | Tunnelling classification | predict_window(client_id: str, window: list[QueryEvent]) -> Prediction | The resolver's per-client window: timestamp, qname length, label entropy, query type, and the count of distinct subdomains. The window is owned and assembled by the resolver. | label: tunnel \| benign; score in [0,1]; model_name; model_version. |

### 2.1 The rules

**L6-01 — Score range.**  The score is a real number in the closed interval [0,1], where a larger value means more likely malicious. The resolver treats a score greater than or equal to the configured threshold as a block.

**L6-02 — No exceptions.**  A detector call must not raise an exception into the resolver. An internal failure must be reported as a failure to score, which the resolver applies the fail-open or fail-closed policy to, per RES-D-06.

**L6-03 — Timeout budget.**  A detector call must complete within the budget set by NFR-R-04, and the resolver enforces the budget with its own timeout. A detector that exceeds the budget is abandoned, not awaited.

**L6-04 — Determinism.**  The same input must produce the same output, for the same model version. A detector that is not deterministic cannot be regression tested and its results cannot be defended in a viva.

**L6-05 — Versioning.**  Every result carries model_name and model_version. The resolver records model_name and model_score in the log; model_version is recorded in the configuration so that a logged score can be traced to the exact model that produced it.

**L6-06 — Model ownership.**  The detection owner maintains the model, the training data, the feature extraction and the evaluation. The resolver owns the window, the timeout, the threshold and the logging. Neither side may change the other's part without the sign-off recorded in this appendix.

**L6-07 — No training-time coupling.**  The live path must not retrain, reload or mutate a model. A model is loaded at start-up and swapped only through a controlled restart, so that the behaviour of a running resolver is explainable after the fact.

### 2.2 The questions the review has to answer

- Is the two-shape contract right? The DGA detector is a per-name problem; the tunnelling detector is a per-client-window problem, and the resolver is the only component positioned to keep that window.
- Is the fail-open default correct for a security product? The resolver's position is that a detector outage must not take the network down, but that decision belongs to the team and to the guide, not to the consumer of the contract.
- Is the inference budget in NFR-R-04 workable for a per-window call, or does the window have to be shorter than the specification assumes?
- Is model_version really required in the log, or is model_name plus a registry enough? The resolver records what it is told; it cannot invent a version number that the model owner does not supply.

### 2.3 Disposition

| ID | Rule | Disposition | Reviewer | Date |
| --- | --- | --- | --- | --- |
| L6-01 | Score range |  |  |  |
| L6-02 | No exceptions |  |  |  |
| L6-03 | Timeout budget |  |  |  |
| L6-04 | Determinism |  |  |  |
| L6-05 | Versioning |  |  |  |
| L6-06 | Model ownership |  |  |  |
| L6-07 | No training-time coupling |  |  |  |

## Part 3 — Presentation slot

The task this record belongs to requires the presentation slot to be confirmed. The official windows below are transcribed from the institute notice and are reproduced here unchanged. The right-hand column states what the repository can evidence and, more importantly, what it cannot.

| Milestone | Official window | State | Evidence | Position |
| --- | --- | --- | --- | --- |
| Presentation-I (M02) | 24-31 Aug 2026 | CLOSED | The deck exists. No in-window delivery evidence. | Audit verdict MISSED. The delivery record must come from the coordinator. |
| Presentation-II (M05) | 21-28 Sep 2026 | CLOSED | The content exists in the feed / dashboard SRS and the Presentation-II deck. The slot itself was not used. | Audit verdict NOT MET. The content is carried to the next assigned slot. |
| Presentation-III (M07) | 19-26 Oct 2026 | OPEN | Requires detail design, implementation and testing, and the progress of Paper-I and Paper-II. | This SRS supplies the detail design. The implementation and testing content is PLAN-W12-S and PLAN-W13-S, and does not yet exist. |
| Review-II (M06) | 12-18 Oct 2026 | CLOSING | Requires the project report and the progress of Manuscript-I and II. | This SRS is offered as the resolver's contribution to the requirements chapter. The manuscripts are a separate deliverable and are not drafted. |

> No slot is confirmed. The Presentation-II slot (21–28 Sep 2026) closed before the work that belonged in it was committed, and the next slot (Presentation-III, 19–26 Oct 2026) requires detail design, an implementation and a testing result, none of which exists. This record does not assume a slot. The action in Part 5 asks the coordinator to confirm one, and until that happens the position is 'no confirmed slot'.

## Part 4 — Review session

This part is filled in when the review actually happens.

| Field | Value |
| --- | --- |
| Date and time |  |
| Venue / channel |  |
| Chair |  |
| Attendees |  |
| Documents tabled | SRS_Resolver_v1.0 (Appendix B); schema_resolver_amendments.sql |
| Agenda | L5 amendments; L6 rules; presentation slot; unresolved points |
| Minutes recorded by |  |

### 4.1 Sign-off

Blank by design.

| Role | Name | What they are signing | Signature | Date |
| --- | --- | --- | --- | --- |
| Resolver owner (L5 writer) | Saksham Pathak | The L5 contract as written, and that the resolver will be coded against it. |  |  |
| Detection owner (L6 producer) | Abhishek Kumrawat | The L6 contract as written, and that the detectors will meet it. |  |  |
| Store owner (L5 counterparty) | Gayatri Patil | The L5 amendments as they affect the store and the indicator retention job. |  |  |
| Project guide | Mr. Amit Dangi | The document as a whole, and the resolution of the open points recorded above. |  |  |

> No signature has been applied to this record. The blocks stay empty until the people named above have actually read and agreed to the text.

## Part 5 — Actions

| Action | Owner | Blocks |
| --- | --- | --- |
| Agree the amended query_log column set (Appendix B, L5-A1 … L5-A7) | Saksham Pathak with Gayatri Patil | PLAN-W10-S, PLAN-W10-G |
| Agree the model-score contract (Appendix B, IF-R-7) | Abhishek Kumrawat with Saksham Pathak | PLAN-W11-G, PLAN-W11-S |
| Apply the seven L5 amendments to the storage schema | Gayatri Patil | PLAN-W10-G |
| Stand up a fixture feed so the block path can be tested without a licence | Gayatri Patil | PLAN-W10-S |
| Confirm the actual presentation slot with the coordinator | Saksham Pathak with the coordinator | M05, M07 |
| Obtain guide review and signature on this SRS | Saksham Pathak | Review-II (12-18 Oct 2026) |

### 5.1 The presentation-slot action, in full

Ask the coordinator, in writing, to confirm which slot the resolver SRS and conceptual design are to be presented in, and whether the Presentation-II material that now exists in the repository is to be presented late against the closed window or is to be carried forward to Presentation-III. Record the answer here, with the date, and cite the message.

Until that answer is recorded, the correct statement of the project's position is that the resolver specification is complete as a document and unplaced as a presentation.

## Part 6 — Evidence and limitations

### 6.1 Evidence available at the time of writing

- SRS_Resolver_v1.0.md and .docx — the specification itself.
- Figure R-1, R-2 and R-3 — use-case, component and sequence diagrams, generated from tools/build_resolver_design.py.
- schema_resolver_amendments.sql — the proposed change to the store, written as a separate file so that the store owner's own artefact is not edited without agreement.
- The SETUP-02 progress audit and evidence register, which recorded L5 and L6 as open blockers and L7 as a slot to be confirmed.
- schema_resolver_amendments_check.md — a dry run of the proposed SQL against a throwaway copy of the store owner's schema, with the results of every Section E verification query. It shows that the SQL is mechanically sound; it does not show that the contract is agreed.

### 6.2 Limitations of this record

**L1 — Nothing in this document is built yet.**  Version 1.0 is a specification. No part of the resolver, the cache, the policy engine, the passive analyser or the log writer has been implemented, measured or tested. Implementation begins with PLAN-W10-S.

**L2 — All performance figures are targets, not measurements.**  NFR-R-01 to NFR-R-07 come from the project proposal and from the literature cited in the synopsis. They have not been reproduced on this project's own code or hardware and must not be quoted as results.

**L3 — The query_log contract is agreed in principle but not yet signed.**  Appendix B specifies the L5 contract in full and proposes seven amendments to the column set that the feed / dashboard SRS proposed. The amendments need the store owner's agreement before either side codes against them. Until then the contract is a proposal, not an agreement.

**L4 — The model-score contract is specified but unsigned.**  Appendix B specifies the L6 contract in full. It needs the detection owner's sign-off. The resolver cannot be coded against a model interface that is still a proposal.

**L5 — No feed licence is verified, so no feed may be enabled.**  The feed / dashboard SRS records the same limitation. Until a licence is cleared, every feed lookup in testing runs against a fixture, and the resolver's block path can be tested but not its live intelligence.

**L6 — The presentation slot is not confirmed.**  Appendix C records the state of the Presentation-II window. The content exists, but the slot itself has to be confirmed with the coordinator, and no slot has been assumed.

**L7 — The diagrams are drawn, not executed.**  Figures R-1, R-2 and R-3 are hand-built from this specification. They have not been validated against running code, because there is no running code. They are expected to change when the implementation starts.

**L8 — The upstream behaviour is assumed, not observed.**  RES-E-05, RES-E-08 and the upstream pool behaviour assume a conventional recursive resolver. The behaviour of the specific upstreams the project will use has not been characterised.

**L9 — The passive analyser has never seen a hostile capture.**  RES-P-04 is written from the principle that a capture is untrusted input, but the defensive parsing rules have not been tested against a real adversarial capture. This is a known gap, not a solved problem.

**L10 — Cited paper metrics were not re-validated here.**  The 0.041 ms per-sample figure used to derive the NFR-R-04 budget is carried over from the project literature. It should be checked against the source PDF before it is repeated in a manuscript.
