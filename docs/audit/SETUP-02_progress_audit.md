# SETUP-02 - Progress Audit and Milestone Reconciliation

**Project:** Domain Name Server (DNS) Filtering Service using Threat Intelligence Feeds and AI/ML Techniques  
**Course:** BTCS706N / BTIT706N  
**Institute:** Shri Vaishnav Vidyapeeth Vishwavidyalaya, Indore - Shri Vaishnav Institute of Information Technology  
**Group ID:** G-15  
**Audit date:** 18 October 2026  
**Task owner:** Saksham Pathak - DNS Backend & Integration Lead  
**Plan reference:** SETUP-02 (not a Jira issue key)  
**Plan window:** 22-23 Sep 2026 (proposed plan date, not an institute deadline)  

> **DOCUMENT STATUS - READ FIRST**
>
> This is an **audit of evidence**, not a progress report and not a claim of completion. It states what is evidenced, what is not, and what is late. Several items are reported as **MISSED** and the institute's official windows are reproduced unchanged. Nothing in this document marks a sprint complete on the strength of a passing date.
>
> No software has been implemented by this audit. It reads files, it reconciles dates, and it records limitations.

---

## 1. Scope and method

This audit answers the SETUP-02 scope: check actual completion of M01-M04 and W01-W08 against files, PRs and submission receipts; confirm the Presentation-II slot; list unfinished prerequisites with owners and revised dates; retain the original official windows; do not backdate sprint completion.

### 1.1 Evidence rules

| # | Rule |
|---|------|
| **E1** | A dated artefact committed to the repository, or an identifiable PR / commit on GitHub, is the only accepted evidence of work. |
| **E2** | The artefact must satisfy the acceptance criteria of the item under audit. A related file is not evidence of the item. |
| **E3** | A date is claimed only when it is evidenced - a commit timestamp, or a date printed inside the artefact. "Current" is not a date. |
| **E4** | Absence of a repository artefact is reported as "not evidenced", never as "not performed". Work may have occurred off-repository. |
| **E5** | Where an official window has closed without in-window evidence the milestone is recorded as MISSED. The official window is not altered and is not re-dated. |
| **E6** | Sprint completion is never backdated. A plan task whose date has passed is not marked complete on the strength of the date alone. |

### 1.2 Verdict vocabulary

| Verdict | Meaning |
|---|---|
| **VERIFIED** | A dated artefact satisfies the acceptance criteria and falls inside the official window. |
| **SUBSTANTIAL** | Substantial work evidenced, but the week or item was not a closed window, or scope is only partly covered. |
| **PARTIAL** | An artefact exists and covers part of the scope, but the acceptance criteria are not fully met or timing is unevidenced. |
| **NOT EVIDENCED** | No artefact satisfying the criteria was found. This is not a finding that the work was not done. |
| **MISSED** | The official window has closed and no in-window evidence exists. The window is retained unchanged. |

### 1.3 Sources examined

| Source | Detail |
|---|---|
| GitHub repository | Full history, unshallowed - 7 commits on `main`, 2 branches, 1 open pull request. |
| PR #1 | 35 changed files, +6,941 lines, 3 commits by `gppatil3008`, opened 2026-10-07, still open and unreviewed. |
| Institute notice | `Data/Notice_Project (BTCS706N BTIT706N)_Academic Schedule and Instru.pdf` - 2 pages, image-only, no text layer. Both pages were rendered at 150 dpi and read as images to transcribe the 12 official windows. |
| Weekly report template | `Data/weekly instruction Major Project -27 syllabus IBM - 7 AI_DS (IBM)_16.07.2026.pdf`, pp. 1-2. |
| Research papers | All 10 PDFs opened; arXiv IDs read from the documents and then checked against the arXiv record. |
| Handoff archives | `DNS_Filtering_Agent_Handoff.zip` and `Data/workspace-01a077fd-....zip`, used for corroboration only. |

### 1.4 Two week-numbering schemes, and which one is used here

The repository contains two different week numberings and they must not be confused.

| Scheme | Anchor | Used for |
|---|---|---|
| **Plan W-numbers** | W09 = 21 Sep 2026, derived from the proposed start dates in `Data/01_IMPORT_ACTIVE_TASKS.csv` (consistent across PLAN-W09 to PLAN-W19). W01 = 27 Jul 2026, the date classes commence. | This audit, because SETUP-02 refers to W01-W08 in the plan's own vocabulary. |
| **Institute sprint numbers** | Sprint 1 = 31 Aug 2026, 12 sprints, per the submitted Week 1 report. | The weekly progress reports. |

Under the plan numbering, the eight historical weeks are 27 Jul - 20 Sep 2026, and they cover the M01, M02, M03 and M04 official windows.

### 1.5 A gap in the plan itself

`Data/01_IMPORT_ACTIVE_TASKS.csv` contains 55 plan keys. The earliest milestone key is **M05** and the earliest week key is **W09**. **There are no M01-M04 records and no W01-W08 records in the plan.** The tasks this audit was asked to check were never captured as plan items, which is why the audit has to reconstruct them from the institute notice and from the git history. This is recorded as a finding in section 5.

---

## 2. The official windows, reproduced unchanged

Transcribed from the institute notice. **These windows are not altered by this audit in any way.**

| # | Activity | Official window |
|---|---|---|
| 1 | Group formation / Allotment of Project Topic / Project Guide | up to 31 Jul 2026 |
| 2 | Presentation - I (Offline Mode): Problem Domain, Literature Survey, Feasibility Study, References | 24 Aug 2026 - 31 Aug 2026 |
| 3 | Synopsis Submission | 1 Sep 2026 - 5 Sep 2026 |
| 4 | Review - I (Project Report & Progress of Manuscript-I) by Guide | 15 Sep 2026 - 20 Sep 2026 |
| 5 | Presentation - II (Offline Mode): SRS, Conceptual Design, Progress of Paper-I | 21 Sep 2026 - 28 Sep 2026 |
| 6 | Review - II (Project Report & Progress of Manuscript-I & II) by Guide | 12 Oct 2026 - 18 Oct 2026 |
| 7 | Presentation - III (Offline Mode): Detail Design, Implementation & Testing, Progress of Paper-I & II | 19 Oct 2026 - 26 Oct 2026 |
| 8 | Final Review by Guide for Project Report, Manuscript-I & II | 1 Nov 2026 - 4 Nov 2026 |
| 9 | Manuscript I & II Final Submission (in separate file) | 12 Nov 2026 - 15 Nov 2026 |
| 10 | Project Report Submission | 12 Nov 2026 - 15 Nov 2026 |
| 11 | Project Internal Examination | 16 Nov 2026 - 21 Nov 2026 |
| 12 | Project External Examination | 23 Nov 2026 - 1 Dec 2026 |

---

## 3. Milestone audit - M01 to M04

### M01 - Group formation / Allotment of Project Topic / Project Guide

**Official window:** up to 31 Jul 2026  
**Verdict: VERIFIED** - Corroborated attribution, no signed receipt retained

- Topic, guide and team are named consistently in every project artefact: guide Mr. Amit Dangi, department, institute, and all three roll numbers.
- Artefacts: synopsys.pdf p.1 (commit 3c9f6ae, 2026-09-21); Data/Major Project - Working Roles.docx (commit 6570243, 2026-09-29) assigns each member a role; DNS_Filtering_Service_main.pptx slide 1.
- GAP: no signed allotment letter or coordinator receipt is retained in the repository. The verdict rests on consistent cross-artefact attribution, not on a dated primary document.

**Recovery / next action:** Obtain and attach the coordinator's allotment record. Low risk - the substantive fact is not in doubt.

### M02 - Presentation - I (Offline Mode): Problem Domain, Literature Survey, Feasibility Study, References

**Official window:** 24 Aug 2026 - 31 Aug 2026  
**Verdict: MISSED** - Content complete, in-window delivery not evidenced

- Artefact exists: DNS_Filtering_Service_main.pptx, 19 slides (commit c1860a8, 2026-10-07). It covers every element the schedule requires - Problem Domain (slide 5), gap analysis (slide 8), Literature Survey with 10 arXiv papers (slides 6-7), Feasibility (slides 10-12, 14-15).
- TIMING: committed 2026-10-07, i.e. 37 days after the window closed, and in plan week W11.
- The literature survey itself was committed 2026-09-07 (W07) - also after the window closed.
- No in-window delivery evidence exists: no receipt, sign-in sheet, dated copy, or coordinator record. A presentation is an event; only the coordinator can settle whether it was delivered.

**Recovery / next action:** Ask the coordinator for the actual delivery record and attach it. Until then M02 is carried as MISSED and is stated as such in Review-II. Do not restate it as met.

### M03 - Synopsis Submission

**Official window:** 1 Sep 2026 - 5 Sep 2026  
**Verdict: PARTIAL** - Document complete and in institute format; submission not evidenced

- Artefact: synopsys.pdf, 5 pages (commit 3c9f6ae, 2026-09-21). It covers all institute synopsis sections: title page, abstract, introduction, problem domain, solution domain, software and hardware requirements, application domain, expected outcome, and 10 references whose arXiv IDs match the 10 PDFs held in Research Papers/.
- GAP 1: no submission receipt or acknowledgement is retained.
- GAP 2: the document carries no date, signature or guide sign-off.
- GAP 3: committed 2026-09-21, 16 days after the window closed.
- GAP 4: the title page states degree 'BACHELOR OF TECHNOLOGY in COMPUTER SCIENCE & ENGINEERING' while the department block reads 'Department of Artificial Intelligence and Data Science'. The same inconsistency exists between slide 1 and slide 19 of the synopsis deck. The guide may query it.

**Recovery / next action:** Obtain the submission receipt from the coordinator and attach it. Decide the department wording once and apply it to every artefact, with the guide's approval.

### M04 - Review - I (Project Report & Progress of Manuscript-I) by Guide

**Official window:** 15 Sep 2026 - 20 Sep 2026  
**Verdict: MISSED** - No artefact of any kind

- No project report document exists beyond the 5-page synopsis (M03).
- No Manuscript-I draft exists. The only manuscript-related file in the repository is the empty A4 template 'Data/Manuscript-template-A4 (1).docx'.
- No guide sign-off or review record exists for this window.
- IMPACT: Manuscript-I is a mandatory deliverable (M09, 12-15 Nov) and Review-I was the checkpoint where its progress was meant to be reviewed. That checkpoint has now passed unused, so the paper has lost two of the four review cycles it was planned across (W09-W10).

**Recovery / next action:** Highest-priority recovery item. Start the Manuscript-I draft now; it cannot be backdated into the Review-I window. Record the window as MISSED in all status reporting.

---

## 4. Week audit - W01 to W08

| Week | Dates | Repository activity | Artefacts | Verdict |
|---|---|---|---|---|
| **W01** | 27 Jul - 2 Aug 2026 | none |  | **NOT EVIDENCED** |
| **W02** | 3 - 9 Aug 2026 | none |  | **NOT EVIDENCED** |
| **W03** | 10 - 16 Aug 2026 | none |  | **NOT EVIDENCED** |
| **W04** | 17 - 23 Aug 2026 | 8570dcd (20 Aug 2026) | Data/What is DNS.docx | **PARTIAL** |
| **W05** | 24 - 30 Aug 2026 | none |  | **NOT EVIDENCED** |
| **W06** | 31 Aug - 6 Sep 2026 | none committed; report dated 31 Aug 2026 was committed 2026-09-21 (W09) | Week 1.pdf / Week(1).pdf | **PARTIAL** |
| **W07** | 7 - 13 Sep 2026 | 134f58e, 64f3a18, 5170469 (all 7 Sep 2026) | Research Papers/ (10 PDFs), Data/ (templates, official schedule), Data/PROJECT_HANDOFF.md, Data/workspace-*.zip | **SUBSTANTIAL** |
| **W08** | 14 - 20 Sep 2026 | none |  | **NOT EVIDENCED** |

**Per-week detail**

- **W01 (27 Jul - 2 Aug 2026) - NOT EVIDENCED.** No commit, artefact or document of any kind. Overlaps the M01 window.
- **W02 (3 - 9 Aug 2026) - NOT EVIDENCED.** No commit, artefact or document of any kind.
- **W03 (10 - 16 Aug 2026) - NOT EVIDENCED.** No commit, artefact or document of any kind.
- **W04 (17 - 23 Aug 2026) - PARTIAL.** One conceptual explainer document (DNS as a directory, where DNS is used). Useful onboarding, but not a planned deliverable. No plan, model, diagram or protocol artefact.
- **W05 (24 - 30 Aug 2026) - NOT EVIDENCED.** No commit, artefact or document of any kind. The M02 Presentation-I window (24-31 Aug) falls here and is unevidenced.
- **W06 (31 Aug - 6 Sep 2026) - PARTIAL.** The institute weekly report template is fully populated and the Project Vision document is present. But the report is unsigned, it was committed 21 days after it was written, and three of its four "Jira Tasks Completed" claims are unverifiable or unevidenced. See the Week 1 claim audit below.
- **W07 (7 - 13 Sep 2026) - SUBSTANTIAL.** The single most productive week in the repository. All 10 arXiv papers are present and every ID was independently checked against the arXiv record - all 10 resolve to the claimed titles, so the literature survey is genuine. Institute templates and the official academic schedule are captured. A project handoff document is written. No software, no model, no diagram.
- **W08 (14 - 20 Sep 2026) - NOT EVIDENCED.** No commit, artefact or document of any kind. The M04 Review-I window (15-20 Sep) falls here and is unevidenced.

### 4.1 The Week 1 report, claim by claim

The Week 1 report (31 Aug 2026) lists four completed Jira tasks. Each is audited individually against the repository:

| Claimed Jira task | Verdict | Evidence |
|---|---|---|
| Setup Jira Board (Scrum) | **NOT EVIDENCED** | No Jira URL, space key, screenshot or issue export exists in the repository. Data/01_IMPORT_ACTIVE_TASKS.csv is the import INPUT for SETUP-01, not proof that the space was created. Gayatri Patil must attach the space URL. |
| Initialize Git Repository | **VERIFIED** | Repository initialised 2026-08-20, first commit 8570dcd "Add initial document 'What is DNS' in DOCX format". |
| Define Problem Statement | **VERIFIED** | synopsys.pdf section 2 (Problem Domain) and the Project Vision document section 2 (Problem Statement). |
| Complete Literature Survey | **VERIFIED** | 10 arXiv PDFs in Research Papers/, each independently confirmed to resolve to the title and metric quoted for it. Committed 2026-09-07 (W07), after the report's own date of 31 Aug 2026. |

### 4.2 Gaps recorded in the Week 1 report

- "Total Unit Tests: 0 / Pass Rate: N/A" - still 0 on 18 October 2026. No test file, no test runner configuration and no CI workflow exists in the repository.
- "CI/CD Status: Not started yet" - still not started. No .github/workflows, Makefile, or requirements file is tracked.
- Goals for next week (use case diagram, detailed use case descriptions, map use cases to Jira user stories) - none of these exist. The repository contains no UML or OOAD artefact of any kind.
- Signature blocks (Mentor Signature, Project Guide Signature) are blank. The report is un-signed, so it is not evidence of a reviewed week.
- Template discrepancy: the institute template says "Current Sprint: [Sprint # of 6]" while the submitted report says "Sprint 1 of 12". The team runs 12 sprints and the schedule has 12 rows, so the report is probably right and the template placeholder is misleading - but this should be confirmed with the coordinator so every weekly report is internally consistent.
- Two near-identical copies of the report are tracked: Week 1.pdf (233,657 B) and Week(1).pdf (234,199 B). One is authoritative; the other should be removed.

### 4.3 Repository activity summary

| Measure | Value |
|---|---|
| Commits in the repository's entire lifetime | 7 |
| Commits on `main` before 2026-09-21 | 4 |
| Last commit of any kind | 2026-10-07 (W11) |
| Days with no repository activity since the last commit | 11 |
| Historical weeks W01-W08 with any activity | 2 of 8 (W04, W07) |
| Historical weeks W01-W08 with no activity | 6 of 8 |
| Milestones M01-M04 met inside their official window | 0 of 4 |
| Tracked source-code files | 0 |
| Tracked test files / CI workflows | 0 |
| Tracked UML or OOAD artefacts | 0 |
| Tracked Manuscript-I or Manuscript-II drafts | 0 |

---

## 5. Presentation-II slot confirmation (M05)

**Official window:** 21 Sep 2026 - 28 Sep 2026  
**Official requirement:** Schedule row 5 - Presentation - II (Offline Mode). Contents: SRS, Conceptual Design, Progress of Paper-I.  
**Plan record:** M05 (owner Gayatri Patil, planned 21-28 Sep 2026 - consistent with the official window).

### 5.1 Confirmation: NOT MET. The 21-28 Sep 2026 Presentation-II slot was not used.

- The content now exists, but it exists in an open pull request, not in the window. PR #1 was opened 2026-10-07 (plan week W11) - nine days after the window closed - and as of 18 October 2026 it is still OPEN, unreviewed and unmerged.
- PR #1 itself records this: "The 21-28 Sep Presentation-II window has passed. It is recorded as limitation L7 and spoken from the slide-8 speaker notes, not presented as met." This audit independently confirms that statement from the git history and the official schedule.
- No delivery evidence of any kind exists for the 21-28 Sep window: no receipt, no sign-in sheet, no dated copy of the presented deck.

### 5.2 Content status against the three required elements

| Required element | Status | Detail |
|---|---|---|
| SRS | **COMPLETE IN SUBSTANCE** | docs/SRS/SRS_Feed_and_Dashboard.md (41.9 KB) and .docx. 14 FEED-* and 12 DASH-* functional requirements, 10 NFRs, 6 interfaces, 10 recorded limitations. Each requirement carries an acceptance criterion and a verification method. |
| Conceptual Design | **COMPLETE IN SUBSTANCE** | docs/design/context_diagram (system context, components shaded by owner, interfaces IF-1..IF-6), six dashboard wireframes W01-W06, docs/design/storage/er_diagram (8 entities, 5 relationships, 3 views) and schema.sql (8 tables, 3 views, 12 indexes, executed against SQLite per the PR description). |
| Progress of Paper-I | **PARTIAL** | Slide 7 of the Presentation-II deck reports Paper-I progress, and synopsys.pdf carries 10 references with matching arXiv IDs. But Manuscript-I itself has no draft - see M04. |

### 5.3 Consequence

- The SRS and Conceptual Design content must now be presented at Review-II (M06, window closes today, 18 Oct 2026) and Presentation-III (M07, 19-26 Oct 2026). That is schedule compression, not a met milestone.
- PR #1 being unreviewed and unmerged also blocks PLAN-W10-G, PLAN-W10-S and PLAN-W11-G, and it carries two unsigned cross-team contracts (L5 query_log column contract, L6 model-score contract).

---

## 6. Unfinished prerequisites, owners and revised dates

**Rule applied:** official windows are retained and never moved. Where an official window has closed, the item is listed as a **recovery** action, not as a new date. Revised dates apply only to **plan** tasks, which the team controls, and every revised date keeps the plan's own original date visible in the same row.

### 6.1 Official milestones - window retained, recovery only

| Ref | Unfinished prerequisite | Owner | Official window (UNCHANGED) | Action by | Recovery action |
|---|---|---|---|---|---|
| **M02** | Presentation-I delivery record (receipt / sign-in sheet) | Saksham Pathak (audit) with coordinator | 24-31 Aug 2026 (CLOSED) | 2026-10-19 | Obtain the coordinator's record of the actual delivery date. Window stays closed; M02 is carried as MISSED until the record is attached. |
| **M03** | Synopsis submission receipt / acknowledgement | Gayatri Patil | 1-5 Sep 2026 (CLOSED) | 2026-10-19 | Obtain the receipt from the coordinator and attach it to this audit. |
| **M04** | Review-I: Project Report + Manuscript-I progress, guide sign-off | Abhishek Kumrawat (Paper I) with Mr. Amit Dangi | 15-20 Sep 2026 (CLOSED) | 2026-10-22 | RECOVERY. Draft Manuscript-I now and request an unscheduled guide review. The window cannot be reopened or backdated. |
| **M05** | Presentation-II delivery | Gayatri Patil | 21-28 Sep 2026 (CLOSED) | 2026-10-19 | Slot not used. Present the SRS / Conceptual Design / Paper-I content at Review-II and Presentation-III. Record M05 as not met. |
| **M06** | Review-II: Project Report + Manuscript-I & II progress | Saksham Pathak (owner of M06 in the plan) | 12-18 Oct 2026 (CLOSES TODAY) | 2026-10-19 | Assemble the Part-II review package from what exists, and state M02/M04/M05 honestly as missed rather than presenting the plan as on-track. |

### 6.2 Plan tasks - original plan date retained, revised date added

| Ref | Unfinished prerequisite | Owner | Original plan date (UNCHANGED) | Revised date | Action |
|---|---|---|---|---|---|
| **SETUP-01** | Create the Scrum space and invite the three team members; import the active CSV once; bulk-assign by owner label | Gayatri Patil | 22-23 Sep 2026 | 2026-10-19 | No Jira space evidence in the repository. The import file exists; the space does not have evidence of existing. Attach the space URL. |
| **SETUP-03** | Verify research assets, dataset permissions and current evaluation readiness | Abhishek Kumrawat | 22-23 Sep 2026 | 2026-10-20 | The 10 arXiv papers are verified and legitimate. Dataset permissions for DGA / tunnelling corpora and the manuscript templates are still unconfirmed. |
| **PLAN-W09-S** | Resolver SRS and conceptual architecture | Saksham Pathak | 21-25 Sep 2026 | 2026-10-20 | The resolver subsystem has no SRS. The feed/dashboard SRS on PR #1 covers the other two workstreams, so a resolver-side SRS is still required. |
| **PLAN-W09-A** | ML SRS, conceptual design and Paper-I progress | Abhishek Kumrawat | 21-25 Sep 2026 | 2026-10-20 | No ML SRS exists. Directly blocks PLAN-W10-A, PLAN-W11-A and the Manuscript-I draft. |
| **PLAN-W10-S** | UDP resolver, cache and policy integration | Saksham Pathak | 28 Sep - 4 Oct 2026 | 2026-10-22 | No resolver code exists. This is the hard prerequisite for the M07 Implementation & Testing content and must be started immediately. |
| **PLAN-W10-G** | Feed ingestion, indicator store and dashboard skeleton | Gayatri Patil | 28 Sep - 4 Oct 2026 | 2026-10-22 | Blocked until PR #1 is reviewed and merged. |
| **PLAN-W10-A** | Reproducible DGA baseline and inference contract | Abhishek Kumrawat | 28 Sep - 4 Oct 2026 | 2026-10-22 | No dataset, no split plan, no baseline. Blocked on PLAN-W09-A and on the L6 model-score contract. |
| **REPORT-W12** | W12 weekly report with evidence | Saksham Pathak | due 2026-10-18 (TODAY) | 2026-10-19 | Not started. The institute template requires Jira links, branch and merged-PR lists, CI status and test totals; use N/A where no build or test exists. |
| **PLAN-W12-S** | Verify the integrated system and prepare technical design evidence | Saksham Pathak | 12-16 Oct 2026 | 2026-10-23 | Cannot be met before PLAN-W10-S exists. Report as at-risk rather than complete. |
| **L5** | Sign off the query_log column contract | Saksham Pathak (signatory) with Gayatri Patil | needed by W10 | 2026-10-20 | Blocks PLAN-W10-G and PLAN-W10-S. Recorded as a known blocker in SRS section 9. |
| **L6** | Sign off the model-score contract | Abhishek Kumrawat (signatory) with Saksham Pathak | needed by W11 | 2026-10-20 | Blocks PLAN-W11-G. Recorded as a known blocker in SRS section 9. |
| **L3** | Verify and approve a threat-feed licence | Gayatri Patil | needed by W10 | 2026-10-22 | No feed licence verified. SRS Appendix C currently lists every candidate feed as "Not verified - do not enable". |
| **L4** | Confirm a TAXII 2.1 test endpoint | Gayatri Patil | needed for FEED-09 verification | 2026-10-22 | No endpoint confirmed, so FEED-09 cannot be verified. |

### 6.3 The critical path, stated plainly

The plan scheduled the entire implementation - resolver, cache, feeds, ML baseline, tunnelling detector, passive analysis, dashboard - across **W10 to W13 (28 Sep - 23 Oct 2026)**, which is 18 plan tasks plus 4 weekly reports. As of 18 October 2026 **none of those 22 items has any evidence in the repository.**

The M07 Presentation-III window opens **tomorrow, 19 Oct 2026**, and its required contents are *Detail Design, Implementation & Testing, Progress of Paper-I & II*. It closes on 26 Oct, which is the same week that W13 ends.

So the implementation that was planned across four weeks has one week left. This is the single most important finding in this audit, and it is a planning problem rather than a work-rate problem: the plan was sound, the evidence shows it did not start on schedule in W09.

---

## 7. Evidence register

The full register is in `docs/audit/evidence_register.csv`. Summary:

| ID | Ref | Claim | Source | Date |
|---|---|---|---|---|
| EV-01 | M01 | Topic, guide and team are recorded consistently across all artefacts | synopsys.pdf | 2026-09-21 |
| EV-02 | M01 | Each member has a documented role | Data/Major Project - Working Roles.docx | 2026-09-29 |
| EV-03 | M02 | Presentation-I deck exists with 19 slides covering problem domain, literature survey, feasibility and references | DNS_Filtering_Service_main.pptx | 2026-10-07 |
| EV-04 | M02 | The deck was committed 37 days after the 24-31 Aug window closed | c1860a8 | 2026-10-07 |
| EV-05 | M03 | Synopsis document exists, 5 pages, covering all institute sections | synopsys.pdf | 2026-09-21 |
| EV-06 | M03 | No submission receipt exists for the 1-5 Sep window | (none found) | n/a |
| EV-07 | M04 | No Manuscript-I draft and no Review-I sign-off exist | (none found) | n/a |
| EV-08 | W04 | Only artefact in W04 is a DNS explainer | Data/What is DNS.docx | 2026-08-20 |
| EV-09 | W06 | The institute weekly report template is fully populated, plus a Project Vision document | Week 1.pdf, Week(1).pdf | 2026-09-21 |
| EV-10 | W06 | The report claims 'Setup Jira Board (Scrum)' was completed | (no Jira evidence found) | n/a |
| EV-11 | W06 | The report records 0 unit tests and CI not started | (no test or CI config found) | n/a |
| EV-12 | W07 | 10 research papers are present, all IDs independently confirmed | Research Papers/ (10 PDFs) | 2026-09-07 |
| EV-13 | W07 | Institute templates and the official schedule are captured | Data/ | 2026-09-07 |
| EV-14 | W07 | A project handoff document exists | Data/PROJECT_HANDOFF.md | 2026-09-07 |
| EV-15 | M05 | Presentation-II content exists in an open pull request | PR #1 (head arena/6c14a241-major-project) | 2026-10-07 |
| EV-16 | M05 | PR #1 was opened 9 days after the window closed and is still open and unreviewed | pulls/1 | 2026-10-07 |
| EV-17 | M05 | The PR itself records the window as not met | PR #1 | 2026-10-07 |
| EV-18 | all | Full commit history is 7 commits, the last on 2026-10-07 | repo history | 2026-10-07 |
| EV-19 | W09+ | The plan task CSV contains 55 tasks but no M01-M04 and no W01-W08 records | Data/01_IMPORT_ACTIVE_TASKS.csv | 2026-09-29 |
| EV-20 | all | The official schedule is image-only and carries no text layer | Data/Notice_Project ... Academic Schedule and Instru.pdf | 2026-09-07 |

---

## 8. Limitations

1. Absence of a repository artefact is recorded as "not evidenced", never as "not performed". Work may have occurred off-repository - inside a Jira space, in class, or with the guide in person - and simply never committed. Every NOT EVIDENCED verdict in this document is reversible if the team attaches the missing evidence. This document changes those verdicts; it does not close them.
2. The audit reads the GitHub repository, the two handoff archives and the institute PDFs only. It has no access to the institute's submission portal, the coordinator's records, the guide's sign-off register, or any Jira instance.
3. Commit timestamps are author-supplied and were not verified against an institutional clock. They are the best available dating evidence (rule E3) but are not independently attested.
4. Two near-identical copies of the Week 1 report are tracked (Week 1.pdf, Week(1).pdf) and the paper index is duplicated at the repository root and in Data/ with an identical MD5. Each pair is treated as one artefact.
5. The handoff archives (DNS_Filtering_Agent_Handoff.zip, Data/workspace-01a077fd-....zip) contain earlier workspace states. They were used as corroboration for continuity of the work, never as primary evidence of a dated deliverable.
6. The absence of unit tests and CI is inferred from the absence of test files and CI configuration in the repository. No test-run report exists to contradict it, but equally none exists to confirm it.
7. "Presentation delivered" cannot be established from any artefact - a presentation is an event, not a file. Only the coordinator's record can settle M02 and M05.
8. This audit assesses existence, dating and scope coverage only. It does not assess the academic quality of the artefacts, and it is not a substitute for the guide's review.

---

## 9. Definition of Done status

| Requirement | Status | Detail |
|---|---|---|
| Attach the actual artefact / PR / test result or submission evidence | **DONE** | Evidence register: 20 entries (EV-01..EV-20) with commit hashes, file paths, dates and how each was checked. All verdicts cite evidence IDs. |
| Obtain peer review | **OUTSTANDING** | Requires the signatures of Abhishek Kumrawat and Gayatri Patil. This document cannot be signed on a teammate's behalf. Signature block included below. |
| Record limitations | **DONE** | 8 limitations recorded, including the rule that absence of evidence is not evidence of absence. |
| A due date passing is not proof of completion | **APPLIED** | Every plan task whose date has passed is reported as NOT EVIDENCED or MISSED, never as complete. 6 of 8 historical weeks and 4 of 4 historical milestones are reported accordingly. |
| Use safe, authorised data and test environments | **APPLIED** | This audit read only repository and public arXiv metadata. It executed no malware, contacted no C2 infrastructure, and modified no system. No feed was enabled - Appendix C of the SRS still marks every candidate feed as unverified. |
| Do not backdate sprint completion | **APPLIED** | No completion date was invented. Unchanged official windows are reproduced verbatim and the plan's own proposed dates are preserved alongside every revised date. |

### 9.1 Peer review block - to be completed by the team

This audit cannot be signed on a teammate's behalf. Peer review is the one outstanding Definition-of-Done item and it needs two signatures.

| Reviewer | Role | Disposition | Signature | Date |
|---|---|---|---|---|
| Abhishek Kumrawat | AI/ML & Detection Lead | / | | |
| Gayatri Patil | Threat Intelligence & Dashboard Lead | / | | |
| Mr. Amit Dangi | Project Guide | / | | |

### 9.2 Evidence gaps this team should close

Each of these would change a verdict in this document if attached:

1. Coordinator's delivery record for **M02** (Presentation-I, 24-31 Aug).
2. Coordinator's submission receipt for **M03** (Synopsis, 1-5 Sep).
3. Guide's Review-I record for **M04** (15-20 Sep).
4. Coordinator's delivery record for **M05** (Presentation-II, 21-28 Sep).
5. **Jira space URL** and a screenshot of the board (SETUP-01, and the Week 1 "Setup Jira Board" claim).
6. Any use-case diagram or OOAD artefact produced in W06-W08 and never committed.
7. The **Sprint 1 of 12** versus **Sprint # of 6** reconciliation with the coordinator.
8. Signed copies of the Week 1 report, whose signature blocks are blank.

---

## 10. Recommendations

1. **Today, 18 Oct.** Merge and peer-review PR #1. It is the only reviewed-quality work product the project has, and it blocks four downstream plan tasks and both cross-team contracts (L5, L6).
2. **Today, 18 Oct.** Start the resolver vertical slice. A working UDP forward, cache and blacklist check with a pytest suite and a measured latency number is worth more to M07 than any additional document. Six hundred lines of tested code will be defensible in a viva; a hundred lines of accurate description will not.
3. **Today, 18 Oct.** Submit REPORT-W12 using the institute template, with N/A wherever no build or test exists. The template explicitly permits this, and it is better than a missing report.
4. **19 Oct.** Present the SRS and Conceptual Design at Review-II and state M02, M04 and M05 as missed. The guide can only act on an honest position, and the PR's existing limitation L7 already sets that precedent.
5. **This week.** Draft Manuscript-I. Two of the four planned review cycles are already gone, and the paper is the deliverable most at risk.
6. **This week.** Fix the department inconsistency between the synopsis title page, deck slide 1 and deck slide 19, and the student-name format difference between slide 1 and slide 19, with the guide's approval. These are exactly the questions a panel asks.
7. **Before 12 Nov.** Run Turnitin or DrillBit and attach the AI-detection report to both papers. The institute notice requires both, and the notice also states that students must not submit AI-generated research as their own work and must be able to defend every line at the viva.

---

*Generated by `tools/build_audit.py` on 18 October 2026 from the repository and institute sources. Every verdict cites an evidence ID from section 7.*
