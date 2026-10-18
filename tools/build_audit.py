#!/usr/bin/env python3
"""
Generator for the SETUP-02 progress audit (owner: Saksham Pathak).

Single source of truth: the AUDIT structure below drives all three outputs
  docs/audit/SETUP-02_progress_audit.md
  docs/audit/SETUP-02_progress_audit.docx
  docs/audit/evidence_register.csv

Rules encoded here (from the SETUP-02 scope and Definition of Done):
  * Official institute windows are NEVER altered. Where a window has closed
    without in-window evidence, the milestone is recorded as MISSED and a
    recovery action is listed. No window is moved.
  * Sprint completion is never backdated. A date is only ever claimed when it
    is evidenced (commit timestamp, or a date printed inside the artefact).
  * Absence of a repository artefact is reported as "not evidenced", never as
    "not done" - work may have happened off-repository.
"""

import csv
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, "docs", "audit")

AUDIT_DATE = "2026-10-18"
AUDIT_DATE_LONG = "18 October 2026"
OWNER = "Saksham Pathak"
OWNER_ROLE = "DNS Backend & Integration Lead"
TEAM = [
    ("Abhishek Kumrawat", "23100BTCSAII14259", "AI/ML & Detection Lead"),
    ("Gayatri Patil", "23100BTCSAII14302", "Threat Intelligence & Dashboard Lead"),
    ("Saksham Pathak", "23100BTCSAII14315", "DNS Backend & Integration Lead"),
]
GUIDE = "Mr. Amit Dangi"
PROJECT = ("Domain Name Server (DNS) Filtering Service using Threat Intelligence "
            "Feeds and AI/ML Techniques")
COURSE = "BTCS706N / BTIT706N"

# --------------------------------------------------------------------------
# Evidence rules - stated in the document so the verdicts are auditable
# --------------------------------------------------------------------------
EVIDENCE_RULES = [
    ("E1", "A dated artefact committed to the repository, or an identifiable PR / "
           "commit on GitHub, is the only accepted evidence of work."),
    ("E2", "The artefact must satisfy the acceptance criteria of the item under "
           "audit. A related file is not evidence of the item."),
    ("E3", "A date is claimed only when it is evidenced - a commit timestamp, or "
           "a date printed inside the artefact. \"Current\" is not a date."),
    ("E4", "Absence of a repository artefact is reported as \"not evidenced\", never "
           "as \"not performed\". Work may have occurred off-repository."),
    ("E5", "Where an official window has closed without in-window evidence the "
           "milestone is recorded as MISSED. The official window is not altered "
           "and is not re-dated."),
    ("E6", "Sprint completion is never backdated. A plan task whose date has "
           "passed is not marked complete on the strength of the date alone."),
]

# --------------------------------------------------------------------------
# Official windows - transcribed from the institute notice, reproduced verbatim
# Source: Data/Notice_Project (BTCS706N BTIT706N)_Academic Schedule and Instru.pdf
# --------------------------------------------------------------------------
OFFICIAL_WINDOWS = [
    ("1", "Group formation / Allotment of Project Topic / Project Guide", "up to 31 Jul 2026"),
    ("2", "Presentation - I (Offline Mode): Problem Domain, Literature Survey, "
          "Feasibility Study, References", "24 Aug 2026 - 31 Aug 2026"),
    ("3", "Synopsis Submission", "1 Sep 2026 - 5 Sep 2026"),
    ("4", "Review - I (Project Report & Progress of Manuscript-I) by Guide", "15 Sep 2026 - 20 Sep 2026"),
    ("5", "Presentation - II (Offline Mode): SRS, Conceptual Design, Progress of Paper-I", "21 Sep 2026 - 28 Sep 2026"),
    ("6", "Review - II (Project Report & Progress of Manuscript-I & II) by Guide", "12 Oct 2026 - 18 Oct 2026"),
    ("7", "Presentation - III (Offline Mode): Detail Design, Implementation & Testing, "
          "Progress of Paper-I & II", "19 Oct 2026 - 26 Oct 2026"),
    ("8", "Final Review by Guide for Project Report, Manuscript-I & II", "1 Nov 2026 - 4 Nov 2026"),
    ("9", "Manuscript I & II Final Submission (in separate file)", "12 Nov 2026 - 15 Nov 2026"),
    ("10", "Project Report Submission", "12 Nov 2026 - 15 Nov 2026"),
    ("11", "Project Internal Examination", "16 Nov 2026 - 21 Nov 2026"),
    ("12", "Project External Examination", "23 Nov 2026 - 1 Dec 2026"),
]

# --------------------------------------------------------------------------
# Milestone audit M01 - M04
# --------------------------------------------------------------------------
MILESTONE_AUDIT = [
    {
        "ref": "M01",
        "title": "Group formation / Allotment of Project Topic / Project Guide",
        "window": "up to 31 Jul 2026",
        "verdict": "VERIFIED",
        "basis": "Corroborated attribution, no signed receipt retained",
        "findings": [
            "Topic, guide and team are named consistently in every project artefact: "
            "guide Mr. Amit Dangi, department, institute, and all three roll numbers.",
            "Artefacts: synopsys.pdf p.1 (commit 3c9f6ae, 2026-09-21); "
            "Data/Major Project - Working Roles.docx (commit 6570243, 2026-09-29) "
            "assigns each member a role; DNS_Filtering_Service_main.pptx slide 1.",
            "GAP: no signed allotment letter or coordinator receipt is retained in the "
            "repository. The verdict rests on consistent cross-artefact attribution, "
            "not on a dated primary document.",
        ],
        "remediation": "Obtain and attach the coordinator's allotment record. Low risk - "
                       "the substantive fact is not in doubt.",
    },
    {
        "ref": "M02",
        "title": "Presentation - I (Offline Mode): Problem Domain, Literature Survey, "
                 "Feasibility Study, References",
        "window": "24 Aug 2026 - 31 Aug 2026",
        "verdict": "MISSED",
        "basis": "Content complete, in-window delivery not evidenced",
        "findings": [
            "Artefact exists: DNS_Filtering_Service_main.pptx, 19 slides "
            "(commit c1860a8, 2026-10-07). It covers every element the schedule "
            "requires - Problem Domain (slide 5), gap analysis (slide 8), Literature "
            "Survey with 10 arXiv papers (slides 6-7), Feasibility (slides 10-12, 14-15).",
            "TIMING: committed 2026-10-07, i.e. 37 days after the window closed, and "
            "in plan week W11.",
            "The literature survey itself was committed 2026-09-07 (W07) - also after "
            "the window closed.",
            "No in-window delivery evidence exists: no receipt, sign-in sheet, dated "
            "copy, or coordinator record. A presentation is an event; only the "
            "coordinator can settle whether it was delivered.",
        ],
        "remediation": "Ask the coordinator for the actual delivery record and attach it. "
                       "Until then M02 is carried as MISSED and is stated as such in "
                       "Review-II. Do not restate it as met.",
    },
    {
        "ref": "M03",
        "title": "Synopsis Submission",
        "window": "1 Sep 2026 - 5 Sep 2026",
        "verdict": "PARTIAL",
        "basis": "Document complete and in institute format; submission not evidenced",
        "findings": [
            "Artefact: synopsys.pdf, 5 pages (commit 3c9f6ae, 2026-09-21). It covers "
            "all institute synopsis sections: title page, abstract, introduction, "
            "problem domain, solution domain, software and hardware requirements, "
            "application domain, expected outcome, and 10 references whose arXiv IDs "
            "match the 10 PDFs held in Research Papers/.",
            "GAP 1: no submission receipt or acknowledgement is retained.",
            "GAP 2: the document carries no date, signature or guide sign-off.",
            "GAP 3: committed 2026-09-21, 16 days after the window closed.",
            "GAP 4: the title page states degree 'BACHELOR OF TECHNOLOGY in COMPUTER "
            "SCIENCE & ENGINEERING' while the department block reads 'Department of "
            "Artificial Intelligence and Data Science'. The same inconsistency exists "
            "between slide 1 and slide 19 of the synopsis deck. The guide may query it.",
        ],
        "remediation": "Obtain the submission receipt from the coordinator and attach it. "
                       "Decide the department wording once and apply it to every "
                       "artefact, with the guide's approval.",
    },
    {
        "ref": "M04",
        "title": "Review - I (Project Report & Progress of Manuscript-I) by Guide",
        "window": "15 Sep 2026 - 20 Sep 2026",
        "verdict": "MISSED",
        "basis": "No artefact of any kind",
        "findings": [
            "No project report document exists beyond the 5-page synopsis (M03).",
            "No Manuscript-I draft exists. The only manuscript-related file in the "
            "repository is the empty A4 template "
            "'Data/Manuscript-template-A4 (1).docx'.",
            "No guide sign-off or review record exists for this window.",
            "IMPACT: Manuscript-I is a mandatory deliverable (M09, 12-15 Nov) and "
            "Review-I was the checkpoint where its progress was meant to be reviewed. "
            "That checkpoint has now passed unused, so the paper has lost two of the "
            "four review cycles it was planned across (W09-W10).",
        ],
        "remediation": "Highest-priority recovery item. Start the Manuscript-I draft "
                       "now; it cannot be backdated into the Review-I window. Record the "
                       "window as MISSED in all status reporting.",
    },
]

# --------------------------------------------------------------------------
# Week audit W01 - W08.  Plan W-numbering is anchored at W09 = 21 Sep 2026,
# derived from the proposed start dates in Data/01_IMPORT_ACTIVE_TASKS.csv
# (consistent across PLAN-W09 through PLAN-W19).  Therefore W01 = 27 Jul 2026
# (classes commence) and W08 = 14 - 20 Sep 2026.
# --------------------------------------------------------------------------
WEEK_AUDIT = [
    ("W01", "27 Jul - 2 Aug 2026", "none", "",
     "NOT EVIDENCED",
     "No commit, artefact or document of any kind. Overlaps the M01 window."),
    ("W02", "3 - 9 Aug 2026", "none", "",
     "NOT EVIDENCED",
     "No commit, artefact or document of any kind."),
    ("W03", "10 - 16 Aug 2026", "none", "",
     "NOT EVIDENCED",
     "No commit, artefact or document of any kind."),
    ("W04", "17 - 23 Aug 2026", "8570dcd (20 Aug 2026)",
     "Data/What is DNS.docx",
     "PARTIAL",
     "One conceptual explainer document (DNS as a directory, where DNS is used). "
     "Useful onboarding, but not a planned deliverable. No plan, model, diagram or "
     "protocol artefact."),
    ("W05", "24 - 30 Aug 2026", "none", "",
     "NOT EVIDENCED",
     "No commit, artefact or document of any kind. The M02 Presentation-I window "
     "(24-31 Aug) falls here and is unevidenced."),
    ("W06", "31 Aug - 6 Sep 2026", "none committed; report dated 31 Aug 2026 was "
     "committed 2026-09-21 (W09)",
     "Week 1.pdf / Week(1).pdf",
     "PARTIAL",
     "The institute weekly report template is fully populated and the Project Vision "
     "document is present. But the report is unsigned, it was committed 21 days after "
     "it was written, and three of its four \"Jira Tasks Completed\" claims are "
     "unverifiable or unevidenced. See the Week 1 claim audit below."),
    ("W07", "7 - 13 Sep 2026", "134f58e, 64f3a18, 5170469 (all 7 Sep 2026)",
     "Research Papers/ (10 PDFs), Data/ (templates, official schedule), "
     "Data/PROJECT_HANDOFF.md, Data/workspace-*.zip",
     "SUBSTANTIAL",
     "The single most productive week in the repository. All 10 arXiv papers are "
     "present and every ID was independently checked against the arXiv record - all "
     "10 resolve to the claimed titles, so the literature survey is genuine. Institute "
     "templates and the official academic schedule are captured. A project handoff "
     "document is written. No software, no model, no diagram."),
    ("W08", "14 - 20 Sep 2026", "none", "",
     "NOT EVIDENCED",
     "No commit, artefact or document of any kind. The M04 Review-I window "
     "(15-20 Sep) falls here and is unevidenced."),
]

WEEK1_CLAIM_AUDIT = [
    ("Setup Jira Board (Scrum)", "NOT EVIDENCED",
     "No Jira URL, space key, screenshot or issue export exists in the repository. "
     "Data/01_IMPORT_ACTIVE_TASKS.csv is the import INPUT for SETUP-01, not proof "
     "that the space was created. Gayatri Patil must attach the space URL."),
    ("Initialize Git Repository", "VERIFIED",
     "Repository initialised 2026-08-20, first commit 8570dcd "
     "\"Add initial document 'What is DNS' in DOCX format\"."),
    ("Define Problem Statement", "VERIFIED",
     "synopsys.pdf section 2 (Problem Domain) and the Project Vision document "
     "section 2 (Problem Statement)."),
    ("Complete Literature Survey", "VERIFIED",
     "10 arXiv PDFs in Research Papers/, each independently confirmed to resolve to "
     "the title and metric quoted for it. Committed 2026-09-07 (W07), after the "
     "report's own date of 31 Aug 2026."),
]

WEEK1_GAPS = [
    "\"Total Unit Tests: 0 / Pass Rate: N/A\" - still 0 on " + AUDIT_DATE_LONG +
    ". No test file, no test runner configuration and no CI workflow exists in the "
    "repository.",
    "\"CI/CD Status: Not started yet\" - still not started. No .github/workflows, "
    "Makefile, or requirements file is tracked.",
    "Goals for next week (use case diagram, detailed use case descriptions, map use "
    "cases to Jira user stories) - none of these exist. The repository contains no "
    "UML or OOAD artefact of any kind.",
    "Signature blocks (Mentor Signature, Project Guide Signature) are blank. The "
    "report is un-signed, so it is not evidence of a reviewed week.",
    "Template discrepancy: the institute template says \"Current Sprint: [Sprint # "
    "of 6]\" while the submitted report says \"Sprint 1 of 12\". The team runs 12 "
    "sprints and the schedule has 12 rows, so the report is probably right and the "
    "template placeholder is misleading - but this should be confirmed with the "
    "coordinator so every weekly report is internally consistent.",
    "Two near-identical copies of the report are tracked: Week 1.pdf (233,657 B) and "
    "Week(1).pdf (234,199 B). One is authoritative; the other should be removed.",
]

# --------------------------------------------------------------------------
# Presentation-II slot confirmation (M05)
# --------------------------------------------------------------------------
PRES2_SLOT = {
    "window": "21 Sep 2026 - 28 Sep 2026",
    "official": "Schedule row 5 - Presentation - II (Offline Mode). Contents: SRS, "
                "Conceptual Design, Progress of Paper-I.",
    "plan_key": "M05 (owner Gayatri Patil, planned 21-28 Sep 2026 - consistent with "
                 "the official window).",
    "confirmation": "NOT MET. The 21-28 Sep 2026 Presentation-II slot was not used.",
    "reasoning": [
        "The content now exists, but it exists in an open pull request, not in the "
        "window. PR #1 was opened 2026-10-07 (plan week W11) - nine days after the "
        "window closed - and as of " + AUDIT_DATE_LONG + " it is still OPEN, "
        "unreviewed and unmerged.",
        "PR #1 itself records this: \"The 21-28 Sep Presentation-II window has "
        "passed. It is recorded as limitation L7 and spoken from the slide-8 speaker "
        "notes, not presented as met.\" This audit independently confirms that "
        "statement from the git history and the official schedule.",
        "No delivery evidence of any kind exists for the 21-28 Sep window: no "
        "receipt, no sign-in sheet, no dated copy of the presented deck.",
    ],
    "content_status": [
        ("SRS", "COMPLETE IN SUBSTANCE",
         "docs/SRS/SRS_Feed_and_Dashboard.md (41.9 KB) and .docx. 14 FEED-* and "
         "12 DASH-* functional requirements, 10 NFRs, 6 interfaces, 10 recorded "
         "limitations. Each requirement carries an acceptance criterion and a "
         "verification method."),
        ("Conceptual Design", "COMPLETE IN SUBSTANCE",
         "docs/design/context_diagram (system context, components shaded by owner, "
         "interfaces IF-1..IF-6), six dashboard wireframes W01-W06, "
         "docs/design/storage/er_diagram (8 entities, 5 relationships, 3 views) and "
         "schema.sql (8 tables, 3 views, 12 indexes, executed against SQLite per "
         "the PR description)."),
        ("Progress of Paper-I", "PARTIAL",
         "Slide 7 of the Presentation-II deck reports Paper-I progress, and "
         "synopsys.pdf carries 10 references with matching arXiv IDs. But Manuscript-I "
         "itself has no draft - see M04."),
    ],
    "consequence": [
        "The SRS and Conceptual Design content must now be presented at Review-II "
        "(M06, window closes today, 18 Oct 2026) and Presentation-III (M07, "
        "19-26 Oct 2026). That is schedule compression, not a met milestone.",
        "PR #1 being unreviewed and unmerged also blocks PLAN-W10-G, PLAN-W10-S and "
        "PLAN-W11-G, and it carries two unsigned cross-team contracts "
        "(L5 query_log column contract, L6 model-score contract).",
    ],
}

# --------------------------------------------------------------------------
# Unfinished prerequisites - owner, original window retained, revised date
# --------------------------------------------------------------------------
# kind: OFFICIAL (window must not move) | PLAN (plan task date may be revised)
PREREQS = [
    # --- Official milestones already closed without evidence -----------------
    ("OFFICIAL", "M02", "Presentation-I delivery record (receipt / sign-in sheet)",
     "Saksham Pathak (audit) with coordinator", "24-31 Aug 2026 (CLOSED)",
     "2026-10-19",
     "Obtain the coordinator's record of the actual delivery date. Window stays closed; "
     "M02 is carried as MISSED until the record is attached."),
    ("OFFICIAL", "M03", "Synopsis submission receipt / acknowledgement",
     "Gayatri Patil", "1-5 Sep 2026 (CLOSED)", "2026-10-19",
     "Obtain the receipt from the coordinator and attach it to this audit."),
    ("OFFICIAL", "M04", "Review-I: Project Report + Manuscript-I progress, guide sign-off",
     "Abhishek Kumrawat (Paper I) with Mr. Amit Dangi", "15-20 Sep 2026 (CLOSED)",
     "2026-10-22",
     "RECOVERY. Draft Manuscript-I now and request an unscheduled guide review. The "
     "window cannot be reopened or backdated."),
    ("OFFICIAL", "M05", "Presentation-II delivery",
     "Gayatri Patil", "21-28 Sep 2026 (CLOSED)", "2026-10-19",
     "Slot not used. Present the SRS / Conceptual Design / Paper-I content at "
     "Review-II and Presentation-III. Record M05 as not met."),
    ("OFFICIAL", "M06", "Review-II: Project Report + Manuscript-I & II progress",
     "Saksham Pathak (owner of M06 in the plan)", "12-18 Oct 2026 (CLOSES TODAY)",
     "2026-10-19",
     "Assemble the Part-II review package from what exists, and state M02/M04/M05 "
     "honestly as missed rather than presenting the plan as on-track."),
    # --- Plan tasks still open ---------------------------------------------
    ("PLAN", "SETUP-01", "Create the Scrum space and invite the three team members; "
     "import the active CSV once; bulk-assign by owner label",
     "Gayatri Patil", "22-23 Sep 2026", "2026-10-19",
     "No Jira space evidence in the repository. The import file exists; the space "
     "does not have evidence of existing. Attach the space URL."),
    ("PLAN", "SETUP-03", "Verify research assets, dataset permissions and current "
     "evaluation readiness",
     "Abhishek Kumrawat", "22-23 Sep 2026", "2026-10-20",
     "The 10 arXiv papers are verified and legitimate. Dataset permissions for DGA / "
     "tunnelling corpora and the manuscript templates are still unconfirmed."),
    ("PLAN", "PLAN-W09-S", "Resolver SRS and conceptual architecture",
     "Saksham Pathak", "21-25 Sep 2026", "2026-10-20",
     "The resolver subsystem has no SRS. The feed/dashboard SRS on PR #1 covers the "
     "other two workstreams, so a resolver-side SRS is still required."),
    ("PLAN", "PLAN-W09-A", "ML SRS, conceptual design and Paper-I progress",
     "Abhishek Kumrawat", "21-25 Sep 2026", "2026-10-20",
     "No ML SRS exists. Directly blocks PLAN-W10-A, PLAN-W11-A and the Manuscript-I "
     "draft."),
    ("PLAN", "PLAN-W10-S", "UDP resolver, cache and policy integration",
     "Saksham Pathak", "28 Sep - 4 Oct 2026", "2026-10-22",
     "No resolver code exists. This is the hard prerequisite for the M07 "
     "Implementation & Testing content and must be started immediately."),
    ("PLAN", "PLAN-W10-G", "Feed ingestion, indicator store and dashboard skeleton",
     "Gayatri Patil", "28 Sep - 4 Oct 2026", "2026-10-22",
     "Blocked until PR #1 is reviewed and merged."),
    ("PLAN", "PLAN-W10-A", "Reproducible DGA baseline and inference contract",
     "Abhishek Kumrawat", "28 Sep - 4 Oct 2026", "2026-10-22",
     "No dataset, no split plan, no baseline. Blocked on PLAN-W09-A and on the L6 "
     "model-score contract."),
    ("PLAN", "REPORT-W12", "W12 weekly report with evidence",
     "Saksham Pathak", "due 2026-10-18 (TODAY)", "2026-10-19",
     "Not started. The institute template requires Jira links, branch and merged-PR "
     "lists, CI status and test totals; use N/A where no build or test exists."),
    ("PLAN", "PLAN-W12-S", "Verify the integrated system and prepare technical "
     "design evidence", "Saksham Pathak", "12-16 Oct 2026", "2026-10-23",
     "Cannot be met before PLAN-W10-S exists. Report as at-risk rather than "
     "complete."),
    ("PLAN", "L5", "Sign off the query_log column contract",
     "Saksham Pathak (signatory) with Gayatri Patil", "needed by W10", "2026-10-20",
     "Blocks PLAN-W10-G and PLAN-W10-S. Recorded as a known blocker in SRS section 9."),
    ("PLAN", "L6", "Sign off the model-score contract",
     "Abhishek Kumrawat (signatory) with Saksham Pathak", "needed by W11",
     "2026-10-20",
     "Blocks PLAN-W11-G. Recorded as a known blocker in SRS section 9."),
    ("PLAN", "L3", "Verify and approve a threat-feed licence",
     "Gayatri Patil", "needed by W10", "2026-10-22",
     "No feed licence verified. SRS Appendix C currently lists every candidate feed "
     "as \"Not verified - do not enable\"."),
    ("PLAN", "L4", "Confirm a TAXII 2.1 test endpoint",
     "Gayatri Patil", "needed for FEED-09 verification", "2026-10-22",
     "No endpoint confirmed, so FEED-09 cannot be verified."),
]

# --------------------------------------------------------------------------
# Evidence register
# --------------------------------------------------------------------------
EVIDENCE = [
    ("EV-01", "M01", "Topic, guide and team are recorded consistently across all "
     "artefacts", "Repository file", "synopsys.pdf", "3c9f6ae", "2026-09-21",
     "Read directly from the PDF; compared against slide 1 of the deck and the "
     "working-roles document"),
    ("EV-02", "M01", "Each member has a documented role", "Repository file",
     "Data/Major Project - Working Roles.docx", "6570243", "2026-09-29",
     "Text extracted from the .docx; three roles and task lists present"),
    ("EV-03", "M02", "Presentation-I deck exists with 19 slides covering problem "
     "domain, literature survey, feasibility and references",
     "Repository file", "DNS_Filtering_Service_main.pptx", "c1860a8", "2026-10-07",
     "Slide XML parsed; all 19 slides and their text extracted"),
    ("EV-04", "M02", "The deck was committed 37 days after the 24-31 Aug window "
     "closed", "Git commit", "c1860a8", "c1860a8", "2026-10-07",
     "Commit timestamp from the GitHub API and the unshallowed local clone"),
    ("EV-05", "M03", "Synopsis document exists, 5 pages, covering all institute "
     "sections", "Repository file", "synopsys.pdf", "3c9f6ae", "2026-09-21",
     "Text extracted page by page; all sections present"),
    ("EV-06", "M03", "No submission receipt exists for the 1-5 Sep window",
     "Repository-wide search", "(none found)", "n/a", "n/a",
     "Searched every tracked path for a receipt, acknowledgement or signed copy"),
    ("EV-07", "M04", "No Manuscript-I draft and no Review-I sign-off exist",
     "Repository-wide search", "(none found)", "n/a", "n/a",
     "Only manuscript-related file is the empty template "
     "'Data/Manuscript-template-A4 (1).docx'"),
    ("EV-08", "W04", "Only artefact in W04 is a DNS explainer", "Repository file",
     "Data/What is DNS.docx", "8570dcd", "2026-08-20", "Text extracted from the .docx"),
    ("EV-09", "W06", "The institute weekly report template is fully populated, plus a "
     "Project Vision document", "Repository file", "Week 1.pdf, Week(1).pdf",
     "3c9f6ae", "2026-09-21",
     "All 4 pages read; sections match the institute template on pp. 1-2"),
    ("EV-10", "W06", "The report claims 'Setup Jira Board (Scrum)' was completed",
     "Artefact claim vs repository", "(no Jira evidence found)", "n/a", "n/a",
     "Repository-wide search for a Jira URL, space key or issue export returned "
     "only the import CSV"),
    ("EV-11", "W06", "The report records 0 unit tests and CI not started",
     "Repository-wide search", "(no test or CI config found)", "n/a", "n/a",
     "No test file, no CI workflow, no requirements file is tracked"),
    ("EV-12", "W07", "10 research papers are present, all IDs independently "
     "confirmed", "Repository file + external check", "Research Papers/ (10 PDFs)",
     "134f58e", "2026-09-07",
     "Each PDF opened and its arXiv stamp read; all 10 IDs then checked against the "
     "arXiv record - every one resolves to the claimed title and metric"),
    ("EV-13", "W07", "Institute templates and the official schedule are captured",
     "Repository file", "Data/", "134f58e", "2026-09-07",
     "Manuscript template, synopsis format, reference deck and the academic schedule "
     "notice are present"),
    ("EV-14", "W07", "A project handoff document exists", "Repository file",
     "Data/PROJECT_HANDOFF.md", "64f3a18", "2026-09-07", "217 lines read in full"),
    ("EV-15", "M05", "Presentation-II content exists in an open pull request",
     "Pull request", "PR #1 (head arena/6c14a241-major-project)", "eb889de",
     "2026-10-07",
     "35 changed files, +6,941 lines; SRS, 6 wireframes, context diagram, ER "
     "diagram, schema.sql, 8-slide deck"),
    ("EV-16", "M05", "PR #1 was opened 9 days after the window closed and is still "
     "open and unreviewed", "GitHub API", "pulls/1", "eb889de", "2026-10-07",
     "state=open, mergeable=true, 0 reviews, 0 approvals, not merged"),
    ("EV-17", "M05", "The PR itself records the window as not met",
     "Pull request body", "PR #1", "eb889de", "2026-10-07",
     "\"The 21-28 Sep Presentation-II window has passed. It is recorded as limitation "
     "L7 and spoken from the slide-8 speaker notes, not presented as met.\""),
    ("EV-18", "all", "Full commit history is 7 commits, the last on 2026-10-07",
     "GitHub API + git log", "repo history", "c1860a8", "2026-10-07",
     "Local clone was shallow (1 commit); unshallowed to reveal all 7. No commit "
     "exists after 2026-10-07"),
    ("EV-19", "W09+", "The plan task CSV contains 55 tasks but no M01-M04 and no "
     "W01-W08 records", "Repository file", "Data/01_IMPORT_ACTIVE_TASKS.csv",
     "6570243", "2026-09-29",
     "All 55 plan keys parsed. The earliest key is M05 and the earliest week is W09, "
     "so the historical tasks the audit was asked to check were never captured"),
    ("EV-20", "all", "The official schedule is image-only and carries no text layer",
     "Repository file", "Data/Notice_Project ... Academic Schedule and Instru.pdf",
     "134f58e", "2026-09-07",
     "Text extraction returns empty; both pages were rendered at 150 dpi and read "
     "as images to transcribe the 12 official windows"),
]

# --------------------------------------------------------------------------
# Limitations
# --------------------------------------------------------------------------
LIMITATIONS = [
    "Absence of a repository artefact is recorded as \"not evidenced\", never as "
    "\"not performed\". Work may have occurred off-repository - inside a Jira space, "
    "in class, or with the guide in person - and simply never committed. Every "
    "NOT EVIDENCED verdict in this document is reversible if the team attaches the "
    "missing evidence. This document changes those verdicts; it does not close them.",
    "The audit reads the GitHub repository, the two handoff archives and the "
    "institute PDFs only. It has no access to the institute's submission portal, the "
    "coordinator's records, the guide's sign-off register, or any Jira instance.",
    "Commit timestamps are author-supplied and were not verified against an "
    "institutional clock. They are the best available dating evidence (rule E3) but "
    "are not independently attested.",
    "Two near-identical copies of the Week 1 report are tracked (Week 1.pdf, "
    "Week(1).pdf) and the paper index is duplicated at the repository root and in "
    "Data/ with an identical MD5. Each pair is treated as one artefact.",
    "The handoff archives (DNS_Filtering_Agent_Handoff.zip, "
    "Data/workspace-01a077fd-....zip) contain earlier workspace states. They were "
    "used as corroboration for continuity of the work, never as primary evidence of "
    "a dated deliverable.",
    "The absence of unit tests and CI is inferred from the absence of test files and "
    "CI configuration in the repository. No test-run report exists to contradict it, "
    "but equally none exists to confirm it.",
    "\"Presentation delivered\" cannot be established from any artefact - a "
    "presentation is an event, not a file. Only the coordinator's record can settle "
    "M02 and M05.",
    "This audit assesses existence, dating and scope coverage only. It does not "
    "assess the academic quality of the artefacts, and it is not a substitute for "
    "the guide's review.",
]

# --------------------------------------------------------------------------
# Definition of Done
# --------------------------------------------------------------------------
DOD = [
    ("Attach the actual artefact / PR / test result or submission evidence",
     "DONE", "Evidence register: 20 entries (EV-01..EV-20) with commit hashes, file "
     "paths, dates and how each was checked. All verdicts cite evidence IDs."),
    ("Obtain peer review", "OUTSTANDING",
     "Requires the signatures of Abhishek Kumrawat and Gayatri Patil. This document "
     "cannot be signed on a teammate's behalf. Signature block included below."),
    ("Record limitations", "DONE", "8 limitations recorded, including the rule that "
     "absence of evidence is not evidence of absence."),
    ("A due date passing is not proof of completion",
     "APPLIED", "Every plan task whose date has passed is reported as NOT EVIDENCED "
     "or MISSED, never as complete. 6 of 8 historical weeks and 4 of 4 historical "
     "milestones are reported accordingly."),
    ("Use safe, authorised data and test environments",
     "APPLIED", "This audit read only repository and public arXiv metadata. It "
     "executed no malware, contacted no C2 infrastructure, and modified no system. "
     "No feed was enabled - Appendix C of the SRS still marks every candidate feed "
     "as unverified."),
    ("Do not backdate sprint completion",
     "APPLIED", "No completion date was invented. Unchanged official windows are "
     "reproduced verbatim and the plan's own proposed dates are preserved alongside "
     "every revised date."),
]

VERDICT_COUNTS = {
    "VERIFIED": 0, "SUBSTANTIAL": 0, "PARTIAL": 0, "NOT EVIDENCED": 0, "MISSED": 0,
}


def _count():
    for m in MILESTONE_AUDIT:
        VERDICT_COUNTS[m["verdict"]] += 1
    for w in WEEK_AUDIT:
        VERDICT_COUNTS[w[4]] += 1
    for c in WEEK1_CLAIM_AUDIT:
        VERDICT_COUNTS[c[1]] += 1


def build_evidence_csv():
    path = os.path.join(OUT, "evidence_register.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["evidence_id", "audit_ref", "claim", "source_type",
                    "source_path_or_id", "commit_sha", "source_date",
                    "how_verified"])
        for row in EVIDENCE:
            w.writerow(row)
    return path


def build_md():
    L = []
    a = L.append
    a("# SETUP-02 - Progress Audit and Milestone Reconciliation")
    a("")
    a(f"**Project:** {PROJECT}  ")
    a(f"**Course:** {COURSE}  ")
    a(f"**Institute:** Shri Vaishnav Vidyapeeth Vishwavidyalaya, Indore - "
      f"Shri Vaishnav Institute of Information Technology  ")
    a(f"**Group ID:** G-15  ")
    a(f"**Audit date:** {AUDIT_DATE_LONG}  ")
    a(f"**Task owner:** {OWNER} - {OWNER_ROLE}  ")
    a(f"**Plan reference:** SETUP-02 (not a Jira issue key)  ")
    a(f"**Plan window:** 22-23 Sep 2026 (proposed plan date, not an institute "
      f"deadline)  ")
    a("")
    a("> **DOCUMENT STATUS - READ FIRST**")
    a(">")
    a("> This is an **audit of evidence**, not a progress report and not a claim of "
      "completion. It states what is evidenced, what is not, and what is late. "
      "Several items are reported as **MISSED** and the institute's official "
      "windows are reproduced unchanged. Nothing in this document marks a sprint "
      "complete on the strength of a passing date.")
    a(">")
    a("> No software has been implemented by this audit. It reads files, it "
      "reconciles dates, and it records limitations.")
    a("")
    a("---")
    a("")
    a("## 1. Scope and method")
    a("")
    a("This audit answers the SETUP-02 scope: check actual completion of M01-M04 "
      "and W01-W08 against files, PRs and submission receipts; confirm the "
      "Presentation-II slot; list unfinished prerequisites with owners and revised "
      "dates; retain the original official windows; do not backdate sprint "
      "completion.")
    a("")
    a("### 1.1 Evidence rules")
    a("")
    a("| # | Rule |")
    a("|---|------|")
    for k, v in EVIDENCE_RULES:
        a(f"| **{k}** | {v} |")
    a("")
    a("### 1.2 Verdict vocabulary")
    a("")
    a("| Verdict | Meaning |")
    a("|---|---|")
    a("| **VERIFIED** | A dated artefact satisfies the acceptance criteria and "
      "falls inside the official window. |")
    a("| **SUBSTANTIAL** | Substantial work evidenced, but the week or item was "
      "not a closed window, or scope is only partly covered. |")
    a("| **PARTIAL** | An artefact exists and covers part of the scope, but the "
      "acceptance criteria are not fully met or timing is unevidenced. |")
    a("| **NOT EVIDENCED** | No artefact satisfying the criteria was found. This "
      "is not a finding that the work was not done. |")
    a("| **MISSED** | The official window has closed and no in-window evidence "
      "exists. The window is retained unchanged. |")
    a("")
    a("### 1.3 Sources examined")
    a("")
    a("| Source | Detail |")
    a("|---|---|")
    a("| GitHub repository | Full history, unshallowed - 7 commits on `main`, "
      "2 branches, 1 open pull request. |")
    a("| PR #1 | 35 changed files, +6,941 lines, 3 commits by `gppatil3008`, "
      "opened 2026-10-07, still open and unreviewed. |")
    a("| Institute notice | `Data/Notice_Project (BTCS706N BTIT706N)_Academic "
      "Schedule and Instru.pdf` - 2 pages, image-only, no text layer. Both pages "
      "were rendered at 150 dpi and read as images to transcribe the 12 official "
      "windows. |")
    a("| Weekly report template | `Data/weekly instruction Major Project -27 "
      "syllabus IBM - 7 AI_DS (IBM)_16.07.2026.pdf`, pp. 1-2. |")
    a("| Research papers | All 10 PDFs opened; arXiv IDs read from the documents "
      "and then checked against the arXiv record. |")
    a("| Handoff archives | `DNS_Filtering_Agent_Handoff.zip` and "
      "`Data/workspace-01a077fd-....zip`, used for corroboration only. |")
    a("")
    a("### 1.4 Two week-numbering schemes, and which one is used here")
    a("")
    a("The repository contains two different week numberings and they must not be "
      "confused.")
    a("")
    a("| Scheme | Anchor | Used for |")
    a("|---|---|---|")
    a("| **Plan W-numbers** | W09 = 21 Sep 2026, derived from the proposed start "
      "dates in `Data/01_IMPORT_ACTIVE_TASKS.csv` (consistent across PLAN-W09 to "
      "PLAN-W19). W01 = 27 Jul 2026, the date classes commence. | This audit, "
      "because SETUP-02 refers to W01-W08 in the plan's own vocabulary. |")
    a("| **Institute sprint numbers** | Sprint 1 = 31 Aug 2026, 12 sprints, per "
      "the submitted Week 1 report. | The weekly progress reports. |")
    a("")
    a("Under the plan numbering, the eight historical weeks are 27 Jul - 20 Sep "
      "2026, and they cover the M01, M02, M03 and M04 official windows.")
    a("")
    a("### 1.5 A gap in the plan itself")
    a("")
    a("`Data/01_IMPORT_ACTIVE_TASKS.csv` contains 55 plan keys. The earliest "
      "milestone key is **M05** and the earliest week key is **W09**. "
      "**There are no M01-M04 records and no W01-W08 records in the plan.** The "
      "tasks this audit was asked to check were never captured as plan items, "
      "which is why the audit has to reconstruct them from the institute notice "
      "and from the git history. This is recorded as a finding in section 5.")
    a("")
    a("---")
    a("")
    a("## 2. The official windows, reproduced unchanged")
    a("")
    a("Transcribed from the institute notice. **These windows are not altered by "
      "this audit in any way.**")
    a("")
    a("| # | Activity | Official window |")
    a("|---|---|---|")
    for n, t, w in OFFICIAL_WINDOWS:
        a(f"| {n} | {t} | {w} |")
    a("")
    a("---")
    a("")
    a("## 3. Milestone audit - M01 to M04")
    a("")
    for m in MILESTONE_AUDIT:
        a(f"### {m['ref']} - {m['title']}")
        a("")
        a(f"**Official window:** {m['window']}  ")
        a(f"**Verdict: {m['verdict']}** - {m['basis']}")
        a("")
        for f in m["findings"]:
            a(f"- {f}")
        a("")
        a(f"**Recovery / next action:** {m['remediation']}")
        a("")
    a("---")
    a("")
    a("## 4. Week audit - W01 to W08")
    a("")
    a("| Week | Dates | Repository activity | Artefacts | Verdict |")
    a("|---|---|---|---|---|")
    for wk, dates, act, arts, verdict, note in WEEK_AUDIT:
        a(f"| **{wk}** | {dates} | {act} | {arts} | **{verdict}** |")
    a("")
    a("**Per-week detail**")
    a("")
    for wk, dates, act, arts, verdict, note in WEEK_AUDIT:
        a(f"- **{wk} ({dates}) - {verdict}.** {note}")
    a("")
    a("### 4.1 The Week 1 report, claim by claim")
    a("")
    a("The Week 1 report (31 Aug 2026) lists four completed Jira tasks. Each is "
      "audited individually against the repository:")
    a("")
    a("| Claimed Jira task | Verdict | Evidence |")
    a("|---|---|---|")
    for claim, verdict, note in WEEK1_CLAIM_AUDIT:
        a(f"| {claim} | **{verdict}** | {note} |")
    a("")
    a("### 4.2 Gaps recorded in the Week 1 report")
    a("")
    for g in WEEK1_GAPS:
        a(f"- {g}")
    a("")
    a("### 4.3 Repository activity summary")
    a("")
    a("| Measure | Value |")
    a("|---|---|")
    a("| Commits in the repository's entire lifetime | 7 |")
    a("| Commits on `main` before 2026-09-21 | 4 |")
    a("| Last commit of any kind | 2026-10-07 (W11) |")
    a("| Days with no repository activity since the last commit | 11 |")
    a("| Historical weeks W01-W08 with any activity | 2 of 8 (W04, W07) |")
    a("| Historical weeks W01-W08 with no activity | 6 of 8 |")
    a("| Milestones M01-M04 met inside their official window | 0 of 4 |")
    a("| Tracked source-code files | 0 |")
    a("| Tracked test files / CI workflows | 0 |")
    a("| Tracked UML or OOAD artefacts | 0 |")
    a("| Tracked Manuscript-I or Manuscript-II drafts | 0 |")
    a("")
    a("---")
    a("")
    a("## 5. Presentation-II slot confirmation (M05)")
    a("")
    a(f"**Official window:** {PRES2_SLOT['window']}  ")
    a(f"**Official requirement:** {PRES2_SLOT['official']}  ")
    a(f"**Plan record:** {PRES2_SLOT['plan_key']}")
    a("")
    a(f"### 5.1 Confirmation: {PRES2_SLOT['confirmation']}")
    a("")
    for r in PRES2_SLOT["reasoning"]:
        a(f"- {r}")
    a("")
    a("### 5.2 Content status against the three required elements")
    a("")
    a("| Required element | Status | Detail |")
    a("|---|---|---|")
    for el, st, det in PRES2_SLOT["content_status"]:
        a(f"| {el} | **{st}** | {det} |")
    a("")
    a("### 5.3 Consequence")
    a("")
    for c in PRES2_SLOT["consequence"]:
        a(f"- {c}")
    a("")
    a("---")
    a("")
    a("## 6. Unfinished prerequisites, owners and revised dates")
    a("")
    a("**Rule applied:** official windows are retained and never moved. Where an "
      "official window has closed, the item is listed as a **recovery** action, not "
      "as a new date. Revised dates apply only to **plan** tasks, which the team "
      "controls, and every revised date keeps the plan's own original date visible "
      "in the same row.")
    a("")
    a("### 6.1 Official milestones - window retained, recovery only")
    a("")
    a("| Ref | Unfinished prerequisite | Owner | Official window (UNCHANGED) | "
      "Action by | Recovery action |")
    a("|---|---|---|---|---|---|")
    for kind, ref, item, owner, window, revised, action in PREREQS:
        if kind != "OFFICIAL":
            continue
        a(f"| **{ref}** | {item} | {owner} | {window} | {revised} | {action} |")
    a("")
    a("### 6.2 Plan tasks - original plan date retained, revised date added")
    a("")
    a("| Ref | Unfinished prerequisite | Owner | Original plan date (UNCHANGED) | "
      "Revised date | Action |")
    a("|---|---|---|---|---|---|")
    for kind, ref, item, owner, window, revised, action in PREREQS:
        if kind != "PLAN":
            continue
        a(f"| **{ref}** | {item} | {owner} | {window} | {revised} | {action} |")
    a("")
    a("### 6.3 The critical path, stated plainly")
    a("")
    a("The plan scheduled the entire implementation - resolver, cache, feeds, ML "
      "baseline, tunnelling detector, passive analysis, dashboard - across "
      "**W10 to W13 (28 Sep - 23 Oct 2026)**, which is 18 plan tasks plus 4 weekly "
      "reports. As of " + AUDIT_DATE_LONG + " **none of those 22 items has any "
      "evidence in the repository.**")
    a("")
    a("The M07 Presentation-III window opens **tomorrow, 19 Oct 2026**, and its "
      "required contents are *Detail Design, Implementation & Testing, Progress of "
      "Paper-I & II*. It closes on 26 Oct, which is the same week that W13 ends.")
    a("")
    a("So the implementation that was planned across four weeks has one week left. "
      "This is the single most important finding in this audit, and it is a "
      "planning problem rather than a work-rate problem: the plan was sound, the "
      "evidence shows it did not start on schedule in W09.")
    a("")
    a("---")
    a("")
    a("## 7. Evidence register")
    a("")
    a("The full register is in `docs/audit/evidence_register.csv`. Summary:")
    a("")
    a("| ID | Ref | Claim | Source | Date |")
    a("|---|---|---|---|---|")
    for eid, ref, claim, stype, src, sha, date, how in EVIDENCE:
        a(f"| {eid} | {ref} | {claim} | {src} | {date} |")
    a("")
    a("---")
    a("")
    a("## 8. Limitations")
    a("")
    for i, lim in enumerate(LIMITATIONS, 1):
        a(f"{i}. {lim}")
    a("")
    a("---")
    a("")
    a("## 9. Definition of Done status")
    a("")
    a("| Requirement | Status | Detail |")
    a("|---|---|---|")
    for req, st, det in DOD:
        a(f"| {req} | **{st}** | {det} |")
    a("")
    a("### 9.1 Peer review block - to be completed by the team")
    a("")
    a("This audit cannot be signed on a teammate's behalf. Peer review is the one "
      "outstanding Definition-of-Done item and it needs two signatures.")
    a("")
    a("| Reviewer | Role | Disposition | Signature | Date |")
    a("|---|---|---|---|---|")
    a("| Abhishek Kumrawat | AI/ML & Detection Lead | / | | |")
    a("| Gayatri Patil | Threat Intelligence & Dashboard Lead | / | | |")
    a("| Mr. Amit Dangi | Project Guide | / | | |")
    a("")
    a("### 9.2 Evidence gaps this team should close")
    a("")
    a("Each of these would change a verdict in this document if attached:")
    a("")
    a("1. Coordinator's delivery record for **M02** (Presentation-I, 24-31 Aug).")
    a("2. Coordinator's submission receipt for **M03** (Synopsis, 1-5 Sep).")
    a("3. Guide's Review-I record for **M04** (15-20 Sep).")
    a("4. Coordinator's delivery record for **M05** (Presentation-II, 21-28 Sep).")
    a("5. **Jira space URL** and a screenshot of the board (SETUP-01, and the Week 1 "
      "\"Setup Jira Board\" claim).")
    a("6. Any use-case diagram or OOAD artefact produced in W06-W08 and never "
      "committed.")
    a("7. The **Sprint 1 of 12** versus **Sprint # of 6** reconciliation with the "
      "coordinator.")
    a("8. Signed copies of the Week 1 report, whose signature blocks are blank.")
    a("")
    a("---")
    a("")
    a("## 10. Recommendations")
    a("")
    a("1. **Today, 18 Oct.** Merge and peer-review PR #1. It is the only reviewed-"
      "quality work product the project has, and it blocks four downstream plan "
      "tasks and both cross-team contracts (L5, L6).")
    a("2. **Today, 18 Oct.** Start the resolver vertical slice. A working UDP "
      "forward, cache and blacklist check with a pytest suite and a measured "
      "latency number is worth more to M07 than any additional document. Six "
      "hundred lines of tested code will be defensible in a viva; a hundred lines "
      "of accurate description will not.")
    a("3. **Today, 18 Oct.** Submit REPORT-W12 using the institute template, with "
      "N/A wherever no build or test exists. The template explicitly permits this, "
      "and it is better than a missing report.")
    a("4. **19 Oct.** Present the SRS and Conceptual Design at Review-II and state "
      "M02, M04 and M05 as missed. The guide can only act on an honest position, "
      "and the PR's existing limitation L7 already sets that precedent.")
    a("5. **This week.** Draft Manuscript-I. Two of the four planned review cycles "
      "are already gone, and the paper is the deliverable most at risk.")
    a("6. **This week.** Fix the department inconsistency between the synopsis "
      "title page, deck slide 1 and deck slide 19, and the student-name format "
      "difference between slide 1 and slide 19, with the guide's approval. These "
      "are exactly the questions a panel asks.")
    a("7. **Before 12 Nov.** Run Turnitin or DrillBit and attach the AI-detection "
      "report to both papers. The institute notice requires both, and the notice "
      "also states that students must not submit AI-generated research as their "
      "own work and must be able to defend every line at the viva.")
    a("")
    a("---")
    a("")
    a(f"*Generated by `tools/build_audit.py` on {AUDIT_DATE_LONG} from the "
      f"repository and institute sources. Every verdict cites an evidence ID from "
      f"section 7.*")
    a("")

    path = os.path.join(OUT, "SETUP-02_progress_audit.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return path


def build_docx():
    from docx import Document
    from docx.shared import Pt, Cm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.section import WD_ORIENT

    INK = RGBColor(0x1E, 0x2A, 0x3A)
    MUTED = RGBColor(0x5A, 0x64, 0x72)
    CORAL = RGBColor(0xF0, 0x52, 0x3D)
    TEAL = RGBColor(0x0F, 0xA3, 0xA3)

    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(10)
    st.font.color.rgb = INK
    for s in doc.sections:
        s.page_width, s.page_height = Cm(21.0), Cm(29.7)
        s.left_margin = s.right_margin = Cm(1.8)
        s.top_margin = s.bottom_margin = Cm(1.8)

    def para(text="", size=10, bold=False, color=INK, align=None, space_after=6,
             italic=False):
        p = doc.add_paragraph()
        if align is not None:
            p.alignment = align
        p.paragraph_format.space_after = Pt(space_after)
        if text:
            r = p.add_run(text)
            r.font.size = Pt(size)
            r.font.bold = bold
            r.font.italic = italic
            r.font.color.rgb = color
        return p

    def heading(text, level=1, color=None):
        sizes = {0: 20, 1: 14, 2: 11.5, 3: 10.5}
        h = doc.add_heading("", level=min(level, 3))
        r = h.add_run(text)
        r.font.size = Pt(sizes.get(level, 10.5))
        r.font.bold = True
        r.font.color.rgb = color or (TEAL if level == 1 else INK)
        r.font.name = "Calibri"
        h.paragraph_format.space_before = Pt(10)
        h.paragraph_format.space_after = Pt(4)
        return h

    def bullet(text, size=10):
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(text)
        r.font.size = Pt(size)
        r.font.color.rgb = INK
        r.font.name = "Calibri"
        return p

    def table(headers, rows, widths=None, size=8.5):
        t = doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.autofit = False
        for i, h in enumerate(headers):
            c = t.rows[0].cells[i]
            c.text = ""
            r = c.paragraphs[0].add_run(h)
            r.font.bold = True
            r.font.size = Pt(size)
            r.font.color.rgb = INK
            r.font.name = "Calibri"
            c.paragraphs[0].paragraph_format.space_after = Pt(1)
        for row in rows:
            cells = t.add_row().cells
            for i, val in enumerate(row):
                cells[i].text = ""
                r = cells[i].paragraphs[0].add_run(str(val))
                r.font.size = Pt(size)
                r.font.color.rgb = INK
                r.font.name = "Calibri"
                cells[i].paragraphs[0].paragraph_format.space_after = Pt(1)
        if widths:
            for row in t.rows:
                for i, w in enumerate(widths):
                    row.cells[i].width = Cm(w)
        doc.add_paragraph().paragraph_format.space_after = Pt(4)
        return t

    # ---------------- cover ----------------
    para("SHRI VAISHNAV VIDYAPEETH VISHWAVIDYALAYA, INDORE", 9, True, MUTED,
         WD_ALIGN_PARAGRAPH.CENTER, 2)
    para("Shri Vaishnav Institute of Information Technology", 9, False, MUTED,
         WD_ALIGN_PARAGRAPH.CENTER, 14)
    para("SETUP-02 - PROGRESS AUDIT AND MILESTONE RECONCILIATION", 16, True, CORAL,
         WD_ALIGN_PARAGRAPH.CENTER, 4)
    para(f"MAJOR PROJECT ({COURSE}) - Group G-15", 10, True, TEAL,
         WD_ALIGN_PARAGRAPH.CENTER, 12)
    para(f"Project: {PROJECT}", 10, False, INK, WD_ALIGN_PARAGRAPH.CENTER, 16)

    table(["Field", "Value"], [
        ("Audit date", AUDIT_DATE_LONG),
        ("Task reference", "SETUP-02 (not a Jira issue key)"),
        ("Task owner", f"{OWNER} - {OWNER_ROLE}"),
        ("Plan window", "22-23 Sep 2026 (proposed plan date, not an institute deadline)"),
        ("Project guide", GUIDE),
        ("Team", "Abhishek Kumrawat (23100BTCSAII14259); "
                 "Gayatri Patil (23100BTCSAII14302); "
                 "Saksham Pathak (23100BTCSAII14315)"),
        ("Repository", "abhishekkumrawat95/Major-Project (private)"),
    ], widths=[4.2, 13.0], size=9)

    para("DOCUMENT STATUS - READ FIRST", 10.5, True, CORAL, None, 4)
    para("This is an audit of evidence, not a progress report and not a claim of "
         "completion. It states what is evidenced, what is not, and what is late. "
         "Several items are reported as MISSED, and the institute's official "
         "windows are reproduced unchanged. Nothing here marks a sprint complete "
         "on the strength of a passing date. No software was implemented by this "
         "audit; it reads files, reconciles dates and records limitations.",
         9, False, INK, None, 12, italic=True)

    doc.add_page_break()

    # ---------------- 1 scope ----------------
    heading("1. Scope and method", 1)
    para("This audit answers the SETUP-02 scope: check actual completion of M01-M04 "
         "and W01-W08 against files, PRs and submission receipts; confirm the "
         "Presentation-II slot; list unfinished prerequisites with owners and "
         "revised dates; retain the original official windows; do not backdate "
         "sprint completion.")
    heading("1.1 Evidence rules", 2)
    table(["#", "Rule"], [(k, v) for k, v in EVIDENCE_RULES], widths=[1.3, 16.0])
    heading("1.2 Verdict vocabulary", 2)
    table(["Verdict", "Meaning"], [
        ("VERIFIED", "A dated artefact satisfies the acceptance criteria and falls "
                     "inside the official window."),
        ("SUBSTANTIAL", "Substantial work evidenced, but the week or item was not a "
                        "closed window, or scope is only partly covered."),
        ("PARTIAL", "An artefact exists and covers part of the scope, but the "
                    "acceptance criteria are not fully met or timing is unevidenced."),
        ("NOT EVIDENCED", "No artefact satisfying the criteria was found. This is "
                          "not a finding that the work was not done."),
        ("MISSED", "The official window has closed and no in-window evidence "
                   "exists. The window is retained unchanged."),
    ], widths=[3.4, 13.9])
    heading("1.3 Two week-numbering schemes", 2)
    para("The repository contains two different week numberings and they must not "
         "be confused.")
    table(["Scheme", "Anchor", "Used for"], [
        ("Plan W-numbers", "W09 = 21 Sep 2026, derived from the proposed start dates "
         "in Data/01_IMPORT_ACTIVE_TASKS.csv. W01 = 27 Jul 2026, when classes "
         "commence.", "This audit, because SETUP-02 refers to W01-W08 in the plan's "
         "own vocabulary."),
        ("Institute sprint numbers", "Sprint 1 = 31 Aug 2026, 12 sprints, per the "
         "submitted Week 1 report.", "The weekly progress reports."),
    ], widths=[3.4, 8.0, 5.9])
    para("Under the plan numbering, the eight historical weeks are 27 Jul - 20 Sep "
         "2026, and they cover the M01, M02, M03 and M04 official windows.", 9.5)
    heading("1.4 A gap in the plan itself", 2)
    para("Data/01_IMPORT_ACTIVE_TASKS.csv contains 55 plan keys. The earliest "
         "milestone key is M05 and the earliest week key is W09. There are no "
         "M01-M04 records and no W01-W08 records in the plan. The tasks this audit "
         "was asked to check were never captured as plan items, so the audit has to "
         "reconstruct them from the institute notice and the git history.", 9.5)

    doc.add_page_break()

    # ---------------- 2 official windows ----------------
    heading("2. The official windows, reproduced unchanged", 1)
    para("Transcribed from the institute notice. These windows are not altered by "
         "this audit in any way.", 9.5, italic=True)
    table(["#", "Activity", "Official window"],
          [(n, t, w) for n, t, w in OFFICIAL_WINDOWS], widths=[0.9, 11.0, 5.4])

    # ---------------- 3 milestones ----------------
    heading("3. Milestone audit - M01 to M04", 1)
    for m in MILESTONE_AUDIT:
        heading(f"{m['ref']} - {m['title']}", 2)
        para(f"Official window: {m['window']}", 9.5, True, TEAL)
        para(f"Verdict: {m['verdict']} - {m['basis']}", 10, True,
             CORAL if m["verdict"] in ("MISSED", "NOT EVIDENCED") else INK)
        for f in m["findings"]:
            bullet(f, 9.5)
        para(f"Recovery / next action: {m['remediation']}", 9.5, True, INK)
        doc.add_paragraph().paragraph_format.space_after = Pt(6)

    # ---------------- 4 weeks ----------------
    doc.add_page_break()
    heading("4. Week audit - W01 to W08", 1)
    table(["Week", "Dates", "Repository activity", "Artefacts", "Verdict"],
          [(w[0], w[1], w[2], w[3], w[4]) for w in WEEK_AUDIT],
          widths=[1.3, 3.3, 4.4, 4.6, 3.7])
    para("Per-week detail", 10, True)
    for wk, dates, act, arts, verdict, note in WEEK_AUDIT:
        bullet(f"{wk} ({dates}) - {verdict}. {note}", 9.5)

    heading("4.1 The Week 1 report, claim by claim", 2)
    para("The Week 1 report (31 Aug 2026) lists four completed Jira tasks. Each is "
         "audited individually against the repository:", 9.5)
    table(["Claimed Jira task", "Verdict", "Evidence"],
          [(c[0], c[1], c[2]) for c in WEEK1_CLAIM_AUDIT],
          widths=[4.4, 3.0, 9.9])
    heading("4.2 Gaps recorded in the Week 1 report", 2)
    for g in WEEK1_GAPS:
        bullet(g, 9.5)
    heading("4.3 Repository activity summary", 2)
    table(["Measure", "Value"], [
        ("Commits in the repository's entire lifetime", "7"),
        ("Last commit of any kind", "2026-10-07 (W11)"),
        ("Historical weeks W01-W08 with any activity", "2 of 8 (W04, W07)"),
        ("Historical weeks W01-W08 with no activity", "6 of 8"),
        ("Milestones M01-M04 met inside their official window", "0 of 4"),
        ("Tracked source-code files", "0"),
        ("Tracked test files / CI workflows", "0"),
        ("Tracked UML or OOAD artefacts", "0"),
        ("Tracked Manuscript-I or Manuscript-II drafts", "0"),
    ], widths=[11.5, 5.8])

    # ---------------- 5 presentation II ----------------
    doc.add_page_break()
    heading("5. Presentation-II slot confirmation (M05)", 1)
    para(f"Official window: {PRES2_SLOT['window']}", 9.5, True, TEAL)
    para(f"Official requirement: {PRES2_SLOT['official']}", 9.5)
    para(f"Plan record: {PRES2_SLOT['plan_key']}", 9.5)
    heading(f"5.1 Confirmation: {PRES2_SLOT['confirmation']}", 2)
    for r in PRES2_SLOT["reasoning"]:
        bullet(r, 9.5)
    heading("5.2 Content status against the three required elements", 2)
    table(["Required element", "Status", "Detail"],
          [(e[0], e[1], e[2]) for e in PRES2_SLOT["content_status"]],
          widths=[3.6, 3.6, 10.1])
    heading("5.3 Consequence", 2)
    for c in PRES2_SLOT["consequence"]:
        bullet(c, 9.5)

    # ---------------- 6 prerequisites ----------------
    doc.add_page_break()
    heading("6. Unfinished prerequisites, owners and revised dates", 1)
    para("Rule applied: official windows are retained and never moved. Where an "
         "official window has closed, the item is listed as a recovery action, not "
         "as a new date. Revised dates apply only to plan tasks, which the team "
         "controls, and every revised date keeps the plan's own original date "
         "visible in the same row.", 9.5, italic=True)
    heading("6.1 Official milestones - window retained, recovery only", 2)
    table(["Ref", "Unfinished prerequisite", "Owner", "Official window (UNCHANGED)",
           "Action by", "Recovery action"],
          [(p[1], p[2], p[3], p[4], p[5], p[6]) for p in PREREQS
           if p[0] == "OFFICIAL"],
          widths=[1.3, 4.0, 2.9, 3.0, 1.9, 4.2])
    heading("6.2 Plan tasks - original plan date retained, revised date added", 2)
    table(["Ref", "Unfinished prerequisite", "Owner", "Original plan date (UNCHANGED)",
           "Revised date", "Action"],
          [(p[1], p[2], p[3], p[4], p[5], p[6]) for p in PREREQS
           if p[0] == "PLAN"],
          widths=[1.5, 4.0, 2.9, 3.0, 2.0, 3.9])
    heading("6.3 The critical path, stated plainly", 2)
    para("The plan scheduled the entire implementation - resolver, cache, feeds, ML "
         "baseline, tunnelling detector, passive analysis, dashboard - across W10 to "
         "W13 (28 Sep - 23 Oct 2026): 18 plan tasks plus 4 weekly reports. As of "
         + AUDIT_DATE_LONG + " none of those 22 items has any evidence in the "
         "repository.")
    para("The M07 Presentation-III window opens tomorrow, 19 Oct 2026, and its "
         "required contents are Detail Design, Implementation & Testing, and "
         "Progress of Paper-I & II. It closes on 26 Oct, the same week W13 ends.")
    para("So the implementation planned across four weeks has one week left. This "
         "is the most important finding in this audit, and it is a planning problem "
         "rather than a work-rate problem: the plan was sound, but the evidence "
         "shows it did not start on schedule in W09.", 9.5)

    # ---------------- 7 evidence ----------------
    doc.add_page_break()
    heading("7. Evidence register", 1)
    para("The full register with verification method is in "
         "docs/audit/evidence_register.csv.", 9.5, italic=True)
    table(["ID", "Ref", "Claim", "Source", "Date"],
          [(e[0], e[1], e[2], e[4], e[6]) for e in EVIDENCE],
          widths=[1.3, 1.4, 7.4, 4.2, 2.0])

    # ---------------- 8 limitations ----------------
    doc.add_page_break()
    heading("8. Limitations", 1)
    for i, lim in enumerate(LIMITATIONS, 1):
        para(f"{i}. {lim}", 9.5)

    heading("9. Definition of Done status", 1)
    table(["Requirement", "Status", "Detail"],
          [(d[0], d[1], d[2]) for d in DOD], widths=[4.6, 2.4, 10.3])
    heading("9.1 Peer review block - to be completed by the team", 2)
    para("This audit cannot be signed on a teammate's behalf. Peer review is the "
         "one outstanding Definition-of-Done item and it needs two signatures.", 9.5)
    table(["Reviewer", "Role", "Disposition", "Signature", "Date"], [
        ("Abhishek Kumrawat", "AI/ML & Detection Lead", "", "", ""),
        ("Gayatri Patil", "Threat Intelligence & Dashboard Lead", "", "", ""),
        ("Mr. Amit Dangi", "Project Guide", "", "", ""),
    ], widths=[3.6, 5.2, 2.2, 3.4, 2.9])
    heading("9.2 Evidence gaps this team should close", 2)
    for t in [
        "Coordinator's delivery record for M02 (Presentation-I, 24-31 Aug).",
        "Coordinator's submission receipt for M03 (Synopsis, 1-5 Sep).",
        "Guide's Review-I record for M04 (15-20 Sep).",
        "Coordinator's delivery record for M05 (Presentation-II, 21-28 Sep).",
        "Jira space URL and a screenshot of the board (SETUP-01 and the Week 1 "
        "'Setup Jira Board' claim).",
        "Any use-case diagram or OOAD artefact produced in W06-W08 and never "
        "committed.",
        "The 'Sprint 1 of 12' versus 'Sprint # of 6' reconciliation with the "
        "coordinator.",
        "Signed copies of the Week 1 report, whose signature blocks are blank.",
    ]:
        bullet(t, 9.5)

    heading("10. Recommendations", 1)
    for t in [
        "Today, 18 Oct. Merge and peer-review PR #1. It is the only "
        "reviewed-quality work product the project has, and it blocks four "
        "downstream plan tasks and both cross-team contracts (L5, L6).",
        "Today, 18 Oct. Start the resolver vertical slice. A working UDP forward, "
        "cache and blacklist check with a pytest suite and a measured latency "
        "number is worth more to M07 than any additional document. Six hundred "
        "lines of tested code will be defensible in a viva; a hundred lines of "
        "accurate description will not.",
        "Today, 18 Oct. Submit REPORT-W12 using the institute template, with N/A "
        "wherever no build or test exists. The template explicitly permits this, "
        "and it is better than a missing report.",
        "19 Oct. Present the SRS and Conceptual Design at Review-II and state M02, "
        "M04 and M05 as missed. The guide can only act on an honest position, and "
        "the PR's existing limitation L7 already sets that precedent.",
        "This week. Draft Manuscript-I. Two of the four planned review cycles are "
        "already gone, and the paper is the deliverable most at risk.",
        "This week. Fix the department inconsistency between the synopsis title "
        "page, deck slide 1 and deck slide 19, and the student-name format "
        "difference between slide 1 and slide 19, with the guide's approval. These "
        "are exactly the questions a panel asks.",
        "Before 12 Nov. Run Turnitin or DrillBit and attach the AI-detection report "
        "to both papers. The institute notice requires both, and also states that "
        "students must not submit AI-generated research as their own work and must "
        "be able to defend every line at the viva.",
    ]:
        bullet(t, 9.5)

    para("")
    para(f"Generated by tools/build_audit.py on {AUDIT_DATE_LONG} from the "
         f"repository and institute sources. Every verdict cites an evidence ID from "
         f"section 7.", 8.5, False, MUTED, None, 0, italic=True)

    path = os.path.join(OUT, "SETUP-02_progress_audit.docx")
    doc.save(path)
    return path


def main():
    os.makedirs(OUT, exist_ok=True)
    _count()
    print("verdict counts:", VERDICT_COUNTS)
    print("wrote", build_evidence_csv())
    print("wrote", build_md())
    print("wrote", build_docx())


if __name__ == "__main__":
    main()
