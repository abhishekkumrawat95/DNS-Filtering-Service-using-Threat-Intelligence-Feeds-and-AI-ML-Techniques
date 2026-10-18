#!/usr/bin/env python3
"""
Build the storage concept for the Threat Intelligence Feed subsystem and the
Monitoring Dashboard: one shared logical model that emits BOTH

    docs/design/storage/er_diagram.svg / .png
    docs/design/storage/schema.sql

Task:  DNSF-2 / PLAN-W09-G — "Complete feed/dashboard SRS and assemble
       Presentation II" (deliverable: storage concept).
Owner: Gayatri Patil — Threat Intelligence & Dashboard Lead.

The model below is the single source of truth, so the diagram and the DDL can
never drift apart. Target dialect is SQLite (named in the project synopsis as
the analytics store); PostgreSQL notes are included where the two differ.

Usage:  python3 tools/build_storage.py
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from svgkit import (  # noqa: E402
    Svg, text_width, CARD, BORDER, RULE, INK, MUTED, FAINT,
    CORAL, GREEN, TEAL, BLUE, PURPLE, ZEBRA, MONO,
)

OUT = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "docs", "design", "storage"))


# ---------------------------------------------------------------------------
# logical model
# ---------------------------------------------------------------------------
@dataclass
class Col:
    name: str
    sql_type: str
    key: str = ""            # "PK" | "FK" | "PF" (part of PK and an FK)
    constraints: str = ""
    note: str = ""

    @property
    def short_type(self) -> str:
        t = self.sql_type.split("(")[0].strip().upper()
        return {"INTEGER": "int", "TEXT": "text", "REAL": "real"}.get(t, t.lower())


@dataclass
class Entity:
    name: str
    title: str
    colour: str
    purpose: str
    cols: list[Col]
    table_constraints: list[str] = field(default_factory=list)
    indexes: list[tuple[str, str]] = field(default_factory=list)


FEED_SOURCE = Entity(
    "feed_source", "feed_source", TEAL,
    "One configured source of indicators — a blocklist URL, a TAXII collection, "
    "or manual analyst entry.",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("name", "TEXT", "", "NOT NULL UNIQUE", "stable slug, e.g. 'phishing-feed'"),
        Col("kind", "TEXT", "", "NOT NULL CHECK (kind IN "
            "('domain_list','hosts','csv','stix_taxii','manual'))"),
        Col("url", "TEXT", "", "", "NULL for kind='manual'"),
        Col("licence_note", "TEXT", "", "NOT NULL DEFAULT ''",
            "FEED-13: permission/licence evidence"),
        Col("enabled", "INTEGER", "", "NOT NULL DEFAULT 1"),
        Col("refresh_interval_s", "INTEGER", "", "NOT NULL DEFAULT 21600"),
        Col("default_ttl_s", "INTEGER", "", "", "used when a feed gives no expiry"),
        Col("last_sync_at", "TEXT", "", "", "ISO-8601 UTC"),
        Col("last_status", "TEXT", "", "NOT NULL DEFAULT 'never'"),
    ],
    indexes=[("idx_feed_source_enabled", "feed_source(enabled)")],
)

INDICATOR = Entity(
    "indicator", "indicator", CORAL,
    "One normalised malicious domain, deduplicated across every source that "
    "reported it.",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("domain", "TEXT", "", "NOT NULL UNIQUE",
            "normalised: lowercase, no trailing dot, punycode"),
        Col("domain_reversed", "TEXT", "", "NOT NULL",
            "'com.example.www' — makes suffix match a prefix scan"),
        Col("threat_type", "TEXT", "", "NOT NULL DEFAULT 'unknown'"),
        Col("confidence", "REAL", "", "NOT NULL DEFAULT 0.5 "
            "CHECK (confidence BETWEEN 0 AND 1)", "max across sources"),
        Col("match_subdomains", "INTEGER", "", "NOT NULL DEFAULT 1"),
        Col("first_seen", "TEXT", "", "NOT NULL"),
        Col("last_seen", "TEXT", "", "NOT NULL", "last time any feed reconfirmed it"),
        Col("valid_from", "TEXT"),
        Col("valid_until", "TEXT", "", "", "NULL = no expiry declared"),
        Col("is_active", "INTEGER", "", "NOT NULL DEFAULT 1",
            "FEED-06: expired rows stay for audit"),
    ],
    indexes=[
        ("idx_indicator_reversed", "indicator(domain_reversed)"),
        ("idx_indicator_active", "indicator(is_active, valid_until)"),
        ("idx_indicator_threat", "indicator(threat_type)"),
    ],
)

INDICATOR_SOURCE = Entity(
    "indicator_source", "indicator_source", CORAL,
    "Junction: which feeds contributed this indicator. Keeping provenance is "
    "what makes deduplication safe.",
    [
        Col("indicator_id", "INTEGER", "PF",
            "NOT NULL REFERENCES indicator(id) ON DELETE CASCADE"),
        Col("source_id", "INTEGER", "PF",
            "NOT NULL REFERENCES feed_source(id) ON DELETE CASCADE"),
        Col("external_id", "TEXT", "", "", "the feed's own identifier"),
        Col("stix_id", "TEXT", "", "", "e.g. indicator--<uuid> for TAXII sources"),
        Col("confidence", "REAL", "", "", "as asserted by THIS source"),
        Col("added_at", "TEXT", "", "NOT NULL"),
    ],
    table_constraints=["PRIMARY KEY (indicator_id, source_id)"],
    indexes=[("idx_indsrc_source", "indicator_source(source_id)")],
)

ALLOWLIST = Entity(
    "allowlist_entry", "allowlist_entry", GREEN,
    "Analyst overrides. Evaluated BEFORE any blocklist lookup — FEED-07 gives "
    "the allowlist absolute precedence.",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("pattern", "TEXT", "", "NOT NULL UNIQUE", "normalised like indicator.domain"),
        Col("match_type", "TEXT", "", "NOT NULL DEFAULT 'suffix' "
            "CHECK (match_type IN ('exact','suffix'))"),
        Col("scope", "TEXT", "", "NOT NULL DEFAULT 'global'",
            "'global' or a client CIDR"),
        Col("reason", "TEXT", "", "NOT NULL", "mandatory justification"),
        Col("created_by", "TEXT", "", "NOT NULL"),
        Col("created_at", "TEXT", "", "NOT NULL"),
        Col("expires_at", "TEXT", "", "", "NULL = permanent"),
        Col("is_active", "INTEGER", "", "NOT NULL DEFAULT 1"),
    ],
    indexes=[("idx_allowlist_active", "allowlist_entry(is_active, pattern)")],
)

QUERY_LOG = Entity(
    "query_log", "query_log", BLUE,
    "One row per resolver decision. This single table drives the whole "
    "dashboard, including source-IP attribution.",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("ts", "TEXT", "", "NOT NULL", "ISO-8601 UTC, millisecond precision"),
        Col("client_ip", "TEXT", "", "NOT NULL", "DASH-04 attribution key"),
        Col("qname", "TEXT", "", "NOT NULL", "normalised query name"),
        Col("qtype", "TEXT", "", "NOT NULL", "A / AAAA / TXT / MX / …"),
        Col("transport", "TEXT", "", "NOT NULL CHECK (transport IN "
            "('udp','tcp','dot','doh','dtls'))"),
        Col("action", "TEXT", "", "NOT NULL CHECK (action IN ('allowed','blocked'))"),
        Col("reason_code", "TEXT", "", "NOT NULL",
            "cache_hit | allowlist | feed_match | dga_model | tunnel_model | "
            "policy | upstream"),
        Col("matched_indicator_id", "INTEGER", "FK",
            "REFERENCES indicator(id) ON DELETE SET NULL"),
        Col("model_name", "TEXT", "", "", "NULL when no model ran"),
        Col("model_score", "REAL"),
        Col("latency_ms", "REAL", "", "NOT NULL", "NFR-01 evidence"),
        Col("upstream_rcode", "TEXT"),
    ],
    indexes=[
        ("idx_qlog_ts", "query_log(ts DESC)"),
        ("idx_qlog_client_ts", "query_log(client_ip, ts DESC)"),
        ("idx_qlog_action_ts", "query_log(action, ts DESC)"),
        ("idx_qlog_qname", "query_log(qname)"),
    ],
)

SYNC_RUN = Entity(
    "feed_sync_run", "feed_sync_run", TEAL,
    "Audit trail of every refresh attempt — the evidence behind the feed-health "
    "screen (DASH-06).",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("source_id", "INTEGER", "FK",
            "NOT NULL REFERENCES feed_source(id) ON DELETE CASCADE"),
        Col("started_at", "TEXT", "", "NOT NULL"),
        Col("finished_at", "TEXT"),
        Col("status", "TEXT", "", "NOT NULL CHECK (status IN "
            "('running','success','failed','skipped'))"),
        Col("added_count", "INTEGER", "", "NOT NULL DEFAULT 0"),
        Col("updated_count", "INTEGER", "", "NOT NULL DEFAULT 0"),
        Col("expired_count", "INTEGER", "", "NOT NULL DEFAULT 0"),
        Col("http_status", "INTEGER"),
        Col("error_text", "TEXT", "", "", "FEED-10: why it failed"),
    ],
    indexes=[("idx_syncrun_source", "feed_sync_run(source_id, started_at DESC)")],
)

PASSIVE_RUN = Entity(
    "passive_run", "passive_run", PURPLE,
    "One offline analysis of a PCAP or Zeek TSV capture (DASH-08).",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("source_file", "TEXT", "", "NOT NULL"),
        Col("kind", "TEXT", "", "NOT NULL CHECK (kind IN ('pcap','zeek_tsv'))"),
        Col("started_at", "TEXT", "", "NOT NULL"),
        Col("finished_at", "TEXT"),
        Col("records_parsed", "INTEGER", "", "NOT NULL DEFAULT 0"),
        Col("flagged_count", "INTEGER", "", "NOT NULL DEFAULT 0"),
        Col("status", "TEXT", "", "NOT NULL DEFAULT 'running'"),
    ],
)

PASSIVE_FINDING = Entity(
    "passive_finding", "passive_finding", PURPLE,
    "An aggregated suspicious domain found in one passive run.",
    [
        Col("id", "INTEGER", "PK", "PRIMARY KEY AUTOINCREMENT"),
        Col("run_id", "INTEGER", "FK",
            "NOT NULL REFERENCES passive_run(id) ON DELETE CASCADE"),
        Col("client_ip", "TEXT"),
        Col("qname", "TEXT", "", "NOT NULL"),
        Col("detection", "TEXT", "", "NOT NULL", "same reason_code vocabulary"),
        Col("score", "REAL"),
        Col("matched_indicator_id", "INTEGER", "FK",
            "REFERENCES indicator(id) ON DELETE SET NULL"),
        Col("first_ts", "TEXT"),
        Col("last_ts", "TEXT"),
        Col("hit_count", "INTEGER", "", "NOT NULL DEFAULT 1"),
    ],
    indexes=[("idx_finding_run", "passive_finding(run_id)")],
)

ENTITIES = [FEED_SOURCE, INDICATOR_SOURCE, INDICATOR, QUERY_LOG,
            SYNC_RUN, ALLOWLIST, PASSIVE_RUN, PASSIVE_FINDING]

# (left entity, right entity, left card, right card, label)
RELATIONS = [
    ("feed_source", "indicator_source", "1", "N", "contributes"),
    ("indicator_source", "indicator", "N", "1", "identifies"),
    ("indicator", "query_log", "1", "N", "matched by"),
    ("feed_source", "feed_sync_run", "1", "N", "is refreshed by"),
    ("passive_run", "passive_finding", "1", "N", "produces"),
]

VIEWS = [
    ("v_active_indicator",
     "Indicators that are currently enforceable (active and not expired).",
     """SELECT i.*
FROM   indicator i
WHERE  i.is_active = 1
  AND (i.valid_until IS NULL OR i.valid_until > strftime('%Y-%m-%dT%H:%M:%SZ','now'))"""),
    ("v_blocked_by_source_ip",
     "Backs the dashboard's source-IP attribution table (DASH-04).",
     """SELECT client_ip,
       COUNT(*)                                   AS queries,
       SUM(CASE WHEN action='blocked' THEN 1 END) AS blocked,
       COUNT(DISTINCT CASE WHEN action='blocked' THEN qname END) AS distinct_bad,
       MIN(ts) AS first_seen,
       MAX(ts) AS last_seen
FROM   query_log
GROUP  BY client_ip"""),
    ("v_feed_health",
     "Latest sync outcome per feed, for DASH-06.",
     """SELECT f.id, f.name, f.kind, f.enabled, f.last_sync_at, f.last_status,
       (SELECT COUNT(*) FROM indicator_source s WHERE s.source_id = f.id) AS indicators,
       (SELECT r.status FROM feed_sync_run r WHERE r.source_id = f.id
         ORDER BY r.started_at DESC LIMIT 1) AS latest_run_status
FROM   feed_source f"""),
]


# ---------------------------------------------------------------------------
# ER diagram
# ---------------------------------------------------------------------------
HDR_H = 32
ROW_H = 21
PAD_B = 8


def ent_height(e: Entity) -> float:
    return HDR_H + len(e.cols) * ROW_H + PAD_B


def draw_entity(s: Svg, e: Entity, x: float, y: float, w: float):
    h = ent_height(e)
    s.rect(x + 2, y + 3, w, h, fill="#000000", opacity=0.05, rx=7)
    s.card(x, y, w, h, rx=7)
    s.rect(x, y, w, HDR_H, fill=e.colour, rx=7)
    s.rect(x, y + HDR_H - 8, w, 8, fill=e.colour)
    s.text(x + 12, y + 21, e.name, size=12.5, fill="#FFFFFF", bold=True, family=MONO)

    ry = y + HDR_H
    for i, c in enumerate(e.cols):
        if i % 2 == 1:
            s.rect(x + 1, ry, w - 2, ROW_H, fill=ZEBRA)
        if c.key:
            kc = {"PK": CORAL, "FK": BLUE, "PF": PURPLE}[c.key]
            s.text(x + 10, ry + 14.5, c.key, size=7.5, fill=kc, bold=True, family=MONO)
        s.text(x + 36, ry + 14.5, c.name, size=9.5,
               fill=INK, bold=bool(c.key), family=MONO)
        s.text(x + w - 10, ry + 14.5, c.short_type, size=8.5,
               fill=FAINT, anchor="end", family=MONO)
        ry += ROW_H
    return h


def crowfoot(s: Svg, x, y, facing, col=MUTED):
    """Draw a crow's foot at (x,y). `facing` = direction the prongs open."""
    d = 11
    sp = 6
    if facing in ("l", "r"):
        sgn = -1 if facing == "l" else 1
        for dy in (-sp, 0, sp):
            s.line(x, y, x + sgn * d, y + dy, col, 1.3)
    else:
        sgn = -1 if facing == "u" else 1
        for dx in (-sp, 0, sp):
            s.line(x, y, x + dx, y + sgn * d, col, 1.3)


def one_tick(s: Svg, x, y, axis, col=MUTED):
    if axis == "h":
        s.line(x, y - 7, x, y + 7, col, 1.3)
    else:
        s.line(x - 7, y, x + 7, y, col, 1.3)


def build_er():
    CW_, GAP = [320, 300, 340, 345], 76
    xs = [40]
    for w in CW_[:-1]:
        xs.append(xs[-1] + w + GAP)

    row1 = [FEED_SOURCE, INDICATOR_SOURCE, INDICATOR, QUERY_LOG]
    row2 = [SYNC_RUN, ALLOWLIST, PASSIVE_RUN, PASSIVE_FINDING]

    y1 = 118
    h1 = max(ent_height(e) for e in row1)
    y2 = y1 + h1 + 132
    h2 = max(ent_height(e) for e in row2)
    H = y2 + h2 + 150
    W = xs[-1] + CW_[-1] + 50

    s = Svg(int(W), int(H), bg="#FAFBFC")

    s.text(40, 46, "Entity–Relationship Model — Threat Intelligence Feed Store "
                   "and Dashboard Analytics", size=17, fill=INK, bold=True)
    s.text(40, 68, "DNS Filtering Service  ·  DNSF-2 / PLAN-W09-G  ·  owner: Gayatri Patil  "
                   "·  target dialect: SQLite  ·  v1.0 (draft for guide review)",
           size=10.5, fill=MUTED)
    s.text(40, 86, "Scope note: feed + dashboard storage only. The resolver writes "
                   "query_log; the ML components supply model_name/model_score. Those "
                   "components are specified in the companion SRS documents.",
           size=9.5, fill=FAINT, italic=True)

    pos: dict[str, tuple[float, float, float, float]] = {}
    for e, x, w in zip(row1, xs, CW_):
        h = draw_entity(s, e, x, y1, w)
        pos[e.name] = (x, y1, w, h)
    for e, x, w in zip(row2, xs, CW_):
        h = draw_entity(s, e, x, y2, w)
        pos[e.name] = (x, y2, w, h)

    # ---- relationships
    for a, b, ca, cb, label in RELATIONS:
        ax, ay, aw, ah = pos[a]
        bx, by, bw, bh = pos[b]
        horizontal = abs(ay - by) < 1
        if horizontal:
            # centre the connector on the vertical overlap of the two boxes
            y = (max(ay, by) + min(ay + ah, by + bh)) / 2
            x0, x1 = ax + aw, bx
            s.line(x0, y, x1, y, MUTED, 1.3)
            (crowfoot(s, x0, y, "r") if ca == "N" else one_tick(s, x0 + 9, y, "h"))
            (crowfoot(s, x1, y, "l") if cb == "N" else one_tick(s, x1 - 9, y, "h"))
            mx = (x0 + x1) / 2
            lw = text_width(label, 9) + 14
            s.rect(mx - lw / 2, y - 24, lw, 16, fill="#FAFBFC", rx=8)
            s.text(mx, y - 12, label, size=9, fill=MUTED, anchor="middle")
            # cardinality below the line so it cannot collide with the label
            s.text(x0 + 15, y + 16, ca, size=9.5, fill=INK, bold=True)
            s.text(x1 - 15, y + 16, cb, size=9.5, fill=INK, bold=True, anchor="end")
        else:
            x = ax + 70
            y0, y1_ = ay + ah, by
            s.line(x, y0, x, y1_, MUTED, 1.3)
            (crowfoot(s, x, y0, "d") if ca == "N" else one_tick(s, x, y0 + 9, "v"))
            (crowfoot(s, x, y1_, "u") if cb == "N" else one_tick(s, x, y1_ - 9, "v"))
            my = (y0 + y1_) / 2
            lw = text_width(label, 9) + 14
            s.rect(x + 10, my - 9, lw, 16, fill="#FAFBFC", rx=8)
            s.text(x + 17, my + 3, label, size=9, fill=MUTED)
            s.text(x - 9, y0 + 18, ca, size=9.5, fill=INK, bold=True, anchor="end")
            s.text(x - 9, y1_ - 16, cb, size=9.5, fill=INK, bold=True, anchor="end")

    # allowlist -> query_log advisory link (evaluation order, NOT a foreign key).
    # Routed through the empty corridor between the two entity rows.
    alx, aly, alw, alh = pos["allowlist_entry"]
    qlx, qly, qlw, qlh = pos["query_log"]
    corr = aly - 56                      # corridor y, above row 2
    src_x = alx + alw / 2
    dst_x = qlx + 60
    s.line(src_x, aly, src_x, corr, GREEN, 1.3, dash="5 4")
    s.line(src_x, corr, dst_x, corr, GREEN, 1.3, dash="5 4")
    s.line(dst_x, corr, dst_x, qly + qlh, GREEN, 1.3, dash="5 4")
    crowfoot(s, dst_x, qly + qlh, "d", GREEN)
    note = ("checked FIRST — an allowlist hit short-circuits every blocklist and "
            "model (FEED-07); logged as reason_code='allowlist'")
    nw = text_width(note, 9) + 16
    nmx = (src_x + dst_x) / 2
    s.rect(nmx - nw / 2, corr - 22, nw, 17, fill="#FAFBFC", rx=8)
    s.text(nmx, corr - 10, note, size=9, fill=GREEN, italic=True, anchor="middle")

    # ---- legend
    ly = y2 + h2 + 34
    s.card(40, ly, W - 90, 92)
    s.text(56, ly + 24, "NOTATION", size=9, fill=MUTED, bold=True)
    s.text(56, ly + 44, "PK", size=8.5, fill=CORAL, bold=True, family=MONO)
    s.text(76, ly + 44, "primary key", size=9.5, fill=MUTED)
    s.text(160, ly + 44, "FK", size=8.5, fill=BLUE, bold=True, family=MONO)
    s.text(180, ly + 44, "foreign key", size=9.5, fill=MUTED)
    s.text(264, ly + 44, "PF", size=8.5, fill=PURPLE, bold=True, family=MONO)
    s.text(284, ly + 44, "part of composite PK and a FK", size=9.5, fill=MUTED)
    crowfoot(s, 486, ly + 41, "r")
    s.text(510, ly + 44, "“many” end", size=9.5, fill=MUTED)
    one_tick(s, 600, ly + 41, "h")
    s.text(610, ly + 44, "“one” end", size=9.5, fill=MUTED)
    s.line(690, ly + 41, 718, ly + 41, GREEN, 1.3, dash="5 4")
    s.text(726, ly + 44, "evaluation-order constraint, not a foreign key",
           size=9.5, fill=MUTED)

    s.text(56, ly + 70,
           "Design notes:  (1) domain_reversed turns “block every subdomain of X” into "
           "an indexed prefix scan instead of a table scan — the key to meeting NFR-01.  "
           "(2) Expired indicators are deactivated, never deleted, so a past block stays "
           "explainable.  (3) indicator_source keeps provenance, so deduplication never "
           "loses the question “which feed said so?”.",
           size=9.5, fill=MUTED)

    path = os.path.join(OUT, "er_diagram.svg")
    s.save(path, dpi=150)
    return path


# ---------------------------------------------------------------------------
# DDL
# ---------------------------------------------------------------------------
def build_sql():
    L: list[str] = []
    a = L.append
    a("-- ---------------------------------------------------------------------------")
    a("-- DNS Filtering Service — Threat Intelligence Feed & Dashboard storage schema")
    a("--")
    a("-- Project : Domain Name Server (DNS) Filtering Service using Threat")
    a("--           Intelligence Feeds and AI/ML Techniques  (BTCS706N, SVIIT)")
    a("-- Task    : DNSF-2 / PLAN-W09-G — storage concept")
    a("-- Owner   : Gayatri Patil — Threat Intelligence & Dashboard Lead")
    a("-- Version : 1.0 (draft for guide review)")
    a("-- Dialect : SQLite 3. PostgreSQL notes are inline where the two differ.")
    a("--")
    a("-- GENERATED FILE — edit tools/build_storage.py and re-run:")
    a("--     python3 tools/build_storage.py")
    a("--")
    a("-- Status  : this schema is a DESIGN artifact. It has not yet been created,")
    a("--           populated or performance-tested against a real workload.")
    a("-- ---------------------------------------------------------------------------")
    a("")
    a("PRAGMA foreign_keys = ON;")
    a("PRAGMA journal_mode = WAL;   -- dashboard reads must not block resolver writes")
    a("")
    a("-- Timestamps are ISO-8601 UTC strings ('2026-10-06T14:22:41.117Z').")
    a("-- Rationale: SQLite has no native datetime; ISO-8601 sorts lexicographically,")
    a("-- so range scans on an ordinary index behave correctly.")
    a("-- PostgreSQL: use TIMESTAMPTZ and replace INTEGER PRIMARY KEY AUTOINCREMENT")
    a("-- with GENERATED ALWAYS AS IDENTITY; booleans become BOOLEAN.")
    a("")

    for e in ENTITIES:
        a("-- ---------------------------------------------------------------------------")
        for line in _wrap(e.purpose, 74):
            a(f"-- {line}")
        a("-- ---------------------------------------------------------------------------")
        a(f"CREATE TABLE IF NOT EXISTS {e.name} (")
        width = max(len(c.name) for c in e.cols)
        twidth = max(len(c.sql_type) for c in e.cols)
        body = []
        for c in e.cols:
            seg = f"    {c.name:<{width}}  {c.sql_type:<{twidth}}"
            if c.constraints:
                seg += f"  {c.constraints}"
            body.append((seg.rstrip(), c.note))
        for tc in e.table_constraints:
            body.append((f"    {tc}", ""))
        for i, (seg, note) in enumerate(body):
            comma = "," if i < len(body) - 1 else ""
            if note:
                a(f"{seg}{comma}  -- {note}")
            else:
                a(f"{seg}{comma}")
        a(");")
        for iname, idef in e.indexes:
            a(f"CREATE INDEX IF NOT EXISTS {iname} ON {idef};")
        a("")

    a("-- ---------------------------------------------------------------------------")
    a("-- Views consumed by the dashboard")
    a("-- ---------------------------------------------------------------------------")
    for vname, vdesc, vsql in VIEWS:
        for line in _wrap(vdesc, 74):
            a(f"-- {line}")
        a(f"CREATE VIEW IF NOT EXISTS {vname} AS")
        a(vsql + ";")
        a("")

    a("-- ---------------------------------------------------------------------------")
    a("-- Retention (FEED-12 / DASH-11)")
    a("--   query_log is the only table that grows without bound. At an assumed")
    a("--   200 queries/s a lab day is ~17 M rows, so the deployed system must run a")
    a("--   nightly job that (a) rolls rows older than N days into a daily summary")
    a("--   table and (b) deletes the raw rows. N is a configuration value; the")
    a("--   project default is 30 days. This has NOT yet been measured — the figure")
    a("--   is an estimate used for sizing only.")
    a("-- ---------------------------------------------------------------------------")
    a("")
    a("-- Example of the single hot-path lookup the resolver performs (FEED-11).")
    a("-- Allowlist first, then an exact match, then parent-domain suffix matching")
    a("-- via the reversed-domain prefix index.")
    a("--")
    a("--   SELECT id, threat_type, confidence")
    a("--   FROM   v_active_indicator")
    a("--   WHERE  domain_reversed = :reversed")
    a("--      OR (:reversed GLOB domain_reversed || '.*' AND match_subdomains = 1)")
    a("--   ORDER  BY length(domain_reversed) DESC")
    a("--   LIMIT  1;")

    path = os.path.join(OUT, "schema.sql")
    os.makedirs(OUT, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return path


def _wrap(text: str, width: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines


def main():
    os.makedirs(OUT, exist_ok=True)
    er = build_er()
    sql = build_sql()
    print(f"  {os.path.basename(er)} + er_diagram.png")
    print(f"  {os.path.basename(sql)}")
    print(f"\n{len(ENTITIES)} entities, {len(RELATIONS)} relationships, "
          f"{len(VIEWS)} views -> {OUT}")


if __name__ == "__main__":
    main()
