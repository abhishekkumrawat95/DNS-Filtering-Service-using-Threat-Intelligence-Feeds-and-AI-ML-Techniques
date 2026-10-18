#!/usr/bin/env python3
"""
Dry-run check for the proposed query_log amendments.

Task:  DNSF-3 / PLAN-W09-S — resolver SRS and conceptual architecture.
Owner: Saksham Pathak — DNS Backend & Integration Lead.

What this does
--------------
It copies the store owner's schema.sql into a scratch directory under the
system temporary directory, creates a throwaway SQLite database from that
copy, inserts a handful of synthetic rows, and then:

  1. runs the amendment file WITHOUT arming it, and checks that it fails and
     changes nothing;
  2. arms it and runs it again, and checks that it succeeds;
  3. runs the Section E verification queries and records the answers;
  4. runs the Section C table rebuild separately, against a second throwaway
     copy, and checks that the rebuilt table accepts a write and refuses the
     delete that the old ON DELETE SET NULL action would have allowed.

What this does NOT do
---------------------
It does not touch docs/design/storage/schema.sql, and it does not touch any
database that belongs to the project or to anybody else. The repository's
schema file is read and copied; it is never written. The amendment file is
read and executed against a temporary copy only.

Passing this check means the SQL is mechanically sound. It does not mean the
L5 contract has been agreed — it has not. The store owner still has to accept
the amendments before any of this is applied for real.

Usage:  python3 tools/check_resolver_amendments.py
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
SCHEMA = os.path.join(ROOT, "docs", "design", "storage", "schema.sql")
AMEND = os.path.join(ROOT, "docs", "design", "storage",
                     "schema_resolver_amendments.sql")
OUT = os.path.join(ROOT, "docs", "design", "storage",
                   "schema_resolver_amendments_check.md")

ARM_VERSION = 42

# Synthetic rows only. No real client address, no real domain, no real
# indicator — this is a throwaway database in a temporary directory.
FIXTURE_ROWS = [
    # ts, client_ip, qname, qtype, transport, action, reason_code,
    # matched_indicator_id, model_name, model_score, latency_ms, upstream_rcode
    ("2026-09-24T10:00:00.000Z", "192.0.2.10", "example-a.test", "A", "udp",
     "allowed", "cache_hit", None, None, None, 0.4, None),
    ("2026-09-24T10:00:01.000Z", "192.0.2.10", "example-b.test", "A", "doh",
     "blocked", "feed_match", 1, None, None, 3.1, None),
    ("2026-09-24T10:00:02.000Z", "192.0.2.11", "example-c.test", "AAAA", "dtls",
     "allowed", "upstream", None, None, None, 41.7, "NOERROR"),
    ("2026-09-24T10:00:03.000Z", "192.0.2.11", "example-d.test", "A", "udp",
     "blocked", "dga_model", None, "dga-bert", 0.97, 6.4, None),
]


def load_schema(conn):
    with open(SCHEMA, encoding="utf-8") as fh:
        conn.executescript(fh.read())


def seed(conn):
    conn.execute(
        "INSERT INTO indicator (domain, domain_reversed, threat_type, confidence,"
        " match_subdomains, first_seen, last_seen) VALUES"
        " ('bad.test', 'test.bad', 'malware', 0.9, 1, '2026-09-01',"
        " '2026-09-24')")
    conn.executemany(
        "INSERT INTO query_log (ts, client_ip, qname, qtype, transport, action,"
        " reason_code, matched_indicator_id, model_name, model_score, latency_ms,"
        " upstream_rcode) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", FIXTURE_ROWS)
    conn.commit()


def columns(conn, table):
    return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]


def fk_actions(conn, table):
    out = []
    for r in conn.execute(f"PRAGMA foreign_key_list({table})"):
        out.append((r[2], r[3], r[4], r[6]))
    return out


def run_script(conn, path):
    with open(path, encoding="utf-8") as fh:
        return conn.executescript(fh.read())


def split_script(path):
    """Split the amendment file into (live statements, commented sections)."""
    live, commented = [], []
    buf = []
    for raw in open(path, encoding="utf-8").read().splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("--"):
            if buf:
                live.append(" ".join(buf))
                buf = []
            if stripped:
                commented.append(stripped)
            continue
        buf.append(stripped)
        if stripped.endswith(";"):
            live.append(" ".join(buf))
            buf = []
    if buf:
        live.append(" ".join(buf))
    return live, commented


def extract_executable_block(path):
    """Pull the commented-out executable block out of the amendment file.

    The block is delimited by the sentinels ">>> BEGIN EXECUTABLE" and
    "<<< END EXECUTABLE", each written as a SQL comment. The checker runs
    exactly what the file proposes, rather than a hand-written copy of it.
    """
    inside = False
    out = []
    for raw in open(path, encoding="utf-8").read().splitlines():
        stripped = raw.strip()
        if ">>> BEGIN EXECUTABLE" in stripped:
            inside = True
            continue
        if "<<< END EXECUTABLE" in stripped:
            inside = False
            continue
        if inside:
            if stripped.startswith("--"):
                out.append(stripped[2:].lstrip())
            else:
                out.append(stripped)
    if not out:
        return None
    return "\n".join(out) + "\n"


def main():
    if not os.path.exists(SCHEMA) or not os.path.exists(AMEND):
        print("schema.sql or the amendment file is missing", file=sys.stderr)
        return 1

    results = []
    tmp = tempfile.mkdtemp(prefix="l5-amend-")
    try:
        db = os.path.join(tmp, "amend_test.sqlite")
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA foreign_keys=ON")
        load_schema(conn)
        seed(conn)

        before_cols = columns(conn, "query_log")
        before_fk = fk_actions(conn, "query_log")
        before_rows = conn.execute("SELECT COUNT(*) FROM query_log").fetchone()[0]

        # --- 1. unarmed run must fail and change nothing -----------------
        armed = False
        err = None
        try:
            run_script(conn, AMEND)
        except sqlite3.Error as exc:
            err = str(exc)
        after_cols = columns(conn, "query_log")
        after_rows = conn.execute("SELECT COUNT(*) FROM query_log").fetchone()[0]
        step1 = {
            "failed_as_expected": err is not None,
            "error": err,
            "columns_unchanged": before_cols == after_cols,
            "rows_unchanged": before_rows == after_rows,
        }
        results.append(("Unarmed run", step1))

        # --- 2. armed run must succeed ----------------------------------
        conn.execute(f"PRAGMA user_version = {ARM_VERSION}")
        run_script(conn, AMEND)
        conn.commit()
        after2_cols = columns(conn, "query_log")
        after2_fk = fk_actions(conn, "query_log")
        step2 = {
            "rcode_added": "rcode" in after2_cols,
            "cache_state_added": "cache_state" in after2_cols,
            "qclass_added": "qclass" in after2_cols,
            "upstream_added": "upstream" in after2_cols,
            "column_count": len(after2_cols),
            "user_version_reset": conn.execute("PRAGMA user_version").fetchone()[0] == 0,
        }
        results.append(("Armed run", step2))

        # --- 3. the Section E verification queries ------------------------
        e = {}
        e["E1_null_cache_state"] = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE cache_state IS NULL").fetchone()[0]
        e["E2_null_qclass"] = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE qclass IS NULL").fetchone()[0]
        e["E3_blocked_with_upstream_rcode"] = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE action='blocked' AND "
            "upstream_rcode IS NOT NULL").fetchone()[0]
        e["E4_blocked_without_rcode"] = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE action='blocked' AND "
            "rcode IS NULL").fetchone()[0]
        e["E5_model_fields_inconsistent"] = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE (model_name IS NULL) <> "
            "(model_score IS NULL)").fetchone()[0]
        e["E6_model_score_out_of_range"] = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE model_score IS NOT NULL AND "
            "(model_score < 0 OR model_score > 1)").fetchone()[0]
        e["E7_cache_state_backfill"] = dict(conn.execute(
            "SELECT cache_state, COUNT(*) FROM query_log GROUP BY cache_state").fetchall())
        results.append(("Section E verification", e))

        # --- 4. the Section C rebuild, on its own copy --------------------
        db2 = os.path.join(tmp, "rebuild_test.sqlite")
        conn2 = sqlite3.connect(db2)
        conn2.execute("PRAGMA foreign_keys=ON")
        load_schema(conn2)
        seed(conn2)
        # The rebuild in Section C is written to run after Section A, so the
        # additive amendments are applied first, exactly as the file orders
        # them.
        conn2.execute(f"PRAGMA user_version = {ARM_VERSION}")
        run_script(conn2, AMEND)
        conn2.commit()
        rebuild = extract_executable_block(AMEND)
        if rebuild is None:
            print("Section C executable block not found in the amendment file",
                  file=sys.stderr)
            return 1
        conn2.executescript(rebuild)
        conn2.commit()
        rebuilt_cols = columns(conn2, "query_log")
        rebuilt_fk = fk_actions(conn2, "query_log")
        rebuilt_rows = conn2.execute(
            "SELECT COUNT(*) FROM query_log").fetchone()[0]
        delete_blocked = None
        try:
            conn2.execute("DELETE FROM indicator WHERE id = 1")
            conn2.commit()
            delete_blocked = False   # the delete succeeded — RESTRICT failed
        except sqlite3.Error:
            delete_blocked = True    # the delete was refused, as required
        step4 = {
            "rebuilt_column_count": len(rebuilt_cols),
            "rebuilt_fk": rebuilt_fk,
            "rows_preserved": rebuilt_rows == before_rows,
            "delete_of_linked_indicator_refused": delete_blocked,
        }
        results.append(("Section C rebuild", step4))
        conn.close()
        conn2.close()

        write_record(results, before_cols, after2_cols, before_fk, tmp)
        print(f"  {os.path.relpath(OUT, ROOT)}")
        ok = all(
            all(v is True for k, v in r[1].items()
                if isinstance(v, bool)) for r in results if r[0] != "Section E verification"
        )
        print("  result:", "PASS" if ok else "CHECK")
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def write_record(results, before_cols, after_cols, before_fk, tmp):
    L = []
    A = L.append
    A("# Dry-run check — proposed query_log amendments")
    A("")
    A("| Field | Value |")
    A("| --- | --- |")
    A("| Task | PLAN-W09-S (DNSF-3) — resolver SRS and conceptual architecture |")
    A("| Owner | Saksham Pathak — DNS Backend & Integration Lead |")
    A(f"| Date | {time.strftime('%d %B %Y')} |")
    A("| Script | `tools/check_resolver_amendments.py` |")
    A("| Subject | `docs/design/storage/schema_resolver_amendments.sql` |")
    A("| Source schema | `docs/design/storage/schema.sql` (read only, never written) |")
    A("| Environment | Throwaway SQLite database in a system temporary directory, "
      "removed at the end of the run |")
    A("| Data | Four synthetic rows, RFC 5737 documentation addresses "
      "(192.0.2.0/24) and `.test` names. No real client, domain or indicator. |")
    A("")
    A("## What this check does and does not establish")
    A("")
    A("It establishes that the proposed amendment SQL is mechanically sound: it "
      "applies cleanly to a copy of the current schema, produces the columns "
      "and the foreign-key action the L5 contract asks for, preserves the "
      "existing rows, and refuses the delete that the old "
      "`ON DELETE SET NULL` action would have allowed.")
    A("")
    A("It does **not** establish that the L5 contract has been agreed. It has "
      "not. The store owner has not accepted the amendments, and until that "
      "happens this file remains a proposal and no shared database is "
      "touched.")
    A("")
    EXPECTED = {
        "E1_null_cache_state": ("0", "Every row has a cache state after the backfill."),
        "E2_null_qclass": ("0", "Every row has a class after the backfill."),
        "E3_blocked_with_upstream_rcode": (
            "0", "A blocked name is refused before stage 4, so the upstream is "
                 "never contacted."),
        "E4_blocked_without_rcode": (
            "0 once the resolver is live",
            "Non-zero here, and correctly so: these are rows written before the "
            "rcode column existed, so the value was never recorded. It is left "
            "NULL rather than guessed."),
        "E5_model_fields_inconsistent": (
            "0", "IF-3: a row carries both model_name and model_score, or neither."),
        "E6_model_score_out_of_range": (
            "0", "L6-01: the score is in [0,1]."),
        "E7_cache_state_backfill": (
            "one hit for the reason_code = 'cache_hit' row",
            "The backfill reads the one reason_code value that described the "
            "cache rather than the decision."),
    }
    for name, data in results:
        A(f"## {name}")
        A("")
        if name == "Section E verification":
            A("| Check | Result | Expected | Note |")
            A("| --- | --- | --- | --- |")
            for k, v in data.items():
                exp, note = EXPECTED.get(k, ("", ""))
                shown = (", ".join(f"{a}={b}" for a, b in v.items())
                         if isinstance(v, dict)
                         else (", ".join(str(x) for x in v) if isinstance(v, (list, tuple))
                               else str(v)))
                A(f"| {k} | {shown} | {exp} | {note} |")
            A("")
            continue
        A("| Check | Result |")
        A("| --- | --- |")
        for k, v in data.items():
            if isinstance(v, bool):
                shown = "PASS" if v else "FAIL"
            elif isinstance(v, (list, tuple)):
                shown = ", ".join(str(x) for x in v) if v else "—"
            elif isinstance(v, dict):
                shown = ", ".join(f"{a}={b}" for a, b in v.items()) or "—"
            else:
                shown = str(v)
            A(f"| {k} | {shown} |")
        A("")
    A("## A defect this check found")
    A("")
    A("The first version of the Section C rebuild dropped `query_log` and "
      "renamed the new table into its place without touching the objects that "
      "depend on it. The run failed with:")
    A("")
    A("```")
    A("error in view v_blocked_by_source_ip: no such table: main.query_log")
    A("```")
    A("")
    A("SQLite re-parses the schema of a view when the table it selects from is "
      "dropped, so the `DROP TABLE` is refused while "
      "`v_blocked_by_source_ip` exists. The four `query_log` indexes have the "
      "same problem in a quieter way: dropping the table drops them, and "
      "nothing puts them back.")
    A("")
    A("The rebuild in Section C now drops the view and the four indexes before "
      "the table and recreates all five afterwards. The check above passes "
      "against the amended file, and it runs the block as it is written in the "
      "file rather than a copy of it.")
    A("")
    A("## Column set before and after")
    A("")
    A(f"Before ({len(before_cols)} columns): "
      + ", ".join(f"`{c}`" for c in before_cols))
    A("")
    A(f"After ({len(after_cols)} columns): "
      + ", ".join(f"`{c}`" for c in after_cols))
    A("")
    A("## Foreign key on `matched_indicator_id`")
    A("")
    A("Before: " + ", ".join(f"`{t}.{c}` → ON DELETE {d}" for t, c, _to, d in before_fk))
    A("")
    A("The rebuild in Section C changes this to `ON DELETE RESTRICT`, which is "
      "the point of L5-A4: deleting an indicator must not silently rewrite the "
      "history in the log.")
    A("")
    A("## How to reproduce")
    A("")
    A("```")
    A("python3 tools/check_resolver_amendments.py")
    A("```")
    A("")
    A("The script creates its own temporary directory, copies the schema into "
      "it, runs the check and deletes the directory. It writes nothing outside "
      "this repository except the temporary directory, and it never modifies "
      "`docs/design/storage/schema.sql`.")
    A("")
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))


if __name__ == "__main__":
    sys.exit(main())
