-- =========================================================================
-- query_log amendments — PROPOSAL, NOT APPLIED
--
-- Task:   PLAN-W09-S (DNSF-3) — resolver SRS and conceptual architecture
-- Owner:  Saksham Pathak — DNS Backend & Integration Lead
-- Date:   18 October 2026
--
-- This file proposes the changes to query_log that the resolver needs in
-- order to log a decision correctly. It is a separate file on purpose:
-- docs/design/storage/schema.sql is the store owner's artefact and has
-- NOT been edited. Nothing here has been run against a live database.
--
-- Contract:  Appendix B.1 of docs/SRS/SRS_Resolver_v1.0.md (L5).
-- Status:    Unsigned. The store owner (Gayatri Patil) and the detection
--            owner (Abhishek Kumrawat) have not yet agreed these
--            amendments. Applying this file before that happens would
--            change a schema that two other components read from.
--
-- Target:    SQLite (the dialect used by docs/design/storage/schema.sql).
-- =========================================================================

-- ---------------------------------------------------------------------
-- SECTION 0 — guard
--
-- This file is a proposal, and it is written so that running it by
-- accident fails instead of changing anything. The gate below aborts the
-- script unless the operator has deliberately armed it, which takes one
-- extra statement and is the only way past it:
--
--   sqlite3 -bail db.sqlite
--   sqlite> PRAGMA user_version = 42;
--   sqlite> .read schema_resolver_amendments.sql
--
-- The -bail flag matters: without it the sqlite3 command line carries on
-- past a failing statement and the amendments would be applied after the
-- gate had already failed. A Python driver (sqlite3.Connection.executescript)
-- stops at the first error on its own.
--
-- The file resets user_version to 0 as it passes the gate, so it cannot be
-- run twice by accident either.
-- ---------------------------------------------------------------------

DROP TABLE IF EXISTS _amendment_gate;  -- harmless; a previous failed run may have left it
CREATE TEMP TABLE _amendment_gate (armed INTEGER NOT NULL CHECK (armed = 1));
INSERT INTO _amendment_gate(armed)
SELECT CASE WHEN (SELECT user_version FROM pragma_user_version) = 42
       THEN 1 ELSE 0 END;  -- ABORTS unless the file has been armed
DROP TABLE _amendment_gate;
PRAGMA user_version = 0;

-- ---------------------------------------------------------------------
-- SECTION A — additive changes
--
-- These are safe to apply to a populated table. Each new column is
-- nullable or carries a default, so existing rows stay valid.
-- ---------------------------------------------------------------------

-- A.1  L5-A1 — record the RCODE the client actually received.
--      upstream_rcode is NULL on every blocked query, because a blocked
--      name never reaches an upstream. Without this column the log
--      cannot say what the client was given.
ALTER TABLE query_log ADD COLUMN rcode TEXT;

-- A.2  L5-A2 — split the cache state out of reason_code.
--      reason_code keeps its original meaning (why the decision was
--      taken). cache_state records how the answer was obtained, so that
--      a blocked answer served from the cache is representable.
ALTER TABLE query_log ADD COLUMN cache_state TEXT;

-- A.3  L5-A3 — record the query class. A DNS query carries a class;
--      without it an IN query and a CH query are indistinguishable.
ALTER TABLE query_log ADD COLUMN qclass TEXT;

-- A.4  L5-A6 — record which upstream produced the answer.
--      NULL when the answer came from the cache.
ALTER TABLE query_log ADD COLUMN upstream TEXT;

-- ---------------------------------------------------------------------
-- SECTION B — backfill
--
-- The new columns are backfilled from what the old columns already
-- contain, so that historical rows are not left NULL. The cache_state
-- backfill reads the one reason_code value that described the cache
-- rather than the decision, which is the ambiguity L5-A2 removes.
-- ---------------------------------------------------------------------

UPDATE query_log SET cache_state = 'hit'  WHERE reason_code = 'cache_hit';
UPDATE query_log SET cache_state = 'miss' WHERE cache_state IS NULL;
UPDATE query_log SET qclass    = 'IN'   WHERE qclass IS NULL;
UPDATE query_log SET upstream  = NULL  WHERE upstream IS NULL;

-- Rows written before the migration have no client-facing RCODE, because
-- it was never recorded. They are left NULL rather than guessed, and
-- the dashboard must treat NULL rcode as 'not recorded' rather than as
-- NOERROR.

-- ---------------------------------------------------------------------
-- SECTION C — changes that SQLite cannot make with ALTER TABLE
--
-- C.1  L5-A4 — protect the log from the foreign key.
--
--      The proposed schema says ON DELETE SET NULL. IF-2 in the feed /
--      dashboard SRS says the log is append-only. SET NULL means that
--      deleting an indicator rewrites historical log rows, which
--      contradicts the contract and destroys the audit trail.
--
--      SQLite cannot change a foreign key action in place, so the table
--      has to be rebuilt. The block below is the standard SQLite
--      table-rebuild procedure, specialised to this table.
--
--      Two things depend on query_log and have to be dropped before the
--      rebuild and recreated after it: the four query_log indexes, and
--      the dashboard view v_blocked_by_source_ip. SQLite refuses the
--      DROP while the view exists, because the view's schema cannot be
--      re-parsed once the table it selects from has gone. That refusal
--      is not a guess — it is what the first attempt at this rebuild
--      actually did, in tools/check_resolver_amendments.py, before the
--      view and the indexes were added to the procedure.
--
--      The block is commented out. Uncomment it, or paste it into a
--      SQLite client, and run it against a COPY of the database first.
--      The dry-run script applies exactly this block; it does not run a
--      hand-written approximation of it.
--
--      >>> BEGIN EXECUTABLE
--      PRAGMA foreign_keys=OFF;
--      BEGIN TRANSACTION;
--
--      DROP VIEW IF EXISTS v_blocked_by_source_ip;
--      DROP INDEX IF EXISTS idx_qlog_ts;
--      DROP INDEX IF EXISTS idx_qlog_client_ts;
--      DROP INDEX IF EXISTS idx_qlog_action_ts;
--      DROP INDEX IF EXISTS idx_qlog_qname;
--
--      CREATE TABLE query_log_new (
--          id                    INTEGER  PRIMARY KEY AUTOINCREMENT,
--          ts                    TEXT     NOT NULL,
--          client_ip             TEXT     NOT NULL,
--          qname                 TEXT     NOT NULL,
--          qtype                 TEXT     NOT NULL,
--          transport             TEXT     NOT NULL CHECK (transport IN ('udp','tcp','dot','doh','dtls')),
--          action                TEXT     NOT NULL CHECK (action IN ('allowed','blocked')),
--          reason_code           TEXT     NOT NULL,
--          matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE RESTRICT,
--          model_name            TEXT,
--          model_score           REAL,
--          latency_ms            REAL     NOT NULL,
--          upstream_rcode        TEXT,
--          rcode                 TEXT,
--          cache_state           TEXT,
--          qclass                TEXT,
--          upstream              TEXT
--      );
--      INSERT INTO query_log_new SELECT id, ts, client_ip, qname, qtype,
--          transport, action, reason_code, matched_indicator_id,
--          model_name, model_score, latency_ms, upstream_rcode,
--          rcode, cache_state, qclass, upstream FROM query_log;
--      DROP TABLE query_log;
--      ALTER TABLE query_log_new RENAME TO query_log;
--
--      CREATE INDEX IF NOT EXISTS idx_qlog_ts ON query_log(ts DESC);
--      CREATE INDEX IF NOT EXISTS idx_qlog_client_ts ON query_log(client_ip, ts DESC);
--      CREATE INDEX IF NOT EXISTS idx_qlog_action_ts ON query_log(action, ts DESC);
--      CREATE INDEX IF NOT EXISTS idx_qlog_qname ON query_log(qname);
--
--      CREATE VIEW IF NOT EXISTS v_blocked_by_source_ip AS
--      SELECT client_ip,
--             COUNT(*)                                   AS queries,
--             SUM(CASE WHEN action='blocked' THEN 1 END) AS blocked,
--             COUNT(DISTINCT CASE WHEN action='blocked' THEN qname END) AS distinct_bad,
--             MIN(ts) AS first_seen,
--             MAX(ts) AS last_seen
--      FROM   query_log
--      GROUP  BY client_ip;
--
--      PRAGMA foreign_key_check;
--      COMMIT;
--      PRAGMA foreign_keys=ON;
--      <<< END EXECUTABLE

--      C.2  L5-A7 — the transport CHECK constraint.
--
--      The proposed enum is ('udp','tcp','dot','doh','dtls'). The project
--      scope is UDP, DTLS and DoH. 'dot' is retained as a reserved
--      value rather than removed, because another workstream has
--      already written against it, and it is recorded here as
--      reserved and out of scope for v1.0. No change to the CHECK is
--      required; the note is the deliverable.

--      C.3  L5-A5 — the normalisation rule.
--
--      norm_qname(q) = lowercase(q), strip the trailing dot, convert to
--      punycode (IDNA A-label) if it is not already.
--
--      This is a definition, not SQL. It has to be written down once and
--      used by the resolver, the feed subsystem and the log writer, or a
--      match will succeed in one component and fail to join in another.
--      SQLite has no portable built-in for it; the resolver implements
--      it once and every writer calls it.

-- SECTION D — indexes for the new columns
--
-- The dashboard's blocked-query view filters on action and reason_code
-- and groups by client, so both of the existing query_log indexes are
-- too coarse for it.
-- ---------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS idx_qlog_action_reason ON query_log(action, reason_code, ts DESC);
CREATE INDEX IF NOT EXISTS idx_qlog_client_rcode  ON query_log(client_ip, rcode, ts DESC);

-- ---------------------------------------------------------------------
-- SECTION E — verification queries
--
-- Run these after the migration. The expected results are stated beside
-- them so that a reviewer can check the outcome rather than trust it.
-- ---------------------------------------------------------------------

-- E.1  Every row now has a cache_state. Expected: 0 rows.
-- SELECT COUNT(*) FROM query_log WHERE cache_state IS NULL;

-- E.2  Every row now has a qclass. Expected: 0 rows.
-- SELECT COUNT(*) FROM query_log WHERE qclass IS NULL;

-- E.3  Blocked rows that reached an upstream. Expected: 0 rows.
--      A blocked name is refused before stage 4, so upstream_rcode must
--      be NULL for every blocked row.
-- SELECT COUNT(*) FROM query_log
--   WHERE action = 'blocked' AND upstream_rcode IS NOT NULL;

-- E.4  Blocked rows that never recorded a client RCODE. Expected: 0
--      rows once the resolver is live. Non-zero before the migration,
--      because the column did not exist.
-- SELECT COUNT(*) FROM query_log
--   WHERE action = 'blocked' AND rcode IS NULL;

-- E.5  Rows whose model fields are inconsistent with IF-3.
--      Expected: 0 rows. A row must carry both model_name and
--      model_score, or neither.
-- SELECT COUNT(*) FROM query_log
--   WHERE (model_name IS NULL) <> (model_score IS NULL);

-- E.6  Model scores outside the contract range. Expected: 0 rows.
--      L6 requires score in [0,1].
-- SELECT COUNT(*) FROM query_log
--   WHERE model_score IS NOT NULL AND (model_score < 0 OR model_score > 1);

-- E.7  The foreign key still protects history. Expected: the delete
--      below FAILS with a foreign key constraint error. If it succeeds,
--      the ON DELETE RESTRICT change was not applied.
-- DELETE FROM indicator WHERE id = (SELECT MIN(id) FROM indicator);

-- ---------------------------------------------------------------------
-- SECTION F — status
--
-- Not applied.  Not signed.  Not verified.
--
-- The resolver is blocked on this until L5 is agreed. The three things
-- that have to happen, in order:
--
--   1. The store owner confirms that the rebuild in Section C is
--      acceptable, and that RESTRICT is compatible with the indicator
--      retention job.
--   2. The guide confirms the normalisation rule in C.3 as the single
--      definition to be used by every writer.
--   3. The store owner applies Sections A, B, D and (if agreed) C
--      against a copy, runs Section E, and records the results.
--
-- Until step 3 has happened and the results of Section E have been
-- recorded, the query_log contract is not closed, and the resolver
-- cannot be coded against it. See the limitations in
-- docs/SRS/SRS_Resolver_v1.0.md §9.
-- =========================================================================
