-- ---------------------------------------------------------------------------
-- DNS Filtering Service — Threat Intelligence Feed & Dashboard storage schema
--
-- Project : Domain Name Server (DNS) Filtering Service using Threat
--           Intelligence Feeds and AI/ML Techniques  (BTCS706N, SVIIT)
-- Task    : DNSF-2 / PLAN-W09-G — storage concept
-- Owner   : Gayatri Patil — Threat Intelligence & Dashboard Lead
-- Version : 1.0 (draft for guide review)
-- Dialect : SQLite 3. PostgreSQL notes are inline where the two differ.
--
-- GENERATED FILE — edit tools/build_storage.py and re-run:
--     python3 tools/build_storage.py
--
-- Status  : this schema is a DESIGN artifact. It has not yet been created,
--           populated or performance-tested against a real workload.
-- ---------------------------------------------------------------------------

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;   -- dashboard reads must not block resolver writes

-- Timestamps are ISO-8601 UTC strings ('2026-10-06T14:22:41.117Z').
-- Rationale: SQLite has no native datetime; ISO-8601 sorts lexicographically,
-- so range scans on an ordinary index behave correctly.
-- PostgreSQL: use TIMESTAMPTZ and replace INTEGER PRIMARY KEY AUTOINCREMENT
-- with GENERATED ALWAYS AS IDENTITY; booleans become BOOLEAN.

-- ---------------------------------------------------------------------------
-- One configured source of indicators — a blocklist URL, a TAXII collection,
-- or manual analyst entry.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS feed_source (
    id                  INTEGER  PRIMARY KEY AUTOINCREMENT,
    name                TEXT     NOT NULL UNIQUE,  -- stable slug, e.g. 'phishing-feed'
    kind                TEXT     NOT NULL CHECK (kind IN ('domain_list','hosts','csv','stix_taxii','manual')),
    url                 TEXT,  -- NULL for kind='manual'
    licence_note        TEXT     NOT NULL DEFAULT '',  -- FEED-13: permission/licence evidence
    enabled             INTEGER  NOT NULL DEFAULT 1,
    refresh_interval_s  INTEGER  NOT NULL DEFAULT 21600,
    default_ttl_s       INTEGER,  -- used when a feed gives no expiry
    last_sync_at        TEXT,  -- ISO-8601 UTC
    last_status         TEXT     NOT NULL DEFAULT 'never'
);
CREATE INDEX IF NOT EXISTS idx_feed_source_enabled ON feed_source(enabled);

-- ---------------------------------------------------------------------------
-- Junction: which feeds contributed this indicator. Keeping provenance is
-- what makes deduplication safe.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS indicator_source (
    indicator_id  INTEGER  NOT NULL REFERENCES indicator(id) ON DELETE CASCADE,
    source_id     INTEGER  NOT NULL REFERENCES feed_source(id) ON DELETE CASCADE,
    external_id   TEXT,  -- the feed's own identifier
    stix_id       TEXT,  -- e.g. indicator--<uuid> for TAXII sources
    confidence    REAL,  -- as asserted by THIS source
    added_at      TEXT     NOT NULL,
    PRIMARY KEY (indicator_id, source_id)
);
CREATE INDEX IF NOT EXISTS idx_indsrc_source ON indicator_source(source_id);

-- ---------------------------------------------------------------------------
-- One normalised malicious domain, deduplicated across every source that
-- reported it.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS indicator (
    id                INTEGER  PRIMARY KEY AUTOINCREMENT,
    domain            TEXT     NOT NULL UNIQUE,  -- normalised: lowercase, no trailing dot, punycode
    domain_reversed   TEXT     NOT NULL,  -- 'com.example.www' — makes suffix match a prefix scan
    threat_type       TEXT     NOT NULL DEFAULT 'unknown',
    confidence        REAL     NOT NULL DEFAULT 0.5 CHECK (confidence BETWEEN 0 AND 1),  -- max across sources
    match_subdomains  INTEGER  NOT NULL DEFAULT 1,
    first_seen        TEXT     NOT NULL,
    last_seen         TEXT     NOT NULL,  -- last time any feed reconfirmed it
    valid_from        TEXT,
    valid_until       TEXT,  -- NULL = no expiry declared
    is_active         INTEGER  NOT NULL DEFAULT 1  -- FEED-06: expired rows stay for audit
);
CREATE INDEX IF NOT EXISTS idx_indicator_reversed ON indicator(domain_reversed);
CREATE INDEX IF NOT EXISTS idx_indicator_active ON indicator(is_active, valid_until);
CREATE INDEX IF NOT EXISTS idx_indicator_threat ON indicator(threat_type);

-- ---------------------------------------------------------------------------
-- One row per resolver decision. This single table drives the whole
-- dashboard, including source-IP attribution.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS query_log (
    id                    INTEGER  PRIMARY KEY AUTOINCREMENT,
    ts                    TEXT     NOT NULL,  -- ISO-8601 UTC, millisecond precision
    client_ip             TEXT     NOT NULL,  -- DASH-04 attribution key
    qname                 TEXT     NOT NULL,  -- normalised query name
    qtype                 TEXT     NOT NULL,  -- A / AAAA / TXT / MX / …
    transport             TEXT     NOT NULL CHECK (transport IN ('udp','tcp','dot','doh','dtls')),
    action                TEXT     NOT NULL CHECK (action IN ('allowed','blocked')),
    reason_code           TEXT     NOT NULL,  -- cache_hit | allowlist | feed_match | dga_model | tunnel_model | policy | upstream
    matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE SET NULL,
    model_name            TEXT,  -- NULL when no model ran
    model_score           REAL,
    latency_ms            REAL     NOT NULL,  -- NFR-01 evidence
    upstream_rcode        TEXT
);
CREATE INDEX IF NOT EXISTS idx_qlog_ts ON query_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_qlog_client_ts ON query_log(client_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_qlog_action_ts ON query_log(action, ts DESC);
CREATE INDEX IF NOT EXISTS idx_qlog_qname ON query_log(qname);

-- ---------------------------------------------------------------------------
-- Audit trail of every refresh attempt — the evidence behind the feed-health
-- screen (DASH-06).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS feed_sync_run (
    id             INTEGER  PRIMARY KEY AUTOINCREMENT,
    source_id      INTEGER  NOT NULL REFERENCES feed_source(id) ON DELETE CASCADE,
    started_at     TEXT     NOT NULL,
    finished_at    TEXT,
    status         TEXT     NOT NULL CHECK (status IN ('running','success','failed','skipped')),
    added_count    INTEGER  NOT NULL DEFAULT 0,
    updated_count  INTEGER  NOT NULL DEFAULT 0,
    expired_count  INTEGER  NOT NULL DEFAULT 0,
    http_status    INTEGER,
    error_text     TEXT  -- FEED-10: why it failed
);
CREATE INDEX IF NOT EXISTS idx_syncrun_source ON feed_sync_run(source_id, started_at DESC);

-- ---------------------------------------------------------------------------
-- Analyst overrides. Evaluated BEFORE any blocklist lookup — FEED-07 gives
-- the allowlist absolute precedence.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS allowlist_entry (
    id          INTEGER  PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT     NOT NULL UNIQUE,  -- normalised like indicator.domain
    match_type  TEXT     NOT NULL DEFAULT 'suffix' CHECK (match_type IN ('exact','suffix')),
    scope       TEXT     NOT NULL DEFAULT 'global',  -- 'global' or a client CIDR
    reason      TEXT     NOT NULL,  -- mandatory justification
    created_by  TEXT     NOT NULL,
    created_at  TEXT     NOT NULL,
    expires_at  TEXT,  -- NULL = permanent
    is_active   INTEGER  NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_allowlist_active ON allowlist_entry(is_active, pattern);

-- ---------------------------------------------------------------------------
-- One offline analysis of a PCAP or Zeek TSV capture (DASH-08).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS passive_run (
    id              INTEGER  PRIMARY KEY AUTOINCREMENT,
    source_file     TEXT     NOT NULL,
    kind            TEXT     NOT NULL CHECK (kind IN ('pcap','zeek_tsv')),
    started_at      TEXT     NOT NULL,
    finished_at     TEXT,
    records_parsed  INTEGER  NOT NULL DEFAULT 0,
    flagged_count   INTEGER  NOT NULL DEFAULT 0,
    status          TEXT     NOT NULL DEFAULT 'running'
);

-- ---------------------------------------------------------------------------
-- An aggregated suspicious domain found in one passive run.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS passive_finding (
    id                    INTEGER  PRIMARY KEY AUTOINCREMENT,
    run_id                INTEGER  NOT NULL REFERENCES passive_run(id) ON DELETE CASCADE,
    client_ip             TEXT,
    qname                 TEXT     NOT NULL,
    detection             TEXT     NOT NULL,  -- same reason_code vocabulary
    score                 REAL,
    matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE SET NULL,
    first_ts              TEXT,
    last_ts               TEXT,
    hit_count             INTEGER  NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_finding_run ON passive_finding(run_id);

-- ---------------------------------------------------------------------------
-- Views consumed by the dashboard
-- ---------------------------------------------------------------------------
-- Indicators that are currently enforceable (active and not expired).
CREATE VIEW IF NOT EXISTS v_active_indicator AS
SELECT i.*
FROM   indicator i
WHERE  i.is_active = 1
  AND (i.valid_until IS NULL OR i.valid_until > strftime('%Y-%m-%dT%H:%M:%SZ','now'));

-- Backs the dashboard's source-IP attribution table (DASH-04).
CREATE VIEW IF NOT EXISTS v_blocked_by_source_ip AS
SELECT client_ip,
       COUNT(*)                                   AS queries,
       SUM(CASE WHEN action='blocked' THEN 1 END) AS blocked,
       COUNT(DISTINCT CASE WHEN action='blocked' THEN qname END) AS distinct_bad,
       MIN(ts) AS first_seen,
       MAX(ts) AS last_seen
FROM   query_log
GROUP  BY client_ip;

-- Latest sync outcome per feed, for DASH-06.
CREATE VIEW IF NOT EXISTS v_feed_health AS
SELECT f.id, f.name, f.kind, f.enabled, f.last_sync_at, f.last_status,
       (SELECT COUNT(*) FROM indicator_source s WHERE s.source_id = f.id) AS indicators,
       (SELECT r.status FROM feed_sync_run r WHERE r.source_id = f.id
         ORDER BY r.started_at DESC LIMIT 1) AS latest_run_status
FROM   feed_source f;

-- ---------------------------------------------------------------------------
-- Retention (FEED-12 / DASH-11)
--   query_log is the only table that grows without bound. At an assumed
--   200 queries/s a lab day is ~17 M rows, so the deployed system must run a
--   nightly job that (a) rolls rows older than N days into a daily summary
--   table and (b) deletes the raw rows. N is a configuration value; the
--   project default is 30 days. This has NOT yet been measured — the figure
--   is an estimate used for sizing only.
-- ---------------------------------------------------------------------------

-- Example of the single hot-path lookup the resolver performs (FEED-11).
-- Allowlist first, then an exact match, then parent-domain suffix matching
-- via the reversed-domain prefix index.
--
--   SELECT id, threat_type, confidence
--   FROM   v_active_indicator
--   WHERE  domain_reversed = :reversed
--      OR (:reversed GLOB domain_reversed || '.*' AND match_subdomains = 1)
--   ORDER  BY length(domain_reversed) DESC
--   LIMIT  1;
