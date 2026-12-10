from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from common.domain import normalize_domain, reverse_domain
from common.models import QueryLogRecord, ThreatLookupAction, ThreatLookupReasonCode, ThreatLookupResult

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS feed_source (
    id                  INTEGER  PRIMARY KEY AUTOINCREMENT,
    name                TEXT     NOT NULL UNIQUE,
    kind                TEXT     NOT NULL CHECK (kind IN ('domain_list','hosts','csv','stix_taxii','manual')),
    url                 TEXT,
    licence_note        TEXT     NOT NULL DEFAULT '',
    enabled             INTEGER  NOT NULL DEFAULT 1,
    refresh_interval_s  INTEGER  NOT NULL DEFAULT 21600,
    default_ttl_s       INTEGER,
    last_sync_at        TEXT,
    last_status         TEXT     NOT NULL DEFAULT 'never'
);
CREATE INDEX IF NOT EXISTS idx_feed_source_enabled ON feed_source(enabled);

CREATE TABLE IF NOT EXISTS indicator (
    id                INTEGER  PRIMARY KEY AUTOINCREMENT,
    domain            TEXT     NOT NULL UNIQUE,
    domain_reversed   TEXT     NOT NULL,
    threat_type       TEXT     NOT NULL DEFAULT 'unknown',
    confidence        REAL     NOT NULL DEFAULT 0.5 CHECK (confidence BETWEEN 0 AND 1),
    match_subdomains  INTEGER  NOT NULL DEFAULT 1,
    first_seen        TEXT     NOT NULL,
    last_seen         TEXT     NOT NULL,
    valid_from        TEXT,
    valid_until       TEXT,
    is_active         INTEGER  NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_indicator_reversed ON indicator(domain_reversed);
CREATE INDEX IF NOT EXISTS idx_indicator_active ON indicator(is_active, valid_until);
CREATE INDEX IF NOT EXISTS idx_indicator_threat ON indicator(threat_type);

CREATE TABLE IF NOT EXISTS indicator_source (
    indicator_id  INTEGER  NOT NULL REFERENCES indicator(id) ON DELETE CASCADE,
    source_id     INTEGER  NOT NULL REFERENCES feed_source(id) ON DELETE CASCADE,
    external_id   TEXT,
    stix_id       TEXT,
    confidence    REAL,
    added_at      TEXT     NOT NULL,
    PRIMARY KEY (indicator_id, source_id)
);
CREATE INDEX IF NOT EXISTS idx_indsrc_source ON indicator_source(source_id);

CREATE TABLE IF NOT EXISTS query_log (
    id                    INTEGER  PRIMARY KEY AUTOINCREMENT,
    ts                    TEXT     NOT NULL,
    client_ip             TEXT     NOT NULL,
    qname                 TEXT     NOT NULL,
    qtype                 TEXT     NOT NULL DEFAULT 'A',
    transport             TEXT     NOT NULL DEFAULT 'udp' CHECK (transport IN ('udp','tcp','dot','doh','dtls')),
    action                TEXT     NOT NULL CHECK (action IN ('allowed','blocked')),
    reason_code           TEXT     NOT NULL CHECK (reason_code IN ('cache_hit','allowlist','feed_match','dga_model','tunnel_model','policy','upstream')),
    matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE SET NULL,
    model_name            TEXT,
    model_score           REAL     CHECK (model_score IS NULL OR (model_score BETWEEN 0 AND 1)),
    latency_ms            REAL     NOT NULL DEFAULT 0.0,
    upstream_rcode        TEXT
);
CREATE INDEX IF NOT EXISTS idx_querylog_ts ON query_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_querylog_client ON query_log(client_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_querylog_action ON query_log(action, ts DESC);
CREATE INDEX IF NOT EXISTS idx_querylog_qname ON query_log(qname, ts DESC);

CREATE TABLE IF NOT EXISTS feed_sync_run (
    id                  INTEGER  PRIMARY KEY AUTOINCREMENT,
    source_id           INTEGER  NOT NULL REFERENCES feed_source(id) ON DELETE CASCADE,
    started_at          TEXT     NOT NULL,
    finished_at         TEXT,
    status              TEXT     NOT NULL CHECK (status IN ('running','success','failed')),
    indicators_fetched  INTEGER  NOT NULL DEFAULT 0,
    indicators_added    INTEGER  NOT NULL DEFAULT 0,
    indicators_dropped  INTEGER  NOT NULL DEFAULT 0,
    error_message       TEXT
);
CREATE INDEX IF NOT EXISTS idx_syncrun_source ON feed_sync_run(source_id, started_at DESC);

CREATE TABLE IF NOT EXISTS allowlist_entry (
    id          INTEGER  PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT     NOT NULL UNIQUE,
    match_type  TEXT     NOT NULL DEFAULT 'suffix' CHECK (match_type IN ('exact','suffix')),
    scope       TEXT     NOT NULL DEFAULT 'global',
    reason      TEXT     NOT NULL,
    created_by  TEXT     NOT NULL,
    created_at  TEXT     NOT NULL,
    expires_at  TEXT,
    is_active   INTEGER  NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_allowlist_active ON allowlist_entry(is_active, pattern);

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

CREATE TABLE IF NOT EXISTS passive_finding (
    id                    INTEGER  PRIMARY KEY AUTOINCREMENT,
    run_id                INTEGER  NOT NULL REFERENCES passive_run(id) ON DELETE CASCADE,
    client_ip             TEXT,
    qname                 TEXT     NOT NULL,
    detection             TEXT     NOT NULL,
    score                 REAL,
    matched_indicator_id  INTEGER  REFERENCES indicator(id) ON DELETE SET NULL,
    first_ts              TEXT,
    last_ts               TEXT,
    hit_count             INTEGER  NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_finding_run ON passive_finding(run_id);

CREATE VIEW IF NOT EXISTS v_active_indicator AS
SELECT i.*
FROM   indicator i
WHERE  i.is_active = 1
  AND (i.valid_until IS NULL OR i.valid_until > strftime('%Y-%m-%dT%H:%M:%SZ','now'));

CREATE VIEW IF NOT EXISTS v_blocked_by_source_ip AS
SELECT client_ip,
       COUNT(*)                                   AS queries,
       SUM(CASE WHEN action='blocked' THEN 1 END) AS blocked,
       COUNT(DISTINCT CASE WHEN action='blocked' THEN qname END) AS distinct_bad,
       MIN(ts) AS first_seen,
       MAX(ts) AS last_seen
FROM   query_log
GROUP  BY client_ip;

CREATE VIEW IF NOT EXISTS v_feed_health AS
SELECT f.id, f.name, f.kind, f.enabled, f.last_sync_at, f.last_status,
       (SELECT COUNT(*) FROM indicator_source s WHERE s.source_id = f.id) AS indicators,
       (SELECT r.status FROM feed_sync_run r WHERE r.source_id = f.id
         ORDER BY r.started_at DESC LIMIT 1) AS latest_run_status
FROM   feed_source f;
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class DatabaseManager:

    def __init__(self, db_path: Union[str, Path] = "dns_filtering.db") -> None:
        self.db_path = str(db_path)
        self._local = threading.local()
        self._all_conns: List[sqlite3.Connection] = []
        self._lock = threading.RLock()
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=10.0,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            if self.db_path != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
            else:
                conn.executescript(SCHEMA_SQL)
                conn.commit()
            with self._lock:
                self._all_conns.append(conn)
            self._local.conn = conn
        return self._local.conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._get_connection()
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    def close(self) -> None:
        if hasattr(self._local, "conn") and self._local.conn is not None:
            try:
                self._local.conn.close()
            except Exception:
                pass
            self._local.conn = None

    def close_all(self) -> None:
        with self._lock:
            for conn in self._all_conns:
                try:
                    conn.close()
                except Exception:
                    pass
            self._all_conns.clear()
        self._local.conn = None


    def log_query(self, record: QueryLogRecord) -> int:
        data = record.to_db_dict(strict_not_null=True)
        conn = self._get_connection()
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO query_log (
                    ts, client_ip, qname, qtype, transport, action,
                    reason_code, matched_indicator_id, model_name,
                    model_score, latency_ms, upstream_rcode
                ) VALUES (
                    :ts, :client_ip, :qname, :qtype, :transport, :action,
                    :reason_code, :matched_indicator_id, :model_name,
                    :model_score, :latency_ms, :upstream_rcode
                )
                """,
                data,
            )
            record.id = cursor.lastrowid
            return cursor.lastrowid

    def get_recent_query_logs(
        self,
        limit: int = 100,
        offset: int = 0,
        action: Optional[str] = None,
        reason_code: Optional[str] = None,
        client_ip: Optional[str] = None,
        domain_contains: Optional[str] = None,
        since: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        query = "SELECT * FROM query_log"
        clauses: List[str] = []
        params: List[Any] = []
        if action:
            clauses.append("action = ?")
            params.append(action)
        if reason_code:
            clauses.append("reason_code = ?")
            params.append(reason_code)
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip)
        if domain_contains:
            clauses.append("qname LIKE ?")
            params.append(f"%{domain_contains.strip().lower()}%")
        if since:
            clauses.append("ts >= ?")
            params.append(since)

        if clauses:
            query += " WHERE " + " AND ".join(clauses)

        query += " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor = conn.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]

    def get_query_log_count(
        self,
        action: Optional[str] = None,
        reason_code: Optional[str] = None,
        client_ip: Optional[str] = None,
        domain_contains: Optional[str] = None,
        since: Optional[str] = None,
    ) -> int:
        conn = self._get_connection()
        query = "SELECT COUNT(*) FROM query_log"
        clauses: List[str] = []
        params: List[Any] = []
        if action:
            clauses.append("action = ?")
            params.append(action)
        if reason_code:
            clauses.append("reason_code = ?")
            params.append(reason_code)
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip)
        if domain_contains:
            clauses.append("qname LIKE ?")
            params.append(f"%{domain_contains.strip().lower()}%")
        if since:
            clauses.append("ts >= ?")
            params.append(since)

        if clauses:
            query += " WHERE " + " AND ".join(clauses)

        cursor = conn.execute(query, params)
        return cursor.fetchone()[0]

    def purge_query_log(
        self,
        retention_days: int = 30,
        dry_run: bool = False,
        batch_size: int = 1000,
        now: Optional[Union[datetime, str]] = None,
    ) -> Dict[str, Any]:
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days <= 0:
            raise ValueError(f"retention_days must be a positive integer, got {retention_days!r}")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError(f"batch_size must be a positive integer, got {batch_size!r}")

        if now is None:
            now_dt = datetime.now(timezone.utc)
            cutoff_dt = now_dt - timedelta(days=retention_days)
            cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        elif isinstance(now, datetime):
            if now.tzinfo is None:
                now_dt = now.replace(tzinfo=timezone.utc)
            else:
                now_dt = now.astimezone(timezone.utc)
            cutoff_dt = now_dt - timedelta(days=retention_days)
            cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        elif isinstance(now, str):
            try:
                parsed = datetime.fromisoformat(now.replace("Z", "+00:00"))
                cutoff_dt = parsed - timedelta(days=retention_days)
                cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            except Exception:
                cutoff_iso = now
        else:
            raise TypeError(f"now must be None, datetime, or ISO string, got {type(now).__name__}")

        with self._lock:
            conn = self._get_connection()

            cursor = conn.execute(
                "SELECT COUNT(*) FROM query_log WHERE ts < ?",
                (cutoff_iso,),
            )
            eligible_count = cursor.fetchone()[0]

            if dry_run or eligible_count == 0:
                return {
                    "retention_days": retention_days,
                    "cutoff_ts": cutoff_iso,
                    "eligible_count": eligible_count,
                    "deleted_count": 0,
                    "dry_run": dry_run,
                    "batches_executed": 0,
                }

            deleted_total = 0
            batches = 0

            while True:
                with conn:
                    cursor = conn.execute(
                        """
                        DELETE FROM query_log
                        WHERE id IN (
                            SELECT id FROM query_log
                            WHERE ts < ?
                            ORDER BY ts ASC, id ASC
                            LIMIT ?
                        )
                        """,
                        (cutoff_iso, batch_size),
                    )
                    count_in_batch = cursor.rowcount
                    deleted_total += count_in_batch
                    batches += 1
                    if count_in_batch < batch_size:
                        break

            return {
                "retention_days": retention_days,
                "cutoff_ts": cutoff_iso,
                "eligible_count": eligible_count,
                "deleted_count": deleted_total,
                "dry_run": False,
                "batches_executed": batches,
            }


    def add_allowlist_entry(
        self,
        pattern: str,
        match_type: str = "suffix",
        reason: str = "Authorized entry",
        created_by: str = "admin",
        scope: str = "global",
        expires_at: Optional[str] = None,
    ) -> int:
        normalized = normalize_domain(pattern, allow_underscore=True)
        now = _utc_now_iso()
        conn = self._get_connection()
        with conn:
            cursor = conn.execute(
                """
                INSERT OR REPLACE INTO allowlist_entry (
                    pattern, match_type, scope, reason, created_by, created_at, expires_at, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (normalized, match_type, scope, reason, created_by, now, expires_at),
            )
            return cursor.lastrowid

    def check_allowlist(self, normalized_domain: str) -> Optional[Dict[str, Any]]:
        conn = self._get_connection()
        now = _utc_now_iso()
        cursor = conn.execute(
            """
            SELECT * FROM allowlist_entry
            WHERE is_active = 1
              AND (expires_at IS NULL OR expires_at > ?)
            """,
            (now,),
        )
        for row in cursor.fetchall():
            pat = row["pattern"]
            mtype = row["match_type"]
            if mtype == "exact" and normalized_domain == pat:
                return dict(row)
            elif mtype == "suffix":
                if normalized_domain == pat or normalized_domain.endswith("." + pat):
                    return dict(row)
        return None

    def remove_allowlist_entry(self, entry_id_or_pattern: Union[int, str]) -> bool:
        conn = self._get_connection()
        with conn:
            if isinstance(entry_id_or_pattern, int) or (isinstance(entry_id_or_pattern, str) and str(entry_id_or_pattern).isdigit()):
                cursor = conn.execute("DELETE FROM allowlist_entry WHERE id = ?", (int(entry_id_or_pattern),))
            else:
                pat = normalize_domain(str(entry_id_or_pattern), allow_underscore=True)
                cursor = conn.execute("DELETE FROM allowlist_entry WHERE pattern = ?", (pat,))
            return cursor.rowcount > 0

    def get_allowlist_entries(self, active_only: bool = False) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        now = _utc_now_iso()
        if active_only:
            query = """
                SELECT * FROM allowlist_entry
                WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY id DESC
            """
            cursor = conn.execute(query, (now,))
        else:
            query = "SELECT * FROM allowlist_entry ORDER BY id DESC"
            cursor = conn.execute(query)
        return [dict(row) for row in cursor.fetchall()]


    def add_feed_source(
        self,
        name: str,
        kind: str,
        url: Optional[str] = None,
        licence_note: str = "",
        refresh_interval_s: int = 21600,
        default_ttl_s: Optional[int] = None,
        enabled: int = 1,
    ) -> int:
        conn = self._get_connection()
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO feed_source (
                    name, kind, url, licence_note, enabled, refresh_interval_s, default_ttl_s
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    kind=excluded.kind,
                    url=excluded.url,
                    licence_note=excluded.licence_note,
                    enabled=excluded.enabled,
                    refresh_interval_s=excluded.refresh_interval_s,
                    default_ttl_s=excluded.default_ttl_s
                """,
                (name, kind, url, licence_note, enabled, refresh_interval_s, default_ttl_s),
            )
            return cursor.lastrowid

    def add_indicator(
        self,
        domain: str,
        source_id: int,
        threat_type: str = "unknown",
        confidence: float = 0.5,
        match_subdomains: int = 1,
        external_id: Optional[str] = None,
        stix_id: Optional[str] = None,
        valid_until: Optional[str] = None,
    ) -> int:
        norm_domain = normalize_domain(domain, allow_underscore=True)
        rev_domain = reverse_domain(norm_domain)
        now = _utc_now_iso()

        conn = self._get_connection()
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO indicator (
                    domain, domain_reversed, threat_type, confidence, match_subdomains,
                    first_seen, last_seen, valid_from, valid_until, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(domain) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    threat_type=CASE WHEN excluded.threat_type != 'unknown' THEN excluded.threat_type ELSE indicator.threat_type END,
                    confidence=MAX(indicator.confidence, excluded.confidence),
                    valid_until=COALESCE(excluded.valid_until, indicator.valid_until),
                    is_active=1
                """,
                (norm_domain, rev_domain, threat_type, confidence, match_subdomains, now, now, now, valid_until),
            )
            cursor = conn.execute("SELECT id FROM indicator WHERE domain = ?", (norm_domain,))
            ind_row = cursor.fetchone()
            indicator_id = ind_row["id"]

            conn.execute(
                """
                INSERT INTO indicator_source (
                    indicator_id, source_id, external_id, stix_id, confidence, added_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator_id, source_id) DO UPDATE SET
                    confidence=excluded.confidence,
                    added_at=excluded.added_at
                """,
                (indicator_id, source_id, external_id, stix_id, confidence, now),
            )
            return indicator_id

    def check_indicator(self, normalized_domain: str) -> Optional[Dict[str, Any]]:
        rev_domain = reverse_domain(normalized_domain)
        conn = self._get_connection()
        cursor = conn.execute(
            """
            SELECT i.id, i.domain, i.threat_type, i.confidence, s.name as source_name
            FROM v_active_indicator i
            LEFT JOIN indicator_source indsrc ON indsrc.indicator_id = i.id
            LEFT JOIN feed_source s ON s.id = indsrc.source_id
            WHERE i.domain_reversed = :reversed
               OR (:reversed GLOB (i.domain_reversed || '.*') AND i.match_subdomains = 1)
            ORDER BY length(i.domain_reversed) DESC
            LIMIT 1
            """,
            {"reversed": rev_domain},
        )
        row = cursor.fetchone()
        return dict(row) if row else None


    def get_system_summary(self) -> Dict[str, Any]:
        conn = self._get_connection()
        cursor = conn.execute(
            """
            SELECT
                COUNT(*) AS total_queries,
                SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END) AS allowed_queries,
                SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked_queries,
                COUNT(DISTINCT client_ip) AS total_clients,
                COUNT(DISTINCT CASE WHEN action = 'blocked' THEN client_ip END) AS infected_clients,
                AVG(latency_ms) AS avg_latency_ms
            FROM query_log
            """
        )
        row = dict(cursor.fetchone() or {})

        c_ind = conn.execute("SELECT COUNT(*) FROM v_active_indicator").fetchone()[0]
        c_feeds = conn.execute("SELECT COUNT(*) FROM feed_source WHERE enabled = 1").fetchone()[0]

        row["active_indicators"] = c_ind
        row["active_feeds"] = c_feeds
        row["total_queries"] = row["total_queries"] or 0
        row["allowed_queries"] = row["allowed_queries"] or 0
        row["blocked_queries"] = row["blocked_queries"] or 0
        row["total_clients"] = row["total_clients"] or 0
        row["infected_clients"] = row["infected_clients"] or 0
        row["avg_latency_ms"] = round(float(row["avg_latency_ms"] or 0.0), 2)
        return row

    def get_blocked_by_source_ip(self) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        cursor = conn.execute(
            "SELECT * FROM v_blocked_by_source_ip WHERE blocked > 0 ORDER BY blocked DESC"
        )
        return [dict(row) for row in cursor.fetchall()]

    def get_feed_health(self) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        cursor = conn.execute("SELECT * FROM v_feed_health ORDER BY name ASC")
        return [dict(row) for row in cursor.fetchall()]

    def record_feed_sync(
        self,
        source_id: int,
        status: str,
        fetched: int,
        added: int,
        dropped: int = 0,
        error_msg: Optional[str] = None,
    ) -> int:
        now = _utc_now_iso()
        conn = self._get_connection()
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO feed_sync_run (
                    source_id, started_at, finished_at, status,
                    indicators_fetched, indicators_added, indicators_dropped, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (source_id, now, now, status, fetched, added, dropped, error_msg),
            )
            run_id = cursor.lastrowid
            conn.execute(
                """
                UPDATE feed_source
                SET last_sync_at = ?, last_status = ?
                WHERE id = ?
                """,
                (now, status, source_id),
            )
            return run_id


    def get_timeseries_stats(self, hours: int = 24) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        now_dt = datetime.now(timezone.utc)
        start_dt = now_dt - timedelta(hours=hours - 1)
        start_iso = start_dt.strftime("%Y-%m-%dT%H:00:00Z")

        cursor = conn.execute(
            """
            SELECT strftime('%Y-%m-%dT%H:00:00Z', ts) AS hour_bucket,
                   COUNT(*) AS total,
                   SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked
            FROM query_log
            WHERE ts >= ?
            GROUP BY hour_bucket
            ORDER BY hour_bucket ASC
            """,
            (start_iso,),
        )
        existing_buckets = {row["hour_bucket"]: dict(row) for row in cursor.fetchall()}

        if not existing_buckets:
            max_row = conn.execute("SELECT MAX(ts) FROM query_log").fetchone()
            if max_row and max_row[0]:
                try:
                    max_ts_str = max_row[0].replace("Z", "+00:00")
                    max_dt = datetime.fromisoformat(max_ts_str)
                    start_dt = max_dt - timedelta(hours=hours - 1)
                    start_iso = start_dt.strftime("%Y-%m-%dT%H:00:00Z")
                    cursor = conn.execute(
                        """
                        SELECT strftime('%Y-%m-%dT%H:00:00Z', ts) AS hour_bucket,
                               COUNT(*) AS total,
                               SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked
                        FROM query_log
                        WHERE ts >= ?
                        GROUP BY hour_bucket
                        ORDER BY hour_bucket ASC
                        """,
                        (start_iso,),
                    )
                    existing_buckets = {row["hour_bucket"]: dict(row) for row in cursor.fetchall()}
                except Exception:
                    pass

        buckets: List[Dict[str, Any]] = []
        for i in range(hours):
            h_dt = start_dt + timedelta(hours=i)
            h_iso = h_dt.strftime("%Y-%m-%dT%H:00:00Z")
            if h_iso in existing_buckets:
                b = existing_buckets[h_iso]
            else:
                b = {"hour_bucket": h_iso, "total": 0, "blocked": 0}
            b["hour"] = b["hour_bucket"]
            buckets.append(b)
        return buckets

    def get_blocks_by_reason(self, hours: int = 24) -> Dict[str, int]:
        conn = self._get_connection()
        now_dt = datetime.now(timezone.utc)
        start_iso = (now_dt - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

        cursor = conn.execute(
            """
            SELECT
                SUM(CASE WHEN reason_code = 'feed_match' AND action = 'blocked' THEN 1 ELSE 0 END) AS threat_feed,
                SUM(CASE WHEN reason_code = 'dga_model' AND action = 'blocked' THEN 1 ELSE 0 END) AS dga,
                SUM(CASE WHEN reason_code = 'tunnel_model' AND action = 'blocked' THEN 1 ELSE 0 END) AS tunnel,
                SUM(CASE WHEN reason_code = 'policy' AND action = 'blocked' THEN 1 ELSE 0 END) AS policy,
                SUM(CASE WHEN reason_code = 'allowlist' THEN 1 ELSE 0 END) AS allowlist_overrides
            FROM query_log
            WHERE ts >= ?
            """,
            (start_iso,),
        )
        row = dict(cursor.fetchone() or {})
        res = {
            "threat_feed": row.get("threat_feed") or 0,
            "dga": row.get("dga") or 0,
            "tunnel": row.get("tunnel") or 0,
            "policy": row.get("policy") or 0,
            "allowlist_overrides": row.get("allowlist_overrides") or 0,
        }
        if not any(res.values()):
            cursor2 = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN reason_code = 'feed_match' AND action = 'blocked' THEN 1 ELSE 0 END) AS threat_feed,
                    SUM(CASE WHEN reason_code = 'dga_model' AND action = 'blocked' THEN 1 ELSE 0 END) AS dga,
                    SUM(CASE WHEN reason_code = 'tunnel_model' AND action = 'blocked' THEN 1 ELSE 0 END) AS tunnel,
                    SUM(CASE WHEN reason_code = 'policy' AND action = 'blocked' THEN 1 ELSE 0 END) AS policy,
                    SUM(CASE WHEN reason_code = 'allowlist' THEN 1 ELSE 0 END) AS allowlist_overrides
                FROM query_log
                """
            )
            row2 = dict(cursor2.fetchone() or {})
            res = {
                "threat_feed": row2.get("threat_feed") or 0,
                "dga": row2.get("dga") or 0,
                "tunnel": row2.get("tunnel") or 0,
                "policy": row2.get("policy") or 0,
                "allowlist_overrides": row2.get("allowlist_overrides") or 0,
            }
        return res

    def get_top_blocked_domains(self, limit: int = 10, hours: int = 24) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        now_dt = datetime.now(timezone.utc)
        start_iso = (now_dt - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

        cursor = conn.execute(
            """
            SELECT qname AS domain,
                   COUNT(*) AS hits,
                   reason_code,
                   COALESCE(model_name, (SELECT threat_type FROM indicator WHERE domain = query_log.qname LIMIT 1), 'Policy') AS category,
                   COALESCE(model_name, (
                       SELECT fs.name FROM feed_source fs
                       JOIN indicator_source indsrc ON indsrc.source_id = fs.id
                       JOIN indicator ind ON ind.id = indsrc.indicator_id
                       WHERE ind.domain = query_log.qname LIMIT 1
                   ), reason_code) AS detected_by
            FROM query_log
            WHERE action = 'blocked' AND ts >= ?
            GROUP BY qname
            ORDER BY hits DESC
            LIMIT ?
            """,
            (start_iso, limit),
        )
        rows = [dict(row) for row in cursor.fetchall()]
        if not rows:
            cursor2 = conn.execute(
                """
                SELECT qname AS domain,
                       COUNT(*) AS hits,
                       reason_code,
                       COALESCE(model_name, (SELECT threat_type FROM indicator WHERE domain = query_log.qname LIMIT 1), 'Policy') AS category,
                       COALESCE(model_name, (
                           SELECT fs.name FROM feed_source fs
                           JOIN indicator_source indsrc ON indsrc.source_id = fs.id
                           JOIN indicator ind ON ind.id = indsrc.indicator_id
                           WHERE ind.domain = query_log.qname LIMIT 1
                       ), reason_code) AS detected_by
                FROM query_log
                WHERE action = 'blocked'
                GROUP BY qname
                ORDER BY hits DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = [dict(row) for row in cursor2.fetchall()]
        return rows

    def get_top_source_ips(self, limit: int = 10, hours: int = 24) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        now_dt = datetime.now(timezone.utc)
        start_iso = (now_dt - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

        cursor = conn.execute(
            """
            SELECT client_ip AS source_ip,
                   COUNT(*) AS queries,
                   SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked
            FROM query_log
            WHERE ts >= ?
            GROUP BY client_ip
            ORDER BY blocked DESC, queries DESC
            LIMIT ?
            """,
            (start_iso, limit),
        )
        results: List[Dict[str, Any]] = []
        for r in cursor.fetchall():
            d = dict(r)
            ip = d["source_ip"]
            d["ip"] = ip
            if ip in ("127.0.0.1", "::1", "localhost"):
                d["hostname"] = "Localhost (This Machine)"
                d["is_local"] = True
            else:
                d["hostname"] = f"Network Host ({ip})"
                d["is_local"] = False

            b = d["blocked"]
            d["risk"] = "High" if b >= 10 else ("Medium" if b >= 3 else "Low")
            d["risk_level"] = d["risk"].upper() + " RISK"
            results.append(d)
        return results

    def get_host_attribution_detail(self, client_ip: str, hours: int = 24) -> Dict[str, Any]:
        conn = self._get_connection()
        now_dt = datetime.now(timezone.utc)
        start_iso = (now_dt - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

        c_stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total_queries,
                SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked_queries,
                COUNT(DISTINCT CASE WHEN action = 'blocked' THEN qname END) AS distinct_bad_domains,
                MIN(CASE WHEN action = 'blocked' THEN ts END) AS first_block,
                MAX(CASE WHEN action = 'blocked' THEN ts END) AS last_block
            FROM query_log
            WHERE client_ip = ? AND ts >= ?
            """,
            (client_ip, start_iso),
        ).fetchone()

        stats = dict(c_stats or {})
        total_q = stats.get("total_queries") or 0
        blocked_q = stats.get("blocked_queries") or 0
        rate = round((blocked_q / total_q * 100.0), 2) if total_q > 0 else 0.0

        c_ticks = conn.execute(
            """
            SELECT ts FROM query_log
            WHERE client_ip = ? AND action = 'blocked' AND ts >= ?
            ORDER BY ts ASC
            """,
            (client_ip, start_iso),
        )
        ticks = [row["ts"] for row in c_ticks.fetchall()]

        c_domains = conn.execute(
            """
            SELECT qname AS domain,
                   reason_code,
                   COALESCE(model_name, (SELECT threat_type FROM indicator WHERE domain = query_log.qname LIMIT 1), 'Malicious') AS category,
                   COALESCE(model_name, reason_code) AS detected_by,
                   COALESCE((
                       SELECT fs.name FROM feed_source fs
                       JOIN indicator_source indsrc ON indsrc.source_id = fs.id
                       JOIN indicator ind ON ind.id = indsrc.indicator_id
                       WHERE ind.domain = query_log.qname LIMIT 1
                   ), 'model (no feed match)') AS indicator_source,
                   MIN(ts) AS first_seen,
                   MAX(ts) AS last_seen,
                   COUNT(*) AS count,
                   'BLOCKED' AS action
            FROM query_log
            WHERE client_ip = ? AND action = 'blocked' AND ts >= ?
            GROUP BY qname
            ORDER BY count DESC
            """,
            (client_ip, start_iso),
        )
        domains = [dict(row) for row in c_domains.fetchall()]

        is_local = client_ip in ("127.0.0.1", "::1", "localhost")
        hostname = "localhost (This Machine)" if is_local else f"host-{client_ip.replace('.', '-')}"

        return {
            "client_ip": client_ip,
            "hostname": hostname,
            "is_local": is_local,
            "risk_level": "HIGH RISK" if blocked_q >= 10 else ("MEDIUM RISK" if blocked_q >= 3 else "LOW RISK"),
            "queries_24h": total_q,
            "blocked": blocked_q,
            "distinct_bad": stats.get("distinct_bad_domains") or 0,
            "first_block": stats.get("first_block") or "-",
            "last_block": stats.get("last_block") or "-",
            "block_rate_pct": rate,
            "timeline_ticks": ticks,
            "malicious_domains": domains,
        }

    def get_indicators(
        self,
        limit: int = 50,
        offset: int = 0,
        search: Optional[str] = None,
        source_id: Optional[int] = None,
        threat_type: Optional[str] = None,
        status: str = "active",
    ) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        query = """
            SELECT i.id, i.domain, i.threat_type, i.confidence,
                   i.first_seen, i.valid_until, i.is_active,
                   (SELECT COUNT(*) FROM indicator_source s WHERE s.indicator_id = i.id) AS sources
            FROM indicator i
        """
        clauses: List[str] = []
        params: List[Any] = []

        if status == "active":
            clauses.append("i.is_active = 1 AND (i.valid_until IS NULL OR i.valid_until > strftime('%Y-%m-%dT%H:%M:%SZ','now'))")
        elif status == "expired":
            clauses.append("(i.is_active = 0 OR (i.valid_until IS NOT NULL AND i.valid_until <= strftime('%Y-%m-%dT%H:%M:%SZ','now')))")

        if search:
            s_clean = search.strip().lower().lstrip("*.")
            clauses.append("(i.domain LIKE ? OR i.domain_reversed LIKE ?)")
            params.extend([f"%{s_clean}%", f"%{s_clean}%"])

        if threat_type and threat_type.lower() != "all":
            clauses.append("LOWER(i.threat_type) = LOWER(?)")
            params.append(threat_type)

        if source_id:
            clauses.append("EXISTS (SELECT 1 FROM indicator_source isrc WHERE isrc.indicator_id = i.id AND isrc.source_id = ?)")
            params.append(source_id)

        if clauses:
            query += " WHERE " + " AND ".join(clauses)

        query += " ORDER BY i.first_seen DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor = conn.execute(query, params)
        rows = [dict(row) for row in cursor.fetchall()]
        for r in rows:
            r["domain_pattern"] = r.get("domain", "")
            r["created_at"] = r.get("first_seen", "")
            r["status"] = "Active" if r.get("is_active") == 1 else "Expired"
        return rows

    def get_indicator_count(
        self,
        search: Optional[str] = None,
        source_id: Optional[int] = None,
        threat_type: Optional[str] = None,
        status: str = "active",
    ) -> int:
        conn = self._get_connection()
        query = "SELECT COUNT(*) FROM indicator i"
        clauses: List[str] = []
        params: List[Any] = []

        if status == "active":
            clauses.append("i.is_active = 1 AND (i.valid_until IS NULL OR i.valid_until > strftime('%Y-%m-%dT%H:%M:%SZ','now'))")
        elif status == "expired":
            clauses.append("(i.is_active = 0 OR (i.valid_until IS NOT NULL AND i.valid_until <= strftime('%Y-%m-%dT%H:%M:%SZ','now')))")

        if search:
            s_clean = search.strip().lower().lstrip("*.")
            clauses.append("(i.domain LIKE ? OR i.domain_reversed LIKE ?)")
            params.extend([f"%{s_clean}%", f"%{s_clean}%"])

        if threat_type and threat_type.lower() != "all":
            clauses.append("LOWER(i.threat_type) = LOWER(?)")
            params.append(threat_type)

        if source_id:
            clauses.append("EXISTS (SELECT 1 FROM indicator_source isrc WHERE isrc.indicator_id = i.id AND isrc.source_id = ?)")
            params.append(source_id)

        if clauses:
            query += " WHERE " + " AND ".join(clauses)

        cursor = conn.execute(query, params)
        return cursor.fetchone()[0]

    def get_indicator_detail(self, indicator_id: int) -> Optional[Dict[str, Any]]:
        conn = self._get_connection()
        c_ind = conn.execute("SELECT * FROM indicator WHERE id = ?", (indicator_id,)).fetchone()
        if not c_ind:
            return None
        ind = dict(c_ind)
        ind["domain_pattern"] = ind.get("domain", "")
        ind["status"] = "Active" if ind.get("is_active") == 1 else "Expired"
        ind["created_at"] = ind.get("first_seen", "")

        c_prov = conn.execute(
            """
            SELECT fs.name AS feed_name, isrc.added_at, isrc.stix_id, isrc.confidence
            FROM indicator_source isrc
            JOIN feed_source fs ON fs.id = isrc.source_id
            WHERE isrc.indicator_id = ?
            ORDER BY isrc.added_at DESC
            """,
            (indicator_id,),
        )
        provenance = [dict(row) for row in c_prov.fetchall()]

        c_hits = conn.execute(
            "SELECT COUNT(*) FROM query_log WHERE qname = ? AND action = 'blocked'",
            (ind["domain"],),
        ).fetchone()[0]

        raw_conf = ind.get("confidence", 80)
        stix_conf = int(raw_conf) if raw_conf > 1 else int(raw_conf * 100)

        stix_obj = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": provenance[0].get("stix_id") if provenance and provenance[0].get("stix_id") else f"indicator--{indicator_id:08x}",
            "created": ind["first_seen"],
            "modified": ind["last_seen"],
            "pattern": f"[domain-name:value = '{ind['domain']}']",
            "pattern_type": "stix",
            "valid_from": ind.get("valid_from") or ind["first_seen"],
            "valid_until": ind.get("valid_until"),
            "confidence": stix_conf,
        }

        contributing = [p["feed_name"] for p in provenance]

        return {
            "indicator": ind,
            "provenance": provenance,
            "contributing_feeds": contributing,
            "times_matched": c_hits,
            "query_matches": c_hits,
            "stix_21": stix_obj,
            "stix_2_1": stix_obj,
        }

    def get_allowlist_entries(self, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        cursor = conn.execute(
            "SELECT * FROM allowlist_entry WHERE is_active = 1 ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [dict(row) for row in cursor.fetchall()]

    def get_allowlist_count(self) -> int:
        conn = self._get_connection()
        return conn.execute("SELECT COUNT(*) FROM allowlist_entry WHERE is_active = 1").fetchone()[0]

    def get_feed_sync_history(self, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        cursor = conn.execute(
            """
            SELECT r.id AS run_id, fs.name AS feed_name, r.started_at, r.finished_at,
                   r.status, r.indicators_fetched, r.indicators_added, r.indicators_dropped,
                   r.error_message
            FROM feed_sync_run r
            JOIN feed_source fs ON fs.id = r.source_id
            ORDER BY r.started_at DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        )
        runs: List[Dict[str, Any]] = []
        for r in cursor.fetchall():
            d = dict(r)
            try:
                t0 = datetime.fromisoformat(d["started_at"].replace("Z", "+00:00"))
                t1 = datetime.fromisoformat(d["finished_at"].replace("Z", "+00:00")) if d["finished_at"] else t0
                d["duration_s"] = max(1, int((t1 - t0).total_seconds()))
            except Exception:
                d["duration_s"] = 1
            runs.append(d)
        for d in runs:
            d["sync_time"] = d.get("started_at", "")
            d["added_count"] = d.get("indicators_added", 0)
            d["updated_count"] = 0
            d["duration_ms"] = d.get("duration_s", 1) * 1000
            d["message"] = d.get("error_message") or "Success"
        return runs

    def get_passive_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        cursor = conn.execute(
            "SELECT * FROM passive_run ORDER BY started_at DESC LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def get_passive_run(self, run_id: int) -> Optional[Dict[str, Any]]:
        conn = self._get_connection()
        row = conn.execute("SELECT * FROM passive_run WHERE id = ?", (run_id,)).fetchone()
        return dict(row) if row else None

    def get_passive_run_findings(self, run_id: int) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        cursor = conn.execute(
            """
            SELECT f.*,
                   CASE WHEN f.detection = 'feed_match' THEN 'Yes — feed match' ELSE 'Yes — model' END AS would_block
            FROM passive_finding f
            WHERE f.run_id = ?
            ORDER BY f.hit_count DESC
            """,
            (run_id,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def record_passive_run(
        self, source_file: str, kind: str, records_parsed: int = 0, flagged_count: int = 0, status: str = "running"
    ) -> int:
        conn = self._get_connection()
        now = _utc_now_iso()
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO passive_run (source_file, kind, started_at, finished_at, records_parsed, flagged_count, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (source_file, kind, now, now, records_parsed, flagged_count, status),
            )
            return cursor.lastrowid

    def record_passive_finding(
        self,
        run_id: int,
        client_ip: str,
        qname: str,
        detection: str,
        score: Optional[float] = None,
        first_ts: Optional[str] = None,
        last_ts: Optional[str] = None,
        hit_count: int = 1,
    ) -> int:
        conn = self._get_connection()
        now = _utc_now_iso()
        f_ts = first_ts or now
        l_ts = last_ts or now
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO passive_finding (run_id, client_ip, qname, detection, score, first_ts, last_ts, hit_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, client_ip, qname, detection, score, f_ts, l_ts, hit_count),
            )
            return cursor.lastrowid


_GLOBAL_DB: Optional[DatabaseManager] = None
_GLOBAL_DB_LOCK = threading.Lock()


def get_db(db_path: Optional[Union[str, Path]] = None) -> DatabaseManager:
    global _GLOBAL_DB
    with _GLOBAL_DB_LOCK:
        if db_path is not None:
            return DatabaseManager(db_path)
        if _GLOBAL_DB is None:
            default_path = os.environ.get("DNS_DB_PATH", "dns_filtering.db")
            _GLOBAL_DB = DatabaseManager(default_path)
        return _GLOBAL_DB
