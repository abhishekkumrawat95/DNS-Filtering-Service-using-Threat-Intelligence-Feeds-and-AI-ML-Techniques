import unittest
from datetime import datetime, timedelta, timezone
from common.models import QueryLogRecord
from storage.db import DatabaseManager


class TestDatabaseManager(unittest.TestCase):
    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")

    def tearDown(self) -> None:
        self.db.close()

    def test_schema_initialization(self) -> None:
        summary = self.db.get_system_summary()
        self.assertEqual(summary["total_queries"], 0)
        self.assertEqual(summary["active_indicators"], 0)
        self.assertEqual(summary["active_feeds"], 0)

    def test_log_query_success(self) -> None:
        rec = QueryLogRecord(
            client_ip="192.168.1.100",
            qname="example.com",
            action="allowed",
            reason_code="upstream",
            latency_ms=12.5,
            upstream_rcode="NOERROR",
        )
        row_id = self.db.log_query(rec)
        self.assertIsNotNone(row_id)

        logs = self.db.get_recent_query_logs(limit=10)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["client_ip"], "192.168.1.100")
        self.assertEqual(logs[0]["qname"], "example.com")
        self.assertEqual(logs[0]["action"], "allowed")
        self.assertEqual(logs[0]["reason_code"], "upstream")

    def test_log_query_strict_client_ip_enforcement(self) -> None:
        rec = QueryLogRecord(
            client_ip=None,
            qname="internal.test",
            action="allowed",
            reason_code="upstream",
        )
        with self.assertRaises(ValueError):
            self.db.log_query(rec)

    def test_allowlist_precedence_and_matching(self) -> None:
        self.db.add_allowlist_entry("google.com", match_type="suffix", reason="Search engine")
        self.db.add_allowlist_entry("portal.corp.local", match_type="exact", reason="Internal portal")

        self.assertIsNotNone(self.db.check_allowlist("google.com"))
        self.assertIsNotNone(self.db.check_allowlist("mail.google.com"))
        self.assertIsNotNone(self.db.check_allowlist("sub.drive.google.com"))
        self.assertIsNone(self.db.check_allowlist("notgoogle.com"))

        self.assertIsNotNone(self.db.check_allowlist("portal.corp.local"))
        self.assertIsNone(self.db.check_allowlist("sub.portal.corp.local"))

    def test_indicator_insertion_and_hot_path_lookup(self) -> None:
        src_id = self.db.add_feed_source(
            name="phishing-tracker",
            kind="domain_list",
            licence_note="Open threat feed",
        )

        ind_id = self.db.add_indicator(
            domain="malicious-site.com",
            source_id=src_id,
            threat_type="phishing",
            confidence=0.9,
            match_subdomains=1,
        )
        self.assertIsNotNone(ind_id)

        res_exact = self.db.check_indicator("malicious-site.com")
        self.assertIsNotNone(res_exact)
        self.assertEqual(res_exact["threat_type"], "phishing")
        self.assertEqual(res_exact["confidence"], 0.9)

        res_sub = self.db.check_indicator("login.malicious-site.com")
        self.assertIsNotNone(res_sub)
        self.assertEqual(res_sub["domain"], "malicious-site.com")

        self.assertIsNone(self.db.check_indicator("legitimate-site.com"))

    def test_aggregations_and_source_ip_attribution(self) -> None:
        self.db.log_query(
            QueryLogRecord(
                client_ip="10.0.0.5",
                qname="good.com",
                action="allowed",
                reason_code="upstream",
            )
        )
        self.db.log_query(
            QueryLogRecord(
                client_ip="10.0.0.5",
                qname="evil1.com",
                action="blocked",
                reason_code="feed_match",
            )
        )
        self.db.log_query(
            QueryLogRecord(
                client_ip="10.0.0.5",
                qname="evil2.com",
                action="blocked",
                reason_code="dga_model",
            )
        )

        summary = self.db.get_system_summary()
        self.assertEqual(summary["total_queries"], 3)
        self.assertEqual(summary["allowed_queries"], 1)
        self.assertEqual(summary["blocked_queries"], 2)
        self.assertEqual(summary["infected_clients"], 1)

        attrib = self.db.get_blocked_by_source_ip()
        self.assertEqual(len(attrib), 1)
        self.assertEqual(attrib[0]["client_ip"], "10.0.0.5")
        self.assertEqual(attrib[0]["blocked"], 2)
        self.assertEqual(attrib[0]["distinct_bad"], 2)

    def test_purge_empty_database(self) -> None:
        res = self.db.purge_query_log(retention_days=30)
        self.assertEqual(res["eligible_count"], 0)
        self.assertEqual(res["deleted_count"], 0)
        self.assertEqual(res["batches_executed"], 0)
        self.assertFalse(res["dry_run"])

    def test_purge_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            self.db.purge_query_log(retention_days=0)
        with self.assertRaises(ValueError):
            self.db.purge_query_log(retention_days=-10)
        with self.assertRaises(ValueError):
            self.db.purge_query_log(retention_days=True)
        with self.assertRaises(ValueError):
            self.db.purge_query_log(batch_size=0)
        with self.assertRaises(ValueError):
            self.db.purge_query_log(batch_size=-5)

    def test_purge_dry_run_reporting(self) -> None:
        ref_time = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)
        for i in range(5):
            t_old = (ref_time - timedelta(days=40, seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname=f"old{i}.com", action="allowed", reason_code="upstream", ts=t_old))

        for i in range(5):
            t_recent = (ref_time - timedelta(days=5, seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname=f"recent{i}.com", action="allowed", reason_code="upstream", ts=t_recent))

        self.assertEqual(self.db.get_query_log_count(), 10)

        res = self.db.purge_query_log(retention_days=30, dry_run=True, now=ref_time)
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["eligible_count"], 5)
        self.assertEqual(res["deleted_count"], 0)
        self.assertEqual(res["batches_executed"], 0)

        self.assertEqual(self.db.get_query_log_count(), 10)

    def test_purge_old_records_and_boundary_handling(self) -> None:
        ref_time = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)
        cutoff = ref_time - timedelta(days=30)

        t_older = (cutoff - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname="older.com", action="allowed", reason_code="upstream", ts=t_older))

        t_ancient = (ref_time - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname="ancient.com", action="allowed", reason_code="upstream", ts=t_ancient))

        t_newer = (cutoff + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname="newer.com", action="allowed", reason_code="upstream", ts=t_newer))

        t_yesterday = (ref_time - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname="yesterday.com", action="allowed", reason_code="upstream", ts=t_yesterday))

        self.assertEqual(self.db.get_query_log_count(), 4)

        res = self.db.purge_query_log(retention_days=30, dry_run=False, now=ref_time)
        self.assertEqual(res["eligible_count"], 2)
        self.assertEqual(res["deleted_count"], 2)

        remaining = self.db.get_recent_query_logs(limit=10)
        self.assertEqual(len(remaining), 2)
        names = {r["qname"] for r in remaining}
        self.assertEqual(names, {"newer.com", "yesterday.com"})

    def test_purge_batch_deletion_and_idempotence(self) -> None:
        ref_time = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)

        for i in range(25):
            t_old = (ref_time - timedelta(days=35, seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname=f"chunk{i}.com", action="allowed", reason_code="upstream", ts=t_old))

        self.assertEqual(self.db.get_query_log_count(), 25)

        res = self.db.purge_query_log(retention_days=30, batch_size=7, now=ref_time)
        self.assertEqual(res["deleted_count"], 25)
        self.assertEqual(res["batches_executed"], 4)
        self.assertEqual(self.db.get_query_log_count(), 0)

        res2 = self.db.purge_query_log(retention_days=30, batch_size=7, now=ref_time)
        self.assertEqual(res2["eligible_count"], 0)
        self.assertEqual(res2["deleted_count"], 0)
        self.assertEqual(res2["batches_executed"], 0)

    def test_purge_preserves_unrelated_tables(self) -> None:
        ref_time = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)

        src_id = self.db.add_feed_source("clean-source", "domain_list")
        ind_id = self.db.add_indicator("bad-actor.com", source_id=src_id)
        allow_id = self.db.add_allowlist_entry("safe-company.com")
        sync_id = self.db.record_feed_sync(src_id, "success", fetched=10, added=10)

        t_old = (ref_time - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.db.log_query(QueryLogRecord(client_ip="10.0.0.1", qname="old-query.com", action="allowed", reason_code="upstream", ts=t_old))

        res = self.db.purge_query_log(retention_days=30, now=ref_time)
        self.assertEqual(res["deleted_count"], 1)
        self.assertEqual(self.db.get_query_log_count(), 0)

        self.assertIsNotNone(self.db.check_indicator("bad-actor.com"))
        self.assertIsNotNone(self.db.check_allowlist("safe-company.com"))

        conn = self.db._get_connection()
        c_src = conn.execute("SELECT COUNT(*) FROM feed_source WHERE id = ?", (src_id,)).fetchone()[0]
        c_sync = conn.execute("SELECT COUNT(*) FROM feed_sync_run WHERE id = ?", (sync_id,)).fetchone()[0]
        self.assertEqual(c_src, 1)
        self.assertEqual(c_sync, 1)

    def test_allowlist_management_add_get_remove(self) -> None:
        eid1 = self.db.add_allowlist_entry("portal.corp.local", match_type="exact", reason="Internal Portal")
        eid2 = self.db.add_allowlist_entry("trusted-cdn.com", match_type="suffix", reason="CDN override")

        entries = self.db.get_allowlist_entries()
        pats = [e["pattern"] for e in entries]
        self.assertIn("portal.corp.local", pats)
        self.assertIn("trusted-cdn.com", pats)

        self.assertTrue(self.db.remove_allowlist_entry(eid1))
        self.assertIsNone(self.db.check_allowlist("portal.corp.local"))

        self.assertTrue(self.db.remove_allowlist_entry("trusted-cdn.com"))
        self.assertIsNone(self.db.check_allowlist("trusted-cdn.com"))
