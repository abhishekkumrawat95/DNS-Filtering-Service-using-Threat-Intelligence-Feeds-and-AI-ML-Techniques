import io
import json
import threading
import time
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from common.models import ThreatLookupAction, ThreatLookupReasonCode
from storage.db import DatabaseManager
from threat_intel.feed_parser import (
    parse_csv_feed,
    parse_domain_list,
    parse_hosts_file,
    parse_stix_bundle,
)
from threat_intel.service import (
    FeedRefreshScheduler,
    FeedSyncInProgressError,
    ThreatIntelService,
)


class TestFeedParser(unittest.TestCase):
    def test_parse_domain_list(self) -> None:
        raw = """
        # Comment line
        malicious-one.com
        MALICIOUS-TWO.ORG   # inline comment

        invalid..domain..com
        third-bad.net
        """
        domains = list(parse_domain_list(raw))
        self.assertEqual(domains, ["malicious-one.com", "malicious-two.org", "third-bad.net"])

    def test_parse_hosts_file(self) -> None:
        raw = """
        # Standard hosts
        127.0.0.1 localhost
        0.0.0.0   tracker.adserver.com
        127.0.0.1 telemetry.spyware.io # malware
        ::1       localhost
        """
        domains = list(parse_hosts_file(raw))
        self.assertEqual(domains, ["tracker.adserver.com", "telemetry.spyware.io"])

    def test_parse_csv_feed(self) -> None:
        raw = """domain,threat_type,confidence
        phish-bank.com,phishing,0.95
        c2-server.ru,c2,0.85
        malware-drop.com,,0.5
        """
        entries = list(parse_csv_feed(raw))
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0], ("phish-bank.com", "phishing", 0.95))
        self.assertEqual(entries[1], ("c2-server.ru", "c2", 0.85))
        self.assertEqual(entries[2], ("malware-drop.com", "unknown", 0.5))


class TestSTIXParser(unittest.TestCase):

    def test_valid_stix_single_domain(self) -> None:
        bundle = {
            "type": "bundle",
            "id": "bundle--00000000-0000-0000-0000-000000000001",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--11111111-1111-1111-1111-111111111111",
                    "pattern": "[domain-name:value = 'bad-actor.org']",
                    "confidence": 85,
                    "indicator_types": ["malware"],
                }
            ],
        }
        indicators = list(parse_stix_bundle(json.dumps(bundle)))
        self.assertEqual(len(indicators), 1)
        domain, threat_type, confidence, stix_id = indicators[0]
        self.assertEqual(domain, "bad-actor.org")
        self.assertEqual(threat_type, "c2_malware")
        self.assertEqual(confidence, 0.85)
        self.assertEqual(stix_id, "indicator--11111111-1111-1111-1111-111111111111")

    def test_valid_stix_multiple_indicators_and_urls(self) -> None:
        bundle = {
            "type": "bundle",
            "id": "bundle--test",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--phish-1",
                    "pattern": "[url:value = 'https://phishing-site.com/login.html']",
                    "confidence": 95,
                    "indicator_types": ["phishing"],
                },
                {
                    "type": "indicator",
                    "id": "indicator--botnet-2",
                    "pattern": "[domain-name:value = 'botnet-cnc.net']",
                    "confidence": 70,
                    "indicator_types": ["botnet"],
                },
                {
                    "type": "indicator",
                    "id": "indicator--anon-3",
                    "pattern": "[domain-name:value = 'exit-node.tor']",
                    "confidence": 50,
                    "indicator_types": ["anonymizer"],
                },
            ],
        }
        indicators = list(parse_stix_bundle(json.dumps(bundle)))
        self.assertEqual(len(indicators), 3)
        self.assertEqual(indicators[0][:3], ("phishing-site.com", "phishing", 0.95))
        self.assertEqual(indicators[1][:3], ("botnet-cnc.net", "botnet", 0.70))
        self.assertEqual(indicators[2][:3], ("exit-node.tor", "anonymizer", 0.50))

    def test_malformed_json_returns_empty_safely(self) -> None:
        malformed = "{this is not valid json: 123"
        indicators = list(parse_stix_bundle(malformed))
        self.assertEqual(indicators, [])

    def test_invalid_stix_structure_returns_empty_safely(self) -> None:
        self.assertEqual(list(parse_stix_bundle(json.dumps("plain string"))), [])
        self.assertEqual(list(parse_stix_bundle(json.dumps({"type": "bundle", "objects": "not-a-list"}))), [])
        self.assertEqual(list(parse_stix_bundle(json.dumps({"type": "other", "objects": []}))), [])

    def test_unsupported_stix_objects_and_patterns_skipped(self) -> None:
        bundle = {
            "type": "bundle",
            "objects": [
                {"type": "malware", "id": "malware--1", "name": "TrickBot"},
                {"type": "indicator", "id": "indicator--1", "pattern": "[file:hashes.'SHA-256' = 'abc...']"},
                {"type": "indicator", "id": "indicator--2", "pattern": ""},
                {"type": "indicator", "id": "indicator--3", "pattern": "[domain-name:value = 'real-threat.com']"},
            ],
        }
        indicators = list(parse_stix_bundle(json.dumps(bundle)))
        self.assertEqual(len(indicators), 1)
        self.assertEqual(indicators[0][0], "real-threat.com")

    def test_duplicate_domains_deduplicated_within_bundle(self) -> None:
        bundle = {
            "type": "bundle",
            "objects": [
                {"type": "indicator", "id": "indicator--1", "pattern": "[domain-name:value = 'duplicate.com']"},
                {"type": "indicator", "id": "indicator--2", "pattern": "[domain-name:value = 'duplicate.com']"},
                {"type": "indicator", "id": "indicator--3", "pattern": "[domain-name:value = 'other.com']"},
            ],
        }
        indicators = list(parse_stix_bundle(json.dumps(bundle)))
        self.assertEqual(len(indicators), 2)
        self.assertEqual([ind[0] for ind in indicators], ["duplicate.com", "other.com"])

    def test_internationalized_and_invalid_domain_syntax(self) -> None:
        bundle = {
            "type": "bundle",
            "objects": [
                {"type": "indicator", "id": "i-1", "pattern": "[domain-name:value = 'münchen-phish.de']"},
                {"type": "indicator", "id": "i-2", "pattern": "[domain-name:value = 'invalid..double..dot.com']"},
                {"type": "indicator", "id": "i-3", "pattern": "[domain-name:value = 'valid.com']"},
            ],
        }
        indicators = list(parse_stix_bundle(json.dumps(bundle)))
        domains = [ind[0] for ind in indicators]
        self.assertIn("xn--mnchen-phish-dlb.de", domains)
        self.assertIn("valid.com", domains)
        self.assertNotIn("invalid..double..dot.com", domains)
        self.assertEqual(len(domains), 2)

    def test_ip_address_in_url_skipped(self) -> None:
        bundle = {
            "type": "bundle",
            "objects": [
                {"type": "indicator", "pattern": "[url:value = 'http://192.168.1.1/exploit.bin']"},
                {"type": "indicator", "pattern": "[url:value = 'https://c2.domain.org/exploit.bin']"},
            ],
        }
        indicators = list(parse_stix_bundle(json.dumps(bundle)))
        self.assertEqual(len(indicators), 1)
        self.assertEqual(indicators[0][0], "c2.domain.org")


class TestThreatIntelService(unittest.TestCase):
    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")
        self.service = ThreatIntelService(self.db)

    def tearDown(self) -> None:
        self.db.close()

    def test_clean_domain_lookup(self) -> None:
        res = self.service.lookup("clean-site.org")
        self.assertEqual(res.action, ThreatLookupAction.ALLOWED)
        self.assertEqual(res.reason_code, ThreatLookupReasonCode.CLEAN.value)

    def test_allowlist_precedence_over_threat_feed(self) -> None:
        src_id = self.db.add_feed_source(name="test-feed", kind="domain_list")
        self.db.add_indicator("github.com", source_id=src_id, threat_type="phishing")

        res_blocked = self.service.lookup("github.com")
        self.assertEqual(res_blocked.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(res_blocked.reason_code, ThreatLookupReasonCode.FEED_MATCH.value)

        self.db.add_allowlist_entry("github.com", match_type="suffix", reason="Developer platform")

        res_allowed = self.service.lookup("github.com")
        self.assertEqual(res_allowed.action, ThreatLookupAction.ALLOWED)
        self.assertEqual(res_allowed.reason_code, ThreatLookupReasonCode.ALLOWLIST.value)

        res_sub = self.service.lookup("api.github.com")
        self.assertEqual(res_sub.action, ThreatLookupAction.ALLOWED)
        self.assertEqual(res_sub.reason_code, ThreatLookupReasonCode.ALLOWLIST.value)

    def test_feed_ingestion_and_subdomain_blocking(self) -> None:
        src_id = self.db.add_feed_source(name="tracker-hosts", kind="hosts")
        content = "0.0.0.0 bad-domain.com\n0.0.0.0 evil-corp.org"
        fetched, added = self.service.ingest_content(src_id, "hosts", content, default_threat_type="adware")

        self.assertEqual(fetched, 2)
        self.assertEqual(added, 2)

        r1 = self.service.lookup("bad-domain.com")
        self.assertEqual(r1.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(r1.reason_code, ThreatLookupReasonCode.FEED_MATCH.value)
        self.assertEqual(r1.threat_type, "adware")

        r2 = self.service.lookup("sub.bad-domain.com")
        self.assertEqual(r2.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(r2.reason_code, ThreatLookupReasonCode.FEED_MATCH.value)

    def test_ingest_stix_bundle_end_to_end(self) -> None:
        src_id = self.db.add_feed_source(name="stix-threat-feed", kind="stix_taxii")
        bundle = {
            "type": "bundle",
            "id": "bundle--test",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--stix-uuid-999",
                    "pattern": "[domain-name:value = 'stix-malware.com']",
                    "confidence": 90,
                    "indicator_types": ["malware"],
                }
            ],
        }
        fetched, added = self.service.ingest_content(src_id, "stix_taxii", json.dumps(bundle))
        self.assertEqual(fetched, 1)
        self.assertEqual(added, 1)

        res = self.service.lookup("stix-malware.com")
        self.assertEqual(res.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(res.reason_code, ThreatLookupReasonCode.FEED_MATCH.value)
        self.assertEqual(res.threat_type, "c2_malware")
        self.assertAlmostEqual(res.confidence, 0.90, places=2)

        res_sub = self.service.lookup("cdn.stix-malware.com")
        self.assertEqual(res_sub.action, ThreatLookupAction.BLOCKED)

    def test_ingest_malformed_stix_raises_and_preserves_db(self) -> None:
        src_id = self.db.add_feed_source(name="stix-test", kind="stix_taxii")
        with self.assertRaises(ValueError):
            self.service.ingest_content(src_id, "stix_taxii", "{invalid json content...")


class TestFeedSyncResilience(unittest.TestCase):

    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")
        self.service = ThreatIntelService(self.db)
        self.src_id = self.db.add_feed_source(
            name="resilient-feed",
            kind="domain_list",
            url="https://example.com/feed.txt",
        )

    def tearDown(self) -> None:
        self.db.close()

    @patch("urllib.request.urlopen")
    def test_sync_retry_on_503_success_on_second_attempt(self, mock_urlopen: MagicMock) -> None:
        resp_503 = urllib.error.HTTPError(
            url="https://example.com/feed.txt",
            code=503,
            msg="Service Unavailable",
            hdrs={},
            fp=io.BytesIO(b""),
        )
        mock_success = MagicMock()
        mock_success.read.return_value = b"domain-recovered.org\n"
        mock_success.__enter__.return_value = mock_success

        mock_urlopen.side_effect = [resp_503, mock_success]

        fetched, added = self.service.sync_feed_url(
            source_id=self.src_id,
            max_retries=2,
            base_delay_s=0.01,
            max_delay_s=0.05,
        )
        self.assertEqual(fetched, 1)
        self.assertEqual(added, 1)
        self.assertEqual(mock_urlopen.call_count, 2)

        res = self.service.lookup("domain-recovered.org")
        self.assertEqual(res.action, ThreatLookupAction.BLOCKED)

    @patch("urllib.request.urlopen")
    def test_sync_exhausted_retries_preserves_last_known_good(self, mock_urlopen: MagicMock) -> None:
        self.service.ingest_content(self.src_id, "domain_list", "first-good-domain.com\n")
        self.assertEqual(self.service.lookup("first-good-domain.com").action, ThreatLookupAction.BLOCKED)

        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="https://example.com/feed.txt",
            code=500,
            msg="Internal Server Error",
            hdrs={},
            fp=io.BytesIO(b""),
        )

        with self.assertRaises(urllib.error.HTTPError):
            self.service.sync_feed_url(
                source_id=self.src_id,
                max_retries=2,
                base_delay_s=0.01,
                max_delay_s=0.05,
            )

        self.assertEqual(mock_urlopen.call_count, 3)

        res = self.service.lookup("first-good-domain.com")
        self.assertEqual(res.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(res.reason_code, ThreatLookupReasonCode.FEED_MATCH.value)

        conn = self.db._get_connection()
        sync_run = conn.execute("SELECT * FROM feed_sync_run WHERE source_id = ? ORDER BY id DESC LIMIT 1", (self.src_id,)).fetchone()
        self.assertEqual(sync_run["status"], "failed")

    @patch("urllib.request.urlopen")
    def test_sync_non_retryable_404_fails_immediately(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="https://example.com/feed.txt",
            code=404,
            msg="Not Found",
            hdrs={},
            fp=io.BytesIO(b""),
        )

        with self.assertRaises(urllib.error.HTTPError):
            self.service.sync_feed_url(
                source_id=self.src_id,
                max_retries=3,
                base_delay_s=0.01,
            )

        self.assertEqual(mock_urlopen.call_count, 1)

    @patch("urllib.request.urlopen")
    def test_sync_respects_retry_after_header(self, mock_urlopen: MagicMock) -> None:
        resp_429 = urllib.error.HTTPError(
            url="https://example.com/feed.txt",
            code=429,
            msg="Too Many Requests",
            hdrs={"Retry-After": "0.05"},
            fp=io.BytesIO(b""),
        )
        mock_success = MagicMock()
        mock_success.read.return_value = b"throttled-domain.com\n"
        mock_success.__enter__.return_value = mock_success

        mock_urlopen.side_effect = [resp_429, mock_success]

        t0 = time.monotonic()
        fetched, added = self.service.sync_feed_url(
            source_id=self.src_id,
            max_retries=1,
            base_delay_s=1.0,
            max_delay_s=5.0,
        )
        elapsed = time.monotonic() - t0

        self.assertEqual(fetched, 1)
        self.assertGreaterEqual(elapsed, 0.04)
        self.assertLess(elapsed, 0.5)

    def test_sync_stop_event_interrupts_backoff(self) -> None:
        stop_event = threading.Event()
        stop_event.set()

        with self.assertRaises(InterruptedError):
            self.service.sync_feed_url(
                source_id=self.src_id,
                stop_event=stop_event,
            )


class TestFeedConcurrencyAndScheduler(unittest.TestCase):

    def setUp(self) -> None:
        import tempfile
        self.temp_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.temp_file.close()
        self.db = DatabaseManager(self.temp_file.name)
        self.service = ThreatIntelService(self.db)
        self.src_id = self.db.add_feed_source(
            name="concurrency-feed",
            kind="domain_list",
            url="https://example.com/feed.txt",
        )

    def tearDown(self) -> None:
        import os
        self.db.close_all()
        try:
            os.unlink(self.temp_file.name)
        except OSError:
            pass

    @patch("urllib.request.urlopen")
    def test_concurrent_sync_raises_and_rejects_duplicate(self, mock_urlopen: MagicMock) -> None:
        barrier = threading.Barrier(2)
        sync_started = threading.Event()

        def slow_urlopen(req, timeout=10.0):
            sync_started.set()
            barrier.wait(timeout=2.0)
            mock_resp = MagicMock()
            mock_resp.read.return_value = b"slow-domain.com\n"
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        mock_urlopen.side_effect = slow_urlopen

        def run_sync():
            self.service.sync_feed_url(self.src_id)

        t1 = threading.Thread(target=run_sync)
        t1.start()

        sync_started.wait(timeout=2.0)

        with self.assertRaises(FeedSyncInProgressError):
            self.service.sync_feed_url(self.src_id, raise_on_concurrent=True)

        res = self.service.sync_feed_url(self.src_id, raise_on_concurrent=False)
        self.assertEqual(res, (0, 0))

        barrier.wait(timeout=2.0)
        t1.join(timeout=2.0)

    def test_scheduler_lifecycle_and_single_worker_guarantee(self) -> None:
        scheduler = FeedRefreshScheduler(self.service, check_interval_s=10.0)
        self.assertFalse(scheduler.is_running)

        scheduler.start()
        self.assertTrue(scheduler.is_running)

        with self.assertRaises(RuntimeError):
            scheduler.start()

        scheduler.stop()
        self.assertFalse(scheduler.is_running)


if __name__ == "__main__":
    unittest.main()
