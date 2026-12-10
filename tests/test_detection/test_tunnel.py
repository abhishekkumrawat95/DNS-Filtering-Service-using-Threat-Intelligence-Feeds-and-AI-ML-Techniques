from __future__ import annotations

import concurrent.futures
import time
import unittest
from typing import Any, List

import dns.message
import dns.rcode
import dns.rdatatype

from common.domain import extract_registered_domain
from common.models import DetectionResult, DetectionStatus, QueryLogReasonCode
from detection.base import ModelRegistry
from detection.dga import DGADetector
from detection.tunnel import (
    TunnelDetector,
    TunnelWindowFeatures,
    TunnelWindowTracker,
    calculate_shannon_entropy,
)
from resolver.cache import DNSCache
from resolver.pipeline import ResolutionPipeline
from storage.db import DatabaseManager


class TestShannonEntropy(unittest.TestCase):

    def test_empty_string(self) -> None:
        self.assertEqual(calculate_shannon_entropy(""), 0.0)

    def test_single_repeated_character(self) -> None:
        self.assertEqual(calculate_shannon_entropy("aaaaaaa"), 0.0)

    def test_uniform_distribution(self) -> None:
        self.assertAlmostEqual(calculate_shannon_entropy("abcd"), 2.0)

    def test_high_entropy_hex_payload(self) -> None:
        payload = "7a8f1b3c9e2d4f6a0b5c8e1d3f7a9b2c"
        ent = calculate_shannon_entropy(payload)
        self.assertGreater(ent, 3.5)


class TestTunnelWindowTracker(unittest.TestCase):

    def test_single_query_recording(self) -> None:
        tracker = TunnelWindowTracker(window_duration_s=10.0)
        reg_domain, feats = tracker.record_query(
            client_ip="192.168.1.50",
            normalized_domain="chunk01.exfil.synthetic-corp.co.uk",
            qtype="TXT",
            timestamp=1000.0,
        )
        self.assertEqual(reg_domain, "synthetic-corp.co.uk")
        self.assertIsNotNone(feats)
        assert feats is not None
        self.assertEqual(feats.query_count, 1)
        self.assertEqual(feats.distinct_subdomain_count, 1)
        self.assertEqual(feats.client_ip, "192.168.1.50")
        self.assertEqual(feats.registered_domain, "synthetic-corp.co.uk")
        self.assertEqual(feats.txt_ratio, 1.0)

    def test_window_expiration(self) -> None:
        tracker = TunnelWindowTracker(window_duration_s=5.0)

        tracker.record_query("10.0.0.1", "a.synthetic-test.com", timestamp=100.0)
        tracker.record_query("10.0.0.1", "b.synthetic-test.com", timestamp=102.0)

        _, feats = tracker.record_query("10.0.0.1", "c.synthetic-test.com", timestamp=106.0)
        self.assertIsNotNone(feats)
        assert feats is not None
        self.assertEqual(feats.query_count, 2)

    def test_bounded_memory_max_tracked_keys(self) -> None:
        tracker = TunnelWindowTracker(window_duration_s=60.0, max_tracked_keys=3)

        tracker.record_query("10.0.0.1", "sub.domain1.test", timestamp=1.0)
        tracker.record_query("10.0.0.2", "sub.domain2.test", timestamp=2.0)
        tracker.record_query("10.0.0.3", "sub.domain3.test", timestamp=3.0)
        self.assertEqual(tracker.active_key_count, 3)

        tracker.record_query("10.0.0.4", "sub.domain4.test", timestamp=4.0)
        self.assertEqual(tracker.active_key_count, 3)
        self.assertIsNone(tracker.get_window_features("10.0.0.1", "domain1.test", timestamp=5.0))
        self.assertIsNotNone(tracker.get_window_features("10.0.0.4", "domain4.test", timestamp=5.0))

    def test_prune_stale(self) -> None:
        tracker = TunnelWindowTracker(window_duration_s=5.0)
        tracker.record_query("10.0.0.1", "sub.domain1.test", timestamp=10.0)
        tracker.record_query("10.0.0.2", "sub.domain2.test", timestamp=14.0)
        self.assertEqual(tracker.active_key_count, 2)

        pruned = tracker.prune_stale(now=16.0)
        self.assertEqual(pruned, 1)
        self.assertEqual(tracker.active_key_count, 1)

    def test_concurrent_recording_thread_safety(self) -> None:
        tracker = TunnelWindowTracker(window_duration_s=30.0, max_tracked_keys=500)

        def worker(client_id: int) -> None:
            ip = f"10.0.0.{client_id}"
            for i in range(20):
                tracker.record_query(ip, f"sub{i}.synthetic-thread.test", timestamp=time.time())

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(worker, cid) for cid in range(8)]
            for f in concurrent.futures.as_completed(futures):
                f.result()

        self.assertEqual(tracker.active_key_count, 8)


class TestTunnelDetector(unittest.TestCase):

    def setUp(self) -> None:
        self.detector = TunnelDetector.with_telemetry_tracker(min_queries=5, threshold=0.65)

    def test_insufficient_history_returns_skipped_never_benign(self) -> None:
        for i in range(4):
            res = self.detector.predict(f"chunk{i}.exfil.synthetic-tunnel.test", client_ip="192.168.1.10")
            self.assertEqual(res.status, DetectionStatus.SKIPPED)
            self.assertFalse(res.is_benign, "Insufficient history must never be benign")
            self.assertIsNone(res.is_threat)
            self.assertIsNone(res.score)

    def test_dns_tunneling_traffic_detected(self) -> None:
        client_ip = "192.168.1.100"
        high_entropy_chunks = [
            "7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a",
            "8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b",
            "9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c",
            "0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d",
            "1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e",
            "2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f",
        ]

        results: List[DetectionResult] = []
        for chunk in high_entropy_chunks:
            qname = f"{chunk}.exfil.synthetic-tunnel.test"
            res = self.detector.predict(qname, client_ip=client_ip, qtype="TXT")
            results.append(res)

        for r in results[:4]:
            self.assertEqual(r.status, DetectionStatus.SKIPPED)

        for r in results[4:]:
            self.assertEqual(r.status, DetectionStatus.SUCCESS)
            self.assertTrue(r.is_threat)
            self.assertTrue(r.is_malicious)
            self.assertFalse(r.is_benign)
            assert r.score is not None
            self.assertGreaterEqual(r.score, 0.65)

    def test_normal_repetitive_traffic_not_flagged(self) -> None:
        client_ip = "192.168.1.200"
        for _ in range(10):
            res = self.detector.predict("api.synthetic-legit.com", client_ip=client_ip, qtype="A")

        self.assertEqual(res.status, DetectionStatus.SUCCESS)
        self.assertFalse(res.is_threat)
        self.assertTrue(res.is_benign)
        assert res.score is not None
        self.assertLess(res.score, 0.40)

    def test_invalid_domain_input_gives_error_never_benign(self) -> None:
        res = self.detector.predict("bad..domain..test")
        self.assertEqual(res.status, DetectionStatus.ERROR)
        self.assertFalse(res.is_benign)
        self.assertIsNone(res.is_threat)

    def test_registered_model_dispatch_precedence(self) -> None:
        reg = ModelRegistry()
        reg.register("tunnel_baseline_rf", "unset", lambda f: (True, 0.94))
        detector = TunnelDetector(registry=reg)
        res = detector.predict("test.synthetic.org")
        self.assertEqual(res.status, DetectionStatus.SUCCESS)
        self.assertTrue(res.is_malicious)
        self.assertAlmostEqual(res.score, 0.94)


class TestPipelineTunnelIntegration(unittest.TestCase):

    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")
        self.dga_detector = DGADetector(registry=ModelRegistry())
        self.tunnel_detector = TunnelDetector.with_telemetry_tracker(min_queries=5, threshold=0.65)
        self.pipeline = ResolutionPipeline(
            db=self.db,
            dga_detector=self.dga_detector,
            tunnel_detector=self.tunnel_detector,
        )

    def tearDown(self) -> None:
        self.db.close_all()

    def test_pipeline_tunnel_traffic_blocked_with_reason_code(self) -> None:
        client_ip = "192.168.5.55"
        high_entropy_chunks = [
            "3f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a",
            "4a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b",
            "5b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c",
            "6c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d",
            "7d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e",
            "8e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f",
        ]

        decisions = []
        for chunk in high_entropy_chunks:
            qname = f"{chunk}.exfil.synthetic-pipeline-tunnel.test"
            msg = dns.message.make_query(qname, dns.rdatatype.TXT)
            dec = self.pipeline.resolve(msg, client_ip=client_ip)
            decisions.append(dec)

        blocked_dec = decisions[-1]
        self.assertEqual(blocked_dec.action, "blocked")
        self.assertEqual(blocked_dec.reason_code, QueryLogReasonCode.TUNNEL_MODEL.value)
        self.assertEqual(blocked_dec.model_name, "tunnel_window_analyzer")
        self.assertIsNotNone(blocked_dec.model_score)

        conn = self.db._get_connection()
        rows = conn.execute(
            "SELECT * FROM query_log WHERE reason_code = 'tunnel_model'"
        ).fetchall()
        self.assertGreaterEqual(len(rows), 1)
        row = dict(rows[0])
        self.assertEqual(row["reason_code"], "tunnel_model")
        self.assertEqual(row["action"], "blocked")
        self.assertEqual(row["client_ip"], client_ip)


if __name__ == "__main__":
    unittest.main()
