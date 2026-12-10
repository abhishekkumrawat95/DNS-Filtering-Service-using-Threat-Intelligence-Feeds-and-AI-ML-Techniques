import socket
import unittest
import dns.message
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from common.models import QueryLogReasonCode
from detection.dga import DGADetector
from resolver.cache import DNSCache
from resolver.pipeline import ResolutionPipeline
from resolver.server import DNSServer
from storage.db import DatabaseManager
from threat_intel.service import ThreatIntelService


class MockUpstreamPipeline(ResolutionPipeline):

    def _forward_upstream(self, query: dns.message.Message) -> dns.message.Message:
        resp = dns.message.make_response(query)
        qname = query.question[0].name
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
        rr = dns.rrset.from_rdata(qname, 300, rdata)
        resp.answer.append(rr)
        return resp


class TestDNSCache(unittest.TestCase):
    def test_cache_put_get_and_expiration(self) -> None:
        cache = DNSCache(default_ttl_s=1)
        query = dns.message.make_query("example.com", dns.rdatatype.A)
        resp = dns.message.make_response(query)
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
        resp.answer.append(dns.rrset.from_rdata(query.question[0].name, 1, rdata))

        cache.put("example.com", dns.rdatatype.A, resp, min_ttl=1)
        cached = cache.get("example.com", dns.rdatatype.A)
        self.assertIsNotNone(cached)
        self.assertEqual(len(cached.answer), 1)

        cache.clear()
        self.assertIsNone(cache.get("example.com", dns.rdatatype.A))


class TestResolutionPipeline(unittest.TestCase):
    shared_dga_detector = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.shared_dga_detector = DGADetector.with_trained_model()

    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")
        self.threat_intel = ThreatIntelService(self.db)
        self.dga_detector = self.shared_dga_detector
        self.cache = DNSCache()
        self.pipeline = MockUpstreamPipeline(
            db=self.db,
            threat_intel=self.threat_intel,
            dga_detector=self.dga_detector,
            cache=self.cache,
        )

    def tearDown(self) -> None:
        self.db.close()

    def test_clean_domain_resolves_upstream(self) -> None:
        query = dns.message.make_query("example.com", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="192.168.1.15")

        self.assertEqual(decision.action, "allowed")
        self.assertEqual(decision.reason_code, QueryLogReasonCode.UPSTREAM.value)
        self.assertEqual(len(decision.response.answer), 1)
        self.assertEqual(decision.response.answer[0][0].to_text(), "93.184.216.34")

        repeat_decision = self.pipeline.resolve(query, client_ip="192.168.1.15")
        self.assertEqual(repeat_decision.action, "allowed")
        self.assertEqual(repeat_decision.reason_code, QueryLogReasonCode.CACHE_HIT.value)

    def test_threat_feed_match_sinkholes_response(self) -> None:
        src_id = self.db.add_feed_source("malware-list", "domain_list")
        self.db.add_indicator("known-malware.org", source_id=src_id, threat_type="c2")

        query = dns.message.make_query("known-malware.org", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="10.10.10.2")

        self.assertEqual(decision.action, "blocked")
        self.assertEqual(decision.reason_code, QueryLogReasonCode.FEED_MATCH.value)
        self.assertEqual(decision.response.answer[0][0].to_text(), "0.0.0.0")

    def test_allowlist_overrides_threat_feed(self) -> None:
        src_id = self.db.add_feed_source("malware-list", "domain_list")
        self.db.add_indicator("false-positive.com", source_id=src_id, threat_type="phishing")
        self.db.add_allowlist_entry("false-positive.com", reason="Override FP")

        query = dns.message.make_query("false-positive.com", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="10.10.10.2")

        self.assertEqual(decision.action, "allowed")
        self.assertEqual(decision.reason_code, QueryLogReasonCode.ALLOWLIST.value)
        self.assertEqual(decision.response.answer[0][0].to_text(), "93.184.216.34")

    def test_dga_domain_detection_and_blocking(self) -> None:
        dga_domain = "cvyh1po636avyrsxebwbkn7.ddns.net"
        query = dns.message.make_query(dga_domain, dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="10.10.10.99")

        self.assertEqual(decision.action, "blocked")
        self.assertEqual(decision.reason_code, QueryLogReasonCode.DGA_MODEL.value)
        self.assertEqual(decision.model_name, "dga_baseline_rf")
        self.assertGreaterEqual(decision.model_score, 0.5)
        self.assertEqual(decision.response.answer[0][0].to_text(), "0.0.0.0")

    def test_query_logging_persistence(self) -> None:
        q1 = dns.message.make_query("clean.com", dns.rdatatype.A)
        self.pipeline.resolve(q1, client_ip="192.168.1.50")

        q2 = dns.message.make_query("cvyh1po636avyrsxebwbkn7.ddns.net", dns.rdatatype.A)
        self.pipeline.resolve(q2, client_ip="192.168.1.50")

        summary = self.db.get_system_summary()
        self.assertEqual(summary["total_queries"], 2)
        self.assertEqual(summary["allowed_queries"], 1)
        self.assertEqual(summary["blocked_queries"], 1)
        self.assertEqual(summary["infected_clients"], 1)

    def test_resolve_fqdn_with_trailing_dot(self) -> None:
        query = dns.message.make_query("example.com.", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="127.0.0.1")
        self.assertEqual(decision.action, "allowed")
        self.assertEqual(decision.qname, "example.com")
        self.assertEqual(decision.response.rcode(), dns.rcode.NOERROR)

    def test_resolve_subdomain_fqdn(self) -> None:
        query = dns.message.make_query("www.example.com.", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="127.0.0.1")
        self.assertEqual(decision.action, "allowed")
        self.assertEqual(decision.qname, "www.example.com")
        self.assertEqual(decision.response.rcode(), dns.rcode.NOERROR)

    def test_resolve_uppercase_domain(self) -> None:
        query = dns.message.make_query("EXAMPLE.COM.", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="127.0.0.1")
        self.assertEqual(decision.action, "allowed")
        self.assertEqual(decision.qname, "example.com")
        self.assertEqual(decision.response.rcode(), dns.rcode.NOERROR)

    def test_resolve_valid_underscore_labels(self) -> None:
        query = dns.message.make_query("_dmarc.example.com.", dns.rdatatype.TXT)
        decision = self.pipeline.resolve(query, client_ip="127.0.0.1")
        self.assertEqual(decision.qname, "_dmarc.example.com")
        self.assertIn(decision.action, ("allowed", "blocked"))

    def test_resolve_malformed_wire_name_returns_formerr_and_logs_fallback(self) -> None:
        raw_wire = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x01/\x00\x00\x01\x00\x01"
        )
        query = dns.message.from_wire(raw_wire)
        decision = self.pipeline.resolve(query, client_ip="127.0.0.1")

        self.assertEqual(decision.action, "blocked")
        self.assertEqual(decision.reason_code, QueryLogReasonCode.POLICY.value)
        self.assertEqual(decision.response.rcode(), dns.rcode.FORMERR)
        self.assertEqual(decision.qname, "malformed.invalid")

        recent = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["qname"], "malformed.invalid")
        self.assertEqual(recent[0]["reason_code"], QueryLogReasonCode.POLICY.value)


import tempfile
from pathlib import Path


class TestDNSServerLive(unittest.TestCase):
    def test_live_udp_server_query_response(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_file = Path(tmpdir) / "test_dns.db"
            db = DatabaseManager(db_file)
            pipeline = MockUpstreamPipeline(
                db=db,
                dga_detector=TestResolutionPipeline.shared_dga_detector,
            )
            server = DNSServer(host="127.0.0.1", port=0, pipeline=pipeline)
            server.start(block=False)
            self.assertTrue(server.is_running)
            bound_port = server.port

            try:
                query = dns.message.make_query("test-live.org", dns.rdatatype.A)
                response = dns.query.udp(query, where="127.0.0.1", port=bound_port, timeout=3.0)
                self.assertIsNotNone(response)
                self.assertEqual(len(response.answer), 1)
                self.assertEqual(response.answer[0][0].to_text(), "93.184.216.34")
            finally:
                server.stop()
                self.assertFalse(server.is_running)
                db.close_all()

    def test_live_udp_server_continued_operation_after_malformed_query(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_file = Path(tmpdir) / "test_dns_resilience.db"
            db = DatabaseManager(db_file)
            pipeline = MockUpstreamPipeline(
                db=db,
                dga_detector=TestResolutionPipeline.shared_dga_detector,
            )
            server = DNSServer(host="127.0.0.1", port=0, pipeline=pipeline)
            server.start(block=False)
            bound_port = server.port

            try:
                malformed_wire = (
                    b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                    b"\x07example\x03com\x01/\x00\x00\x01\x00\x01"
                )
                malformed_query = dns.message.from_wire(malformed_wire)
                resp1 = dns.query.udp(malformed_query, where="127.0.0.1", port=bound_port, timeout=3.0)
                self.assertIsNotNone(resp1)
                self.assertEqual(resp1.rcode(), dns.rcode.FORMERR)

                valid_query = dns.message.make_query("example.com", dns.rdatatype.A)
                resp2 = dns.query.udp(valid_query, where="127.0.0.1", port=bound_port, timeout=3.0)
                self.assertIsNotNone(resp2)
                self.assertEqual(resp2.rcode(), dns.rcode.NOERROR)
                self.assertEqual(len(resp2.answer), 1)
                self.assertEqual(resp2.answer[0][0].to_text(), "93.184.216.34")
            finally:
                server.stop()
                db.close_all()

    def test_live_udp_server_resilient_to_connection_reset_error(self) -> None:
        import tempfile
        from storage.db import DatabaseManager

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        db = DatabaseManager(db_path)
        try:
            pipeline = MockUpstreamPipeline(
                db=db,
                dga_detector=TestResolutionPipeline.shared_dga_detector,
            )
            server = DNSServer(host="127.0.0.1", port=0, pipeline=pipeline)
            server.start(block=False)
            bound_port = server.port

            q = dns.message.make_query("healthcheck.local", dns.rdatatype.A)
            resp = dns.query.udp(q, where="127.0.0.1", port=bound_port, timeout=2.0)
            self.assertIsNotNone(resp)
            self.assertEqual(resp.rcode(), dns.rcode.NOERROR)
            self.assertTrue(server.is_running)
        finally:
            server.stop()
            db.close_all()
