import tempfile
import unittest
from pathlib import Path

import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from common.models import QueryLogReasonCode
from dashboard.app import create_app
from detection.dga import DGADetector
from resolver.cache import DNSCache
from resolver.pipeline import ResolutionPipeline
from resolver.server import DNSServer
from storage.db import DatabaseManager
from threat_intel.service import ThreatIntelService


class MockUpstreamResolutionPipeline(ResolutionPipeline):

    def _forward_upstream(self, query: dns.message.Message) -> dns.message.Message:
        resp = dns.message.make_response(query)
        qname = query.question[0].name
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
        resp.answer.append(dns.rrset.from_rdata(qname, 300, rdata))
        return resp


class TestEndToEndDNSFilteringService(unittest.TestCase):
    shared_dga_detector = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.shared_dga_detector = DGADetector.with_trained_model()

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = Path(self.tmpdir.name) / "e2e_test.db"
        self.db = DatabaseManager(self.db_path)
        self.threat_intel = ThreatIntelService(self.db)
        self.cache = DNSCache()
        self.pipeline = MockUpstreamResolutionPipeline(
            db=self.db,
            threat_intel=self.threat_intel,
            dga_detector=self.shared_dga_detector,
            cache=self.cache,
        )
        self.app = create_app(db=self.db, pipeline=self.pipeline, threat_intel=self.threat_intel)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.db.close_all()
        try:
            self.tmpdir.cleanup()
        except Exception:
            pass

    def test_full_pipeline_multi_tier_resolution(self) -> None:
        src_id = self.db.add_feed_source("malware-feed", "domain_list")
        self.db.add_indicator("known-c2.evil.org", source_id=src_id, threat_type="c2")
        self.db.add_indicator("phish-target.net", source_id=src_id, threat_type="phishing")
        self.db.add_allowlist_entry("whitelisted-corp.internal", reason="Company portal")

        q_benign = dns.message.make_query("python.org", dns.rdatatype.A)
        d_benign = self.pipeline.resolve(q_benign, client_ip="192.168.1.10")
        self.assertEqual(d_benign.action, "allowed")
        self.assertEqual(d_benign.reason_code, QueryLogReasonCode.UPSTREAM.value)
        self.assertEqual(d_benign.response.answer[0][0].to_text(), "93.184.216.34")

        d_cache = self.pipeline.resolve(q_benign, client_ip="192.168.1.10")
        self.assertEqual(d_cache.action, "allowed")
        self.assertEqual(d_cache.reason_code, QueryLogReasonCode.CACHE_HIT.value)

        q_allow = dns.message.make_query("whitelisted-corp.internal", dns.rdatatype.A)
        d_allow = self.pipeline.resolve(q_allow, client_ip="192.168.1.10")
        self.assertEqual(d_allow.action, "allowed")
        self.assertEqual(d_allow.reason_code, QueryLogReasonCode.ALLOWLIST.value)

        q_feed = dns.message.make_query("known-c2.evil.org", dns.rdatatype.A)
        d_feed = self.pipeline.resolve(q_feed, client_ip="192.168.1.200")
        self.assertEqual(d_feed.action, "blocked")
        self.assertEqual(d_feed.reason_code, QueryLogReasonCode.FEED_MATCH.value)
        self.assertEqual(d_feed.response.answer[0][0].to_text(), "0.0.0.0")

        dga_domain = "cvyh1po636avyrsxebwbkn7.ddns.net"
        q_dga = dns.message.make_query(dga_domain, dns.rdatatype.A)
        d_dga = self.pipeline.resolve(q_dga, client_ip="192.168.1.200")
        self.assertEqual(d_dga.action, "blocked")
        self.assertEqual(d_dga.reason_code, QueryLogReasonCode.DGA_MODEL.value)
        self.assertEqual(d_dga.model_name, "dga_baseline_rf")
        self.assertGreaterEqual(d_dga.model_score, 0.5)
        self.assertEqual(d_dga.response.answer[0][0].to_text(), "0.0.0.0")

        q_policy = dns.message.make_query("gambling-site.com", dns.rdatatype.A)
        decision_policy = self.pipeline.resolve(q_policy, client_ip="192.168.1.99")
        q_bad = dns.message.make_query("-badlabel.com", dns.rdatatype.A)
        d_bad = self.pipeline.resolve(q_bad, client_ip="192.168.1.99")
        self.assertEqual(d_bad.action, "blocked")
        self.assertEqual(d_bad.reason_code, QueryLogReasonCode.POLICY.value)
        self.assertEqual(d_bad.response.rcode(), dns.rcode.FORMERR)
        self.assertEqual(d_bad.qname, "malformed.invalid")

        logs = self.db.get_recent_query_logs(limit=20)
        self.assertEqual(len(logs), 7)
        reasons_logged = {log["reason_code"] for log in logs}
        self.assertIn("upstream", reasons_logged)
        self.assertIn("cache_hit", reasons_logged)
        self.assertIn("allowlist", reasons_logged)
        self.assertIn("feed_match", reasons_logged)
        self.assertIn("dga_model", reasons_logged)
        self.assertIn("policy", reasons_logged)

        malformed_records = [log for log in logs if log["qname"] == "malformed.invalid"]
        self.assertEqual(len(malformed_records), 1)
        self.assertEqual(malformed_records[0]["action"], "blocked")
        self.assertEqual(malformed_records[0]["reason_code"], QueryLogReasonCode.POLICY.value)
        self.assertEqual(malformed_records[0]["upstream_rcode"], "FORMERR")

        attrib = self.db.get_blocked_by_source_ip()
        self.assertEqual(len(attrib), 2)
        top_infected = attrib[0]
        self.assertEqual(top_infected["client_ip"], "192.168.1.200")
        self.assertEqual(top_infected["blocked"], 2)
        self.assertEqual(top_infected["distinct_bad"], 2)

        resp_status = self.client.get("/api/status")
        self.assertEqual(resp_status.status_code, 200)
        status_data = resp_status.get_json()
        summary = status_data["summary"]
        self.assertEqual(summary["total_queries"], 7)
        self.assertEqual(summary["allowed_queries"], 4)
        self.assertEqual(summary["blocked_queries"], 3)
        self.assertEqual(summary["infected_clients"], 2)

        resp_attrib = self.client.get("/api/threats/source-ips")
        self.assertEqual(resp_attrib.status_code, 200)
        self.assertEqual(len(resp_attrib.get_json()["source_ips"]), 2)

    def test_live_udp_server_end_to_end(self) -> None:
        server = DNSServer(host="127.0.0.1", port=0, pipeline=self.pipeline)
        server.start(block=False)
        self.assertTrue(server.is_running)
        port = server.port

        try:
            q1 = dns.message.make_query("example.org", dns.rdatatype.A)
            r1 = dns.query.udp(q1, where="127.0.0.1", port=port, timeout=3.0)
            self.assertIsNotNone(r1)
            self.assertEqual(r1.answer[0][0].to_text(), "93.184.216.34")

            q2 = dns.message.make_query("cvyh1po636avyrsxebwbkn7.ddns.net", dns.rdatatype.A)
            r2 = dns.query.udp(q2, where="127.0.0.1", port=port, timeout=3.0)
            self.assertIsNotNone(r2)
            self.assertEqual(r2.answer[0][0].to_text(), "0.0.0.0")

            malformed_wire = (
                b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x07example\x03com\x01/\x00\x00\x01\x00\x01"
            )
            q_malformed = dns.message.from_wire(malformed_wire)
            r_malformed = dns.query.udp(q_malformed, where="127.0.0.1", port=port, timeout=3.0)
            self.assertIsNotNone(r_malformed)
            self.assertEqual(r_malformed.rcode(), dns.rcode.FORMERR)

            q3 = dns.message.make_query("subsequent-valid.org", dns.rdatatype.A)
            r3 = dns.query.udp(q3, where="127.0.0.1", port=port, timeout=3.0)
            self.assertIsNotNone(r3)
            self.assertEqual(r3.rcode(), dns.rcode.NOERROR)
            self.assertEqual(r3.answer[0][0].to_text(), "93.184.216.34")

        finally:
            server.stop()
            self.assertFalse(server.is_running)
