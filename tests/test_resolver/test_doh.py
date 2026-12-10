import io
import unittest
from unittest.mock import MagicMock, patch

import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from common.models import QueryLogReasonCode
from dashboard.app import (
    DOH_MEDIA_TYPE,
    create_app,
    decode_base64url,
    encode_base64url,
)
from detection.dga import DGADetector
from detection.tunnel import TunnelDetector
from resolver.cache import DNSCache
from resolver.pipeline import ResolutionPipeline
from storage.db import DatabaseManager
from threat_intel.service import ThreatIntelService


class MockUpstreamPipeline(ResolutionPipeline):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.upstream_fail = False

    def _forward_upstream(self, query: dns.message.Message) -> dns.message.Message:
        if self.upstream_fail:
            raise TimeoutError("Simulated upstream timeout")
        resp = dns.message.make_response(query)
        qname = query.question[0].name
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
        resp.answer.append(dns.rrset.from_rdata(qname, 300, rdata))
        return resp


class TestDoHBase64url(unittest.TestCase):

    def test_encode_decode_roundtrip(self) -> None:
        payload = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        encoded = encode_base64url(payload)
        self.assertNotIn("=", encoded)
        self.assertNotIn("+", encoded)
        self.assertNotIn("/", encoded)

        decoded = decode_base64url(encoded)
        self.assertEqual(decoded, payload)

    def test_decode_with_padding(self) -> None:
        payload = b"hello world"
        import base64
        padded = base64.urlsafe_b64encode(payload).decode("ascii")
        self.assertEqual(decode_base64url(padded), payload)

    def test_decode_empty_and_invalid_types(self) -> None:
        with self.assertRaises(ValueError):
            decode_base64url("")
        with self.assertRaises(ValueError):
            decode_base64url("   ")
        with self.assertRaises(TypeError):
            decode_base64url(None)

    def test_decode_malformed_characters(self) -> None:
        with self.assertRaises(Exception):
            decode_base64url("???invalid-base64!!!")


class TestDoHEndpoint(unittest.TestCase):

    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")
        self.threat_intel = ThreatIntelService(self.db)
        self.cache = DNSCache()
        self.dga_detector = DGADetector.with_trained_model(timeout_ms=500.0)
        self.pipeline = MockUpstreamPipeline(
            db=self.db,
            threat_intel=self.threat_intel,
            dga_detector=self.dga_detector,
            cache=self.cache,
        )
        self.app = create_app(
            db=self.db,
            pipeline=self.pipeline,
            threat_intel=self.threat_intel,
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.db.close()

    def test_post_valid_dns_message(self) -> None:
        query = dns.message.make_query("example.com", dns.rdatatype.A)
        query.id = 0x4321
        wire_query = query.to_wire()

        resp = self.client.post(
            "/dns-query",
            data=wire_query,
            headers={
                "Content-Type": DOH_MEDIA_TYPE,
                "Accept": DOH_MEDIA_TYPE,
                "X-Forwarded-For": "10.0.0.5",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("Content-Type"), DOH_MEDIA_TYPE)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0x4321)
        self.assertEqual(resp_msg.rcode(), dns.rcode.NOERROR)
        self.assertEqual(len(resp_msg.answer), 1)
        self.assertEqual(resp_msg.answer[0][0].to_text(), "93.184.216.34")

        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["qname"], "example.com")
        self.assertEqual(logs[0]["client_ip"], "10.0.0.5")
        self.assertEqual(logs[0]["transport"], "doh")
        self.assertEqual(logs[0]["action"], "allowed")
        self.assertEqual(logs[0]["reason_code"], "upstream")

    def test_get_valid_dns_message(self) -> None:
        query = dns.message.make_query("python.org", dns.rdatatype.A)
        query.id = 0x8899
        wire_query = query.to_wire()
        b64_param = encode_base64url(wire_query)

        resp = self.client.get(
            f"/dns-query?dns={b64_param}",
            headers={
                "Accept": DOH_MEDIA_TYPE,
                "X-Forwarded-For": "192.168.1.50",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("Content-Type"), DOH_MEDIA_TYPE)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0x8899)
        self.assertEqual(resp_msg.rcode(), dns.rcode.NOERROR)

        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["qname"], "python.org")
        self.assertEqual(logs[0]["client_ip"], "192.168.1.50")
        self.assertEqual(logs[0]["transport"], "doh")

    def test_post_unsupported_media_type(self) -> None:
        resp = self.client.post(
            "/dns-query",
            data=b'{"domain": "example.com"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(resp.status_code, 415)

        resp_plain = self.client.post(
            "/dns-query",
            data=b"example.com",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(resp_plain.status_code, 415)

    def test_not_acceptable_header(self) -> None:
        query = dns.message.make_query("example.com", dns.rdatatype.A)
        resp = self.client.post(
            "/dns-query",
            data=query.to_wire(),
            headers={
                "Content-Type": DOH_MEDIA_TYPE,
                "Accept": "text/html",
            },
        )
        self.assertEqual(resp.status_code, 406)

    def test_empty_requests(self) -> None:
        resp_post = self.client.post(
            "/dns-query",
            data=b"",
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp_post.status_code, 400)

        resp_get_missing = self.client.get("/dns-query")
        self.assertEqual(resp_get_missing.status_code, 400)

        resp_get_empty = self.client.get("/dns-query?dns=")
        self.assertEqual(resp_get_empty.status_code, 400)

    def test_malformed_requests(self) -> None:
        resp_bad_b64 = self.client.get("/dns-query?dns=!!!not_valid_b64!!!")
        self.assertEqual(resp_bad_b64.status_code, 400)

        resp_bad_wire = self.client.post(
            "/dns-query",
            data=b"\x00\x01\x02",
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp_bad_wire.status_code, 400)

    def test_oversized_request(self) -> None:
        oversized = b"\x00" * 70000
        resp = self.client.post(
            "/dns-query",
            data=oversized,
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp.status_code, 413)

    def test_doh_threat_intelligence_blocking(self) -> None:
        src_id = self.db.add_feed_source(name="test-feed", kind="domain_list")
        self.db.add_indicator("evil-phish.net", source_id=src_id, threat_type="phishing")

        query = dns.message.make_query("evil-phish.net", dns.rdatatype.A)
        query.id = 0x5555

        resp = self.client.post(
            "/dns-query",
            data=query.to_wire(),
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp.status_code, 200)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0x5555)
        self.assertEqual(len(resp_msg.answer), 1)
        self.assertEqual(resp_msg.answer[0][0].to_text(), "0.0.0.0")

        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(logs[0]["action"], "blocked")
        self.assertEqual(logs[0]["reason_code"], "feed_match")
        self.assertEqual(logs[0]["transport"], "doh")

    def test_doh_allowlist_precedence(self) -> None:
        src_id = self.db.add_feed_source(name="test-feed", kind="domain_list")
        self.db.add_indicator("safe-corp.com", source_id=src_id, threat_type="malware")
        self.db.add_allowlist_entry("safe-corp.com", reason="Company domain")

        query = dns.message.make_query("safe-corp.com", dns.rdatatype.A)
        query.id = 0x7777

        resp = self.client.post(
            "/dns-query",
            data=query.to_wire(),
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp.status_code, 200)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0x7777)
        self.assertEqual(resp_msg.answer[0][0].to_text(), "93.184.216.34")

        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(logs[0]["action"], "allowed")
        self.assertEqual(logs[0]["reason_code"], "allowlist")
        self.assertEqual(logs[0]["transport"], "doh")

    def test_doh_dga_blocking(self) -> None:
        dga_domain = "cvyh1po636avyrsxebwbkn7.ddns.net"
        query = dns.message.make_query(dga_domain, dns.rdatatype.A)
        query.id = 0x9999

        resp = self.client.post(
            "/dns-query",
            data=query.to_wire(),
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp.status_code, 200)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0x9999)
        self.assertEqual(resp_msg.answer[0][0].to_text(), "0.0.0.0")

        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(logs[0]["action"], "blocked")
        self.assertEqual(logs[0]["reason_code"], "dga_model")
        self.assertEqual(logs[0]["transport"], "doh")

    def test_doh_tunnel_blocking(self) -> None:
        from detection.base import ModelRegistry
        self.pipeline.dga_detector = DGADetector(registry=ModelRegistry())

        client_ip = "192.168.1.77"
        reg_domain = "tunnel-exfil-doh.com"

        for i in range(12):
            sub = f"chunk{i:03d}deadbeef0123456789abcdef0123456789.{reg_domain}"
            q = dns.message.make_query(sub, dns.rdatatype.TXT)
            self.client.post(
                "/dns-query",
                data=q.to_wire(),
                headers={"Content-Type": DOH_MEDIA_TYPE, "X-Forwarded-For": client_ip},
            )

        probe = f"chunk999deadbeef0123456789abcdef0123456789.{reg_domain}"
        q_probe = dns.message.make_query(probe, dns.rdatatype.TXT)
        q_probe.id = 0xbeef
        resp = self.client.post(
            "/dns-query",
            data=q_probe.to_wire(),
            headers={"Content-Type": DOH_MEDIA_TYPE, "X-Forwarded-For": client_ip},
        )
        self.assertEqual(resp.status_code, 200)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0xbeef)
        self.assertEqual(resp_msg.rcode(), dns.rcode.NXDOMAIN)

        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(logs[0]["action"], "blocked")
        self.assertEqual(logs[0]["reason_code"], "tunnel_model")
        self.assertEqual(logs[0]["transport"], "doh")
        self.assertEqual(logs[0]["client_ip"], client_ip)

    def test_doh_upstream_timeout_returns_servfail_wire_response(self) -> None:
        self.pipeline.upstream_fail = True

        query = dns.message.make_query("clean-domain.org", dns.rdatatype.A)
        query.id = 0x1122

        resp = self.client.post(
            "/dns-query",
            data=query.to_wire(),
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )
        self.assertEqual(resp.status_code, 200)

        resp_msg = dns.message.from_wire(resp.data)
        self.assertEqual(resp_msg.id, 0x1122)
        self.assertEqual(resp_msg.rcode(), dns.rcode.SERVFAIL)

    def test_udp_pipeline_still_records_udp_transport(self) -> None:
        query = dns.message.make_query("direct-udp.com", dns.rdatatype.A)
        decision = self.pipeline.resolve(query, client_ip="10.10.10.10", transport="udp")

        self.assertEqual(decision.transport, "udp")
        logs = self.db.get_recent_query_logs(limit=1)
        self.assertEqual(logs[0]["transport"], "udp")


if __name__ == "__main__":
    unittest.main()
