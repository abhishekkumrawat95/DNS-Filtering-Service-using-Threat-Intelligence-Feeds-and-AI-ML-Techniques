"""
Unit tests for domain normalization, reversal, and shared data models.
"""
from __future__ import annotations

import unittest

from common.domain import (
    MAX_DOMAIN_LENGTH,
    MAX_LABEL_LENGTH,
    is_subdomain_or_exact,
    normalize_dns_name,
    normalize_domain,
    reverse_domain,
)
from common.models import (
    VALID_QUERY_LOG_REASON_CODES,
    DetectionResult,
    DetectionStatus,
    QueryLogReasonCode,
    QueryLogRecord,
    ThreatLookupAction,
    ThreatLookupReasonCode,
    ThreatLookupResult,
)


class TestDomainNormalization(unittest.TestCase):
    """Test suite for domain normalization according to RFC standards and project requirements."""

    def test_standard_lowercase_and_whitespace(self) -> None:
        """Verify lowercase conversion and whitespace trimming."""
        self.assertEqual(normalize_domain("   EXAMPLE.COM   "), "example.com")
        self.assertEqual(normalize_domain("\tSub.Example.Net\n"), "sub.example.net")

    def test_trailing_dot_removal(self) -> None:
        """Verify FQDN trailing dot is stripped."""
        self.assertEqual(normalize_domain("example.com."), "example.com")
        self.assertEqual(normalize_domain("WwW.GoOgLe.CoM..."), "www.google.com")

    def test_idna_punycode_conversion(self) -> None:
        """Verify internationalized domain names (IDN) convert to valid ASCII Punycode."""
        self.assertEqual(normalize_domain("münchen.de"), "xn--mnchen-3ya.de")
        self.assertEqual(normalize_domain("café.com"), "xn--caf-dma.com")
        self.assertEqual(normalize_domain("MÜNCHEN.DE."), "xn--mnchen-3ya.de")
        self.assertEqual(normalize_domain("año.es"), "xn--ao-zja.es")

    def test_domain_reversal(self) -> None:
        """Verify domain labels are reversed in dot-separated order."""
        self.assertEqual(reverse_domain("example.com"), "com.example")
        self.assertEqual(reverse_domain("api.threat.example.com"), "com.example.threat.api")
        self.assertEqual(reverse_domain("com"), "com")
        # Ensure normalization happens during reversal
        self.assertEqual(reverse_domain("  WwW.ExAmPlE.CoM.  "), "com.example.www")

    def test_subdomain_matching(self) -> None:
        """Verify prefix-based subdomain matching using reversed labels."""
        self.assertTrue(is_subdomain_or_exact("example.com", "example.com"))
        self.assertTrue(is_subdomain_or_exact("sub.example.com", "example.com"))
        self.assertTrue(is_subdomain_or_exact("deep.sub.example.com", "example.com"))
        # Must not match sibling or coincidentally matching prefixes
        self.assertFalse(is_subdomain_or_exact("notexample.com", "example.com"))
        self.assertFalse(is_subdomain_or_exact("example.org", "example.com"))
        self.assertFalse(is_subdomain_or_exact("example.com", "sub.example.com"))

    def test_invalid_type(self) -> None:
        """Verify non-string inputs raise TypeError."""
        with self.assertRaises(TypeError):
            normalize_domain(123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            normalize_domain(None)  # type: ignore[arg-type]

    def test_empty_or_root_dot(self) -> None:
        """Verify empty strings and dot-only inputs raise ValueError."""
        with self.assertRaises(ValueError):
            normalize_domain("")
        with self.assertRaises(ValueError):
            normalize_domain("   ")
        with self.assertRaises(ValueError):
            normalize_domain(".")
        with self.assertRaises(ValueError):
            normalize_domain("...")

    def test_consecutive_or_empty_labels(self) -> None:
        """Verify empty labels (consecutive dots) raise ValueError."""
        with self.assertRaises(ValueError):
            normalize_domain("example..com")
        with self.assertRaises(ValueError):
            normalize_domain(".example.com")

    def test_hyphen_placement(self) -> None:
        """Verify labels starting or ending with a hyphen are rejected (RFC 1123)."""
        with self.assertRaises(ValueError):
            normalize_domain("-example.com")
        with self.assertRaises(ValueError):
            normalize_domain("example-.com")
        with self.assertRaises(ValueError):
            normalize_domain("sub.-example.com")
        # Hyphens inside labels are valid
        self.assertEqual(normalize_domain("my-example-domain.com"), "my-example-domain.com")

    def test_label_length_limits(self) -> None:
        """Verify labels exceeding 63 characters raise ValueError."""
        valid_label = "a" * MAX_LABEL_LENGTH
        self.assertEqual(normalize_domain(f"{valid_label}.com"), f"{valid_label}.com")

        invalid_label = "a" * (MAX_LABEL_LENGTH + 1)
        with self.assertRaises(ValueError):
            normalize_domain(f"{invalid_label}.com")

    def test_total_domain_length_limit(self) -> None:
        """Verify total domain length exceeding 253 characters raises ValueError."""
        part63 = "a" * 63
        part61 = "b" * 61
        valid_253 = f"{part63}.{part63}.{part63}.{part61}"
        self.assertEqual(len(valid_253), MAX_DOMAIN_LENGTH)
        self.assertEqual(normalize_domain(valid_253), valid_253)

        invalid_254 = f"{part63}.{part63}.{part63}.{part61}c"
        self.assertEqual(len(invalid_254), 254)
        with self.assertRaises(ValueError):
            normalize_domain(invalid_254)

    def test_invalid_characters(self) -> None:
        """Verify illegal characters raise ValueError."""
        with self.assertRaises(ValueError):
            normalize_domain("exam ple.com")
        with self.assertRaises(ValueError):
            normalize_domain("example!.com")
        with self.assertRaises(ValueError):
            normalize_domain("example@domain.com")

    def test_underscore_rejected_by_default(self) -> None:
        """Verify underscores in hostnames are rejected by default (RFC 952/1123)."""
        with self.assertRaises(ValueError):
            normalize_domain("_dmarc.example.com")
        with self.assertRaises(ValueError):
            normalize_domain("my_host.example.com")
        with self.assertRaises(ValueError):
            reverse_domain("_tcp.example.com")

    def test_underscore_permitted_for_dns_records(self) -> None:
        """Verify underscores are permitted when explicitly requested or via normalize_dns_name."""
        self.assertEqual(
            normalize_domain("_dmarc.example.com", allow_underscore=True),
            "_dmarc.example.com",
        )
        self.assertEqual(
            normalize_domain("my_service._tcp.example.com", allow_underscore=True),
            "my_service._tcp.example.com",
        )
        self.assertEqual(
            normalize_dns_name("  _DMARC.ExAmPlE.CoM.  "),
            "_dmarc.example.com",
        )
        self.assertEqual(
            reverse_domain("_tcp.example.com", allow_underscore=True),
            "com.example._tcp",
        )
        self.assertTrue(
            is_subdomain_or_exact("_tcp.example.com", "example.com", allow_underscore=True)
        )


class TestSharedModels(unittest.TestCase):
    """Test suite for shared data models, serialization, and safety invariants."""

    def test_threat_lookup_result_allow_and_block(self) -> None:
        """Verify ThreatLookupResult factories, validation and serialization."""
        allow_res = ThreatLookupResult.allow(reason_code=ThreatLookupReasonCode.CLEAN)
        self.assertEqual(allow_res.action, ThreatLookupAction.ALLOWED)
        self.assertEqual(allow_res.reason_code, "clean")
        self.assertEqual(allow_res.confidence, 0.0)

        block_res = ThreatLookupResult.block(
            reason_code=ThreatLookupReasonCode.FEED_MATCH,
            threat_type="phishing",
            confidence=0.95,
            indicator_id=42,
            source_name="openphish",
            matched_pattern="bad.example.com",
        )
        self.assertEqual(block_res.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(block_res.reason_code, "feed_match")
        self.assertEqual(block_res.threat_type, "phishing")
        self.assertEqual(block_res.confidence, 0.95)

        # Serialization round-trip
        data = block_res.to_dict()
        self.assertEqual(data["action"], "blocked")
        self.assertEqual(data["indicator_id"], 42)

        restored = ThreatLookupResult.from_dict(data)
        self.assertEqual(restored.action, ThreatLookupAction.BLOCKED)
        self.assertEqual(restored.threat_type, "phishing")
        self.assertEqual(restored.confidence, 0.95)

        # Invalid confidence boundary check
        with self.assertRaises(ValueError):
            ThreatLookupResult(action=ThreatLookupAction.BLOCKED, reason_code="feed_match", confidence=1.5)

    def test_detection_result_success_invariants(self) -> None:
        """Verify successful detection invariants and properties."""
        res_benign = DetectionResult.create_success(
            model_name="baseline_rf",
            model_version="1.0.0",
            is_threat=False,
            score=0.08,
            latency_ms=2.5,
        )
        self.assertEqual(res_benign.status, DetectionStatus.SUCCESS)
        self.assertTrue(res_benign.is_benign)
        self.assertFalse(res_benign.is_malicious)
        self.assertFalse(res_benign.is_failure)

        res_malicious = DetectionResult.create_success(
            model_name="baseline_rf",
            model_version="1.0.0",
            is_threat=True,
            score=0.94,
            latency_ms=3.1,
        )
        self.assertEqual(res_malicious.status, DetectionStatus.SUCCESS)
        self.assertFalse(res_malicious.is_benign)
        self.assertTrue(res_malicious.is_malicious)

        # Serialization round-trip
        d = res_malicious.to_dict()
        self.assertEqual(d["status"], "success")
        self.assertEqual(d["score"], 0.94)
        restored = DetectionResult.from_dict(d)
        self.assertEqual(restored.model_name, "baseline_rf")
        self.assertTrue(restored.is_threat)

    def test_detection_result_failure_safety_invariants(self) -> None:
        """
        Verify safety invariant:
        Never equate a timeout or failed score with a benign prediction.
        """
        res_timeout = DetectionResult.create_timeout(
            model_name="dga_lstm",
            model_version="2.0.0",
            latency_ms=15.2,
        )
        self.assertEqual(res_timeout.status, DetectionStatus.TIMEOUT)
        self.assertIsNone(res_timeout.is_threat)
        self.assertIsNone(res_timeout.score)
        self.assertTrue(res_timeout.is_failure)
        # Crucial: is_benign must NEVER be True on timeout
        self.assertFalse(res_timeout.is_benign)
        self.assertFalse(res_timeout.is_malicious)

        res_error = DetectionResult.create_error(
            model_name="dga_lstm",
            model_version="2.0.0",
            error_message="Feature extraction failed",
        )
        self.assertEqual(res_error.status, DetectionStatus.ERROR)
        self.assertIsNone(res_error.is_threat)
        self.assertTrue(res_error.is_failure)
        self.assertFalse(res_error.is_benign)

        # Invariant enforcement: setting is_threat on failure raises ValueError
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.TIMEOUT,
                model_name="dga",
                model_version="1.0",
                is_threat=False,  # Forbidden: equating timeout with benign!
            )

        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.ERROR,
                model_name="dga",
                model_version="1.0",
                is_threat=False,  # Forbidden
            )

    def test_detection_result_skipped_status(self) -> None:
        """Verify SKIPPED status properties, factory method, and safety invariants."""
        res_skipped = DetectionResult.create_skipped(
            model_name="dga_random_forest",
            model_version="1.0.0",
            reason="Domain on allowlist",
        )
        self.assertEqual(res_skipped.status, DetectionStatus.SKIPPED)
        self.assertTrue(res_skipped.is_skipped)
        self.assertFalse(res_skipped.is_failure)
        self.assertFalse(res_skipped.is_benign)
        self.assertFalse(res_skipped.is_malicious)
        self.assertIsNone(res_skipped.is_threat)
        self.assertIsNone(res_skipped.score)
        self.assertEqual(res_skipped.latency_ms, 0.0)
        self.assertEqual(res_skipped.error_message, "Domain on allowlist")

        # Invariant enforcement: setting is_threat or score on SKIPPED must raise ValueError
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.SKIPPED,
                model_name="dga_random_forest",
                model_version="1.0.0",
                is_threat=False,
            )
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.SKIPPED,
                model_name="dga_random_forest",
                model_version="1.0.0",
                score=0.1,
            )

    def test_detection_result_score_bounds_and_types(self) -> None:
        """Verify score range [0.0, 1.0], rejection of NaN, Inf, booleans and non-numeric values."""
        # Boundary scores 0.0 and 1.0 must succeed
        res_zero = DetectionResult.create_success("m", "1", is_threat=False, score=0.0)
        self.assertEqual(res_zero.score, 0.0)
        res_one = DetectionResult.create_success("m", "1", is_threat=True, score=1.0)
        self.assertEqual(res_one.score, 1.0)

        # Out-of-bounds scores
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=-0.01)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=1.01)

        # NaN and Inf scores
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=float("nan"))
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=float("inf"))

        # Boolean score (in Python isinstance(True, int) is True, so must be explicitly rejected)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=False, score=False)  # type: ignore[arg-type]

        # Non-numeric scores
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score="high")  # type: ignore[arg-type]

        # is_threat must be strictly boolean on SUCCESS
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=None, score=0.5)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=1, score=0.5)  # type: ignore[arg-type]

    def test_detection_result_negative_latency_and_empty_names(self) -> None:
        """
        Verify latency_ms must be finite, non-negative, and numeric.
        NaN, +Inf, -Inf, booleans, negative values, and non-numeric types are all rejected.
        """
        # Negative latency
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=-1.0)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=-0.001)

        # NaN
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=float("nan"))

        # Positive and negative infinity
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=float("inf"))
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=float("-inf"))

        # Booleans (True == 1, False == 0 in Python int hierarchy, but must be rejected as non-numeric latency)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=False)  # type: ignore[arg-type]

        # Non-numeric types
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms="5ms")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "1", is_threat=True, score=0.5, latency_ms=None)  # type: ignore[arg-type]

        # Zero and positive values are valid
        res_zero = DetectionResult.create_success("m", "1", is_threat=False, score=0.1, latency_ms=0.0)
        self.assertEqual(res_zero.latency_ms, 0.0)
        res_pos = DetectionResult.create_success("m", "1", is_threat=False, score=0.1, latency_ms=2500.0)
        self.assertEqual(res_pos.latency_ms, 2500.0)

        # model_name and model_version validation
        with self.assertRaises(ValueError):
            DetectionResult.create_success("", "1", is_threat=True, score=0.5)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("   ", "1", is_threat=True, score=0.5)
        with self.assertRaises(ValueError):
            DetectionResult.create_success(123, "1", is_threat=True, score=0.5)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "", is_threat=True, score=0.5)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", "   ", is_threat=True, score=0.5)
        with self.assertRaises(ValueError):
            DetectionResult.create_success("m", 456, is_threat=True, score=0.5)  # type: ignore[arg-type]

    def test_query_log_record_nullable_client_ip_and_serialization(self) -> None:
        """Verify QueryLogRecord handles nullable client IPs and database serialization."""
        # Query with explicit client IP
        record_with_ip = QueryLogRecord(
            client_ip="192.168.1.50",
            qname="safe.example.com",
            qtype="A",
            transport="udp",
            action="allowed",
            reason_code="upstream",
            latency_ms=12.4,
            upstream_rcode="NOERROR",
        )
        self.assertEqual(record_with_ip.client_ip, "192.168.1.50")
        self.assertEqual(record_with_ip.action, "allowed")

        # Query with NULL client IP (Requirement 5)
        record_no_ip = QueryLogRecord(
            client_ip=None,
            qname="passive-check.test",
            action="blocked",
            reason_code=QueryLogReasonCode.FEED_MATCH,
            matched_indicator_id=101,
        )
        self.assertIsNone(record_no_ip.client_ip)
        self.assertEqual(record_no_ip.action, "blocked")

        # Serialization round-trip
        data = record_no_ip.to_dict()
        self.assertIsNone(data["client_ip"])
        self.assertEqual(data["qname"], "passive-check.test")
        self.assertEqual(data["matched_indicator_id"], 101)

        restored = QueryLogRecord.from_dict(data)
        self.assertIsNone(restored.client_ip)
        self.assertEqual(restored.qname, "passive-check.test")
        self.assertEqual(restored.reason_code, "feed_match")

    def test_query_log_logging_adapter_client_ip(self) -> None:
        """
        Verify the database logging adapter strategy for nullable client_ip.

        strict_not_null=True (default):
          Raises ValueError when client_ip is None, preventing silent insertion of a fake IP
          or a database-level NOT NULL constraint failure.

        strict_not_null=False:
          Suppresses the guard and emits client_ip as None (SQL NULL).
          IMPORTANT: This option does NOT inspect or verify the actual database schema.
          The caller is solely responsible for confirming — out-of-band — that the target
          schema permits NULL in client_ip before passing this flag.

        When client_ip is a valid string, both modes accept it and emit it unchanged.
        """
        record_no_ip = QueryLogRecord(
            client_ip=None,
            qname="internal.test",
            action="allowed",
            reason_code="upstream",
        )
        # Default call with no arguments strictly enforces NOT NULL
        with self.assertRaises(ValueError) as ctx_default:
            record_no_ip.to_db_dict()
        self.assertIn("client_ip is None", str(ctx_default.exception))
        self.assertIn("NOT NULL", str(ctx_default.exception))

        # Explicit strict_not_null=True prevents silent fake IP insertion under current schema
        with self.assertRaises(ValueError) as ctx:
            record_no_ip.to_db_dict(strict_not_null=True)
        self.assertIn("client_ip is None", str(ctx.exception))
        self.assertIn("NOT NULL", str(ctx.exception))

        # When strict_not_null=False (under proposed schema amendment), None is passed cleanly
        row_null = record_no_ip.to_db_dict(strict_not_null=False)
        self.assertIsNone(row_null["client_ip"])

        # When client_ip is provided, it is always accepted
        record_with_ip = QueryLogRecord(
            client_ip="10.0.0.1",
            qname="client.test",
            action="allowed",
            reason_code="upstream",
        )
        row_ip = record_with_ip.to_db_dict()
        self.assertEqual(row_ip["client_ip"], "10.0.0.1")
        row_ip_explicit = record_with_ip.to_db_dict(strict_not_null=True)
        self.assertEqual(row_ip_explicit["client_ip"], "10.0.0.1")

    def test_query_log_record_to_db_dict_id_omission(self) -> None:
        """Verify to_db_dict omits id when id is None, but retains it when populated."""
        rec_new = QueryLogRecord(
            client_ip="192.168.1.1",
            qname="example.com",
            action="allowed",
            reason_code="upstream",
            id=None,
        )
        dict_new = rec_new.to_db_dict()
        self.assertNotIn("id", dict_new)

        rec_existing = QueryLogRecord(
            client_ip="192.168.1.1",
            qname="example.com",
            action="allowed",
            reason_code="upstream",
            id=42,
        )
        dict_existing = rec_existing.to_db_dict()
        self.assertIn("id", dict_existing)
        self.assertEqual(dict_existing["id"], 42)

    def test_query_log_record_validation(self) -> None:
        """Verify validation of action, transport, score, latency, and client_ip fields."""
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="invalid_action", reason_code="upstream")

        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", transport="invalid_transport")

        # Negative latency
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=-5.0)
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=-0.001)

        # NaN latency
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=float("nan"))

        # Infinite latency (+Inf and -Inf)
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=float("inf"))
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=float("-inf"))

        # Boolean latency (True == 1, False == 0 at int level but must be rejected)
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=False)  # type: ignore[arg-type]

        # Non-numeric latency
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms="5ms")  # type: ignore[arg-type]

        # Zero and positive latency are valid
        rec_zero = QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=0.0)
        self.assertEqual(rec_zero.latency_ms, 0.0)
        rec_pos = QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", latency_ms=45.7)
        self.assertEqual(rec_pos.latency_ms, 45.7)

        # Valid model_score
        rec = QueryLogRecord(qname="test.com", action="blocked", reason_code="dga_model", model_score=0.88)
        self.assertEqual(rec.model_score, 0.88)

        # Out-of-bounds or invalid model_score
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="blocked", reason_code="dga_model", model_score=1.5)
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="blocked", reason_code="dga_model", model_score=-0.1)
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="blocked", reason_code="dga_model", model_score=float("nan"))
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="blocked", reason_code="dga_model", model_score=True)  # type: ignore[arg-type]

        # Invalid client_ip (empty or whitespace or non-string)
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", client_ip="")
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", client_ip="   ")
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="test.com", action="allowed", reason_code="upstream", client_ip=12345)  # type: ignore[arg-type]

    def test_query_log_record_qname_normalization_and_validation(self) -> None:
        """Verify QueryLogRecord normalizes non-canonical qnames and validates them."""
        # Non-canonical uppercase, whitespace and trailing dot
        record = QueryLogRecord(
            qname="  WwW.ExAmPlE.CoM.  ",
            action="allowed",
            reason_code="upstream",
        )
        self.assertEqual(record.qname, "www.example.com")

        # DNS service records with underscores are permitted in queries
        record_srv = QueryLogRecord(
            qname="  _DMARC.ExAmPlE.CoM.  ",
            action="allowed",
            reason_code="upstream",
        )
        self.assertEqual(record_srv.qname, "_dmarc.example.com")

        # Invalid qname inputs are rejected
        with self.assertRaises(ValueError):
            QueryLogRecord(qname="", action="allowed", reason_code="upstream")

        with self.assertRaises(ValueError):
            QueryLogRecord(qname="bad..com", action="allowed", reason_code="upstream")

        with self.assertRaises(ValueError):
            QueryLogRecord(qname="invalid@domain.com", action="allowed", reason_code="upstream")

        with self.assertRaises(TypeError):
            QueryLogRecord(qname=12345, action="allowed", reason_code="upstream")  # type: ignore[arg-type]

    def test_query_log_reason_codes_enforce_exact_seven_schema_codes(self) -> None:
        """
        Verify that:
        1. All 7 documented schema.sql reason codes are valid in QueryLogRecord.
        2. Internal-only lookup values like 'clean' and 'error' are strictly rejected from query_log.
        """
        expected_schema_codes = {
            "cache_hit",
            "allowlist",
            "feed_match",
            "dga_model",
            "tunnel_model",
            "policy",
            "upstream",
        }
        self.assertEqual(VALID_QUERY_LOG_REASON_CODES, expected_schema_codes)

        # All 7 codes succeed in QueryLogRecord
        for code in QueryLogReasonCode:
            rec = QueryLogRecord(
                qname="example.com",
                action="allowed" if code != QueryLogReasonCode.FEED_MATCH else "blocked",
                reason_code=code,
            )
            self.assertEqual(rec.reason_code, code.value)

        # Intermediate/internal lookup outcomes MUST be rejected from query_log
        with self.assertRaises(ValueError) as ctx_clean:
            QueryLogRecord(qname="example.com", action="allowed", reason_code="clean")
        self.assertIn("clean", str(ctx_clean.exception))

        with self.assertRaises(ValueError) as ctx_err:
            QueryLogRecord(qname="example.com", action="allowed", reason_code="error")
        self.assertIn("error", str(ctx_err.exception))

        with self.assertRaises(ValueError) as ctx_unknown:
            QueryLogRecord(qname="example.com", action="allowed", reason_code="unsupported_code")
        self.assertIn("unsupported_code", str(ctx_unknown.exception))

    def test_threat_lookup_reason_codes(self) -> None:
        """Verify ThreatLookupReasonCode intermediate values."""
        self.assertEqual(ThreatLookupReasonCode.CLEAN.value, "clean")
        self.assertEqual(ThreatLookupReasonCode.ERROR.value, "error")
        self.assertEqual(ThreatLookupReasonCode.ALLOWLIST.value, "allowlist")
        self.assertEqual(ThreatLookupReasonCode.FEED_MATCH.value, "feed_match")


if __name__ == "__main__":
    unittest.main()
