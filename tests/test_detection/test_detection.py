"""
Unit tests for the ML detection interface (IF-3).

Tests are organised into four groups:

A. ModelRegistry     — registration, lookup, validation.
B. Feature extraction — lexical feature correctness and edge cases.
C. Detector.predict  — the full predict() orchestration path:
       - No model registered → SKIPPED (never benign).
       - Model registered, benign domain → SUCCESS, is_benign.
       - Model registered, malicious domain → SUCCESS, is_malicious.
       - Model callable raises → ERROR (never benign).
       - Feature extraction returns None → ERROR (never benign).
       - Model returns out-of-contract output → ERROR (never benign).
       - Inference exceeds timeout → TIMEOUT (never benign).
       - Invalid domain input → ERROR (never benign).
D. DGADetector / TunnelDetector — concrete subclass wiring.
E. Domain normalization integration — uppercase, trailing dots, IDNA.
F. Safety assertions  — all non-SUCCESS states produce is_benign=False.

Testing conventions
-------------------
- Each test registers a fresh ModelRegistry so tests are independent.
- "Stub models" are plain lambdas: ``lambda feats: (True, 0.95)``.
- No network I/O, no file I/O, no trained model files are used.
- The existing tests in tests/test_common/ are not modified.
"""
from __future__ import annotations

import time
import unittest
from typing import Any, List, Optional, Tuple

from common.models import DetectionResult, DetectionStatus
from detection.base import Detector, ModelRegistry
from detection.dga import DGADetector
from detection.features import (
    FEATURE_NAMES,
    extract_domain_features,
    feature_vector,
)
from detection.tunnel import TunnelDetector


# ---------------------------------------------------------------------------
# Helpers / minimal concrete detector for testing Detector base class
# ---------------------------------------------------------------------------

class _ConcreteDetector(Detector):
    """
    Minimal concrete subclass that delegates _run_inference to the registry.
    Used to test the base Detector orchestration logic directly.
    """

    def _extract_features(self, normalized_domain: str) -> Optional[List[float]]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        model = self._registry.get(self.model_name, self.model_version)
        if model is None:  # pragma: no cover
            raise RuntimeError("model not found")
        return model(features)


class _NoneFeatureDetector(Detector):
    """Concrete detector that always returns None from _extract_features."""

    def _extract_features(self, normalized_domain: str) -> None:
        return None

    def _run_inference(self, features: Any) -> Tuple[bool, float]:  # pragma: no cover
        return (False, 0.0)


class _RaisingFeatureDetector(Detector):
    """Concrete detector whose _extract_features always raises."""

    def _extract_features(self, normalized_domain: str) -> Any:
        raise RuntimeError("intentional extraction failure")

    def _run_inference(self, features: Any) -> Tuple[bool, float]:  # pragma: no cover
        return (False, 0.0)


class _RaisingInferenceDetector(Detector):
    """Concrete detector whose model callable always raises."""

    def _extract_features(self, normalized_domain: str) -> List[float]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        raise RuntimeError("intentional inference failure")


class _SlowModelDetector(Detector):
    """Concrete detector that simulates a slow model to trigger timeout."""

    def __init__(self, registry: ModelRegistry, sleep_ms: float) -> None:
        super().__init__(
            model_name="slow_model",
            model_version="1.0",
            registry=registry,
            timeout_ms=1.0,  # 1 ms budget — will always be exceeded
        )
        self._sleep_ms = sleep_ms

    def _extract_features(self, normalized_domain: str) -> List[float]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        time.sleep(self._sleep_ms / 1000.0)
        return (False, 0.01)


class _BadOutputDetector(Detector):
    """Concrete detector whose model returns an un-unpackable value."""

    def _extract_features(self, normalized_domain: str) -> List[float]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Any:
        return "not_a_tuple"   # invalid contract output


# ---------------------------------------------------------------------------
# A. ModelRegistry tests
# ---------------------------------------------------------------------------

class TestModelRegistry(unittest.TestCase):
    """Verify ModelRegistry registration, lookup, and validation."""

    def setUp(self) -> None:
        self.registry = ModelRegistry()

    def test_register_and_retrieve(self) -> None:
        """A registered model is retrievable by exact name and version."""
        model = lambda f: (True, 0.9)  # noqa: E731
        self.registry.register("dga_rf", "1.0.0", model)
        self.assertIs(self.registry.get("dga_rf", "1.0.0"), model)

    def test_is_registered(self) -> None:
        """is_registered returns True after registration, False before."""
        self.assertFalse(self.registry.is_registered("dga_rf", "1.0.0"))
        self.registry.register("dga_rf", "1.0.0", lambda f: (False, 0.1))
        self.assertTrue(self.registry.is_registered("dga_rf", "1.0.0"))

    def test_get_unregistered_returns_none(self) -> None:
        """get() returns None for an unregistered (name, version) pair."""
        self.assertIsNone(self.registry.get("nonexistent", "0.0.0"))

    def test_version_is_distinct_key(self) -> None:
        """Different versions of the same name are independent entries."""
        m1 = lambda f: (False, 0.1)  # noqa: E731
        m2 = lambda f: (True, 0.9)   # noqa: E731
        self.registry.register("dga_rf", "1.0.0", m1)
        self.registry.register("dga_rf", "2.0.0", m2)
        self.assertIs(self.registry.get("dga_rf", "1.0.0"), m1)
        self.assertIs(self.registry.get("dga_rf", "2.0.0"), m2)

    def test_whitespace_name_rejected(self) -> None:
        """Whitespace-only model name raises ValueError."""
        with self.assertRaises(ValueError):
            self.registry.register("   ", "1.0.0", lambda f: (True, 0.9))

    def test_empty_version_rejected(self) -> None:
        """Empty version string raises ValueError."""
        with self.assertRaises(ValueError):
            self.registry.register("dga_rf", "", lambda f: (True, 0.9))

    def test_non_callable_model_rejected(self) -> None:
        """Registering a non-callable raises TypeError."""
        with self.assertRaises(TypeError):
            self.registry.register("dga_rf", "1.0.0", "not_a_model")

    def test_clear_removes_all(self) -> None:
        """clear() removes all registered models."""
        self.registry.register("m", "1", lambda f: (True, 0.9))
        self.assertEqual(len(self.registry), 1)
        self.registry.clear()
        self.assertEqual(len(self.registry), 0)


# ---------------------------------------------------------------------------
# B. Feature extraction tests
# ---------------------------------------------------------------------------

class TestFeatureExtraction(unittest.TestCase):
    """Verify lexical feature correctness and edge cases."""

    def test_feature_names_are_stable(self) -> None:
        """FEATURE_NAMES is non-empty, sorted, and matches extract output."""
        self.assertTrue(len(FEATURE_NAMES) > 0)
        self.assertEqual(FEATURE_NAMES, sorted(FEATURE_NAMES))
        feats = extract_domain_features("example.com")
        self.assertEqual(set(FEATURE_NAMES), set(feats.keys()))

    def test_all_features_are_floats(self) -> None:
        """Every feature value is a float."""
        feats = extract_domain_features("test.example.com")
        for k, v in feats.items():
            self.assertIsInstance(v, float, f"{k} is not float")

    def test_feature_vector_length_matches_names(self) -> None:
        """feature_vector length equals FEATURE_NAMES length."""
        vec = feature_vector("example.com")
        self.assertEqual(len(vec), len(FEATURE_NAMES))

    def test_total_length(self) -> None:
        """total_length equals len(normalized_domain)."""
        domain = "abc.example.com"
        feats = extract_domain_features(domain)
        self.assertEqual(feats["total_length"], float(len(domain)))

    def test_num_labels(self) -> None:
        """num_labels equals the dot-separated count."""
        self.assertEqual(extract_domain_features("a.b.c.com")["num_labels"], 4.0)
        self.assertEqual(extract_domain_features("example.com")["num_labels"], 2.0)

    def test_digit_ratio_pure_alpha(self) -> None:
        """Pure-alpha leftmost label has digit_ratio of 0.0."""
        feats = extract_domain_features("example.com")
        self.assertEqual(feats["digit_ratio"], 0.0)

    def test_digit_ratio_pure_numeric(self) -> None:
        """Leftmost label that is all digits has digit_ratio of 1.0."""
        feats = extract_domain_features("12345.example.com")
        self.assertAlmostEqual(feats["digit_ratio"], 1.0)

    def test_entropy_single_char(self) -> None:
        """A single repeated character has entropy 0."""
        feats = extract_domain_features("aaaa.com")
        self.assertAlmostEqual(feats["entropy_leftmost"], 0.0)

    def test_high_entropy_dga_like(self) -> None:
        """A random-looking label has higher entropy than a real word."""
        feats_dga = extract_domain_features("x7f2kqm9.malware.com")
        feats_real = extract_domain_features("google.com")
        self.assertGreater(
            feats_dga["entropy_leftmost"],
            feats_real["entropy_leftmost"],
        )

    def test_empty_domain_raises(self) -> None:
        """extract_domain_features raises ValueError for empty input."""
        with self.assertRaises(ValueError):
            extract_domain_features("")

    def test_non_string_raises(self) -> None:
        """extract_domain_features raises ValueError for non-string input."""
        with self.assertRaises(ValueError):
            extract_domain_features(None)  # type: ignore[arg-type]

    def test_single_label_domain(self) -> None:
        """Single-label domain (TLD only) does not raise."""
        feats = extract_domain_features("localhost")
        self.assertEqual(feats["num_labels"], 1.0)

    def test_max_char_run(self) -> None:
        """max_char_run reflects the longest repeated-character run."""
        feats = extract_domain_features("aaabbc.example.com")
        self.assertEqual(feats["max_char_run"], 3.0)


# ---------------------------------------------------------------------------
# C. Detector.predict orchestration tests
# ---------------------------------------------------------------------------

class TestDetectorPredict(unittest.TestCase):
    """Test the full predict() flow via _ConcreteDetector."""

    def _make_detector(self, registry: ModelRegistry) -> _ConcreteDetector:
        return _ConcreteDetector(
            model_name="test_model",
            model_version="1.0",
            registry=registry,
        )

    def test_no_model_returns_skipped(self) -> None:
        """When no model is registered, predict() returns SKIPPED."""
        registry = ModelRegistry()
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.SKIPPED)
        self.assertTrue(result.is_skipped)

    def test_skipped_is_never_benign(self) -> None:
        """SKIPPED result must never have is_benign=True."""
        registry = ModelRegistry()
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)
        self.assertIsNone(result.score)

    def test_registered_model_benign_success(self) -> None:
        """Registered model returning (False, 0.05) produces a benign SUCCESS."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (False, 0.05))
        detector = self._make_detector(registry)
        result = detector.predict("google.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_benign)
        self.assertFalse(result.is_malicious)
        self.assertAlmostEqual(result.score, 0.05)

    def test_registered_model_malicious_success(self) -> None:
        """Registered model returning (True, 0.97) produces a malicious SUCCESS."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (True, 0.97))
        detector = self._make_detector(registry)
        result = detector.predict("dga-abc123xyz.evil.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_malicious)
        self.assertFalse(result.is_benign)
        self.assertAlmostEqual(result.score, 0.97)

    def test_success_result_carries_model_metadata(self) -> None:
        """SUCCESS result carries the correct model_name and model_version."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (True, 0.8))
        detector = self._make_detector(registry)
        result = detector.predict("evil.com")
        self.assertEqual(result.model_name, "test_model")
        self.assertEqual(result.model_version, "1.0")

    def test_success_latency_is_non_negative(self) -> None:
        """SUCCESS result latency_ms is a non-negative finite float."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertGreaterEqual(result.latency_ms, 0.0)
        self.assertFalse(result.latency_ms != result.latency_ms)  # not NaN

    def test_feature_extraction_returns_none_gives_error(self) -> None:
        """None from _extract_features produces ERROR, not benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = _NoneFeatureDetector(
            model_name="test_model",
            model_version="1.0",
            registry=registry,
        )
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)

    def test_feature_extraction_raises_gives_error(self) -> None:
        """Exception in _extract_features produces ERROR, not benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = _RaisingFeatureDetector(
            model_name="test_model",
            model_version="1.0",
            registry=registry,
        )
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_model_callable_raises_gives_error(self) -> None:
        """Exception during model inference produces ERROR, never benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (_ for _ in ()).throw(RuntimeError("boom")))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)

    def test_invalid_domain_input_gives_error(self) -> None:
        """An invalid domain string produces ERROR, not benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict("bad..domain")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_empty_domain_input_gives_error(self) -> None:
        """Empty domain string produces ERROR, not benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict("")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_non_string_domain_input_gives_error(self) -> None:
        """Non-string domain input produces ERROR, not benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict(None)  # type: ignore[arg-type]
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_timeout_gives_timeout_result(self) -> None:
        """A slow model produces TIMEOUT, not benign."""
        registry = ModelRegistry()
        # Register a stub so the model is 'found' (registry lookup passes)
        # The actual slowness is simulated inside _SlowModelDetector
        registry.register("slow_model", "1.0", lambda f: (False, 0.01))
        detector = _SlowModelDetector(registry=registry, sleep_ms=50)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.TIMEOUT)
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)
        self.assertIsNone(result.score)

    def test_bad_model_output_gives_error(self) -> None:
        """Un-unpackable model output gives ERROR, never benign."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: "bad_output")
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_model_returns_score_above_one_gives_error(self) -> None:
        """Score > 1.0 from model gives ERROR (contract validation catches it)."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (True, 1.5))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_model_returns_negative_score_gives_error(self) -> None:
        """Score < 0.0 from model gives ERROR."""
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (True, -0.1))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_detector_constructor_rejects_empty_model_name(self) -> None:
        """Empty model_name raises ValueError at construction."""
        with self.assertRaises(ValueError):
            _ConcreteDetector(
                model_name="",
                model_version="1.0",
                registry=ModelRegistry(),
            )

    def test_detector_constructor_rejects_empty_model_version(self) -> None:
        """Empty model_version raises ValueError at construction."""
        with self.assertRaises(ValueError):
            _ConcreteDetector(
                model_name="m",
                model_version="",
                registry=ModelRegistry(),
            )

    def test_detector_constructor_rejects_non_registry(self) -> None:
        """Non-ModelRegistry registry raises TypeError at construction."""
        with self.assertRaises(TypeError):
            _ConcreteDetector(
                model_name="m",
                model_version="1.0",
                registry={"not": "a registry"},  # type: ignore[arg-type]
            )

    def test_detector_constructor_rejects_non_positive_timeout(self) -> None:
        """Non-positive timeout raises ValueError at construction."""
        with self.assertRaises(ValueError):
            _ConcreteDetector(
                model_name="m",
                model_version="1.0",
                registry=ModelRegistry(),
                timeout_ms=0.0,
            )
        with self.assertRaises(ValueError):
            _ConcreteDetector(
                model_name="m",
                model_version="1.0",
                registry=ModelRegistry(),
                timeout_ms=-5.0,
            )


# ---------------------------------------------------------------------------
# D. DGADetector and TunnelDetector concrete subclass tests
# ---------------------------------------------------------------------------

class TestDGADetector(unittest.TestCase):
    """Verify DGADetector-specific wiring and default identifiers."""

    def test_no_model_returns_skipped(self) -> None:
        """Without a registered model, DGADetector returns SKIPPED."""
        detector = DGADetector(registry=ModelRegistry())
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.SKIPPED)
        self.assertFalse(result.is_benign)

    def test_registered_model_returns_success(self) -> None:
        """With a registered stub model, DGADetector returns SUCCESS."""
        registry = ModelRegistry()
        registry.register("dga_baseline_rf", "unset", lambda f: (True, 0.88))
        detector = DGADetector(registry=registry)
        result = detector.predict("xyz123abc.malware.net")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_malicious)

    def test_custom_model_name_version(self) -> None:
        """DGADetector accepts custom name/version matching the registry."""
        registry = ModelRegistry()
        registry.register("my_dga_model", "2.0.0", lambda f: (False, 0.02))
        detector = DGADetector(
            registry=registry,
            model_name="my_dga_model",
            model_version="2.0.0",
        )
        result = detector.predict("google.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_benign)
        self.assertEqual(result.model_name, "my_dga_model")
        self.assertEqual(result.model_version, "2.0.0")

    def test_skipped_never_benign(self) -> None:
        """SKIPPED result from DGADetector has is_benign=False."""
        detector = DGADetector(registry=ModelRegistry())
        result = detector.predict("safe-domain.com")
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)


class TestTunnelDetector(unittest.TestCase):
    """Verify TunnelDetector-specific wiring and default identifiers."""

    def test_no_model_returns_skipped(self) -> None:
        """Without a registered model, TunnelDetector returns SKIPPED."""
        detector = TunnelDetector(registry=ModelRegistry())
        result = detector.predict("data.example.com")
        self.assertEqual(result.status, DetectionStatus.SKIPPED)
        self.assertFalse(result.is_benign)

    def test_registered_model_returns_success(self) -> None:
        """With a registered stub model, TunnelDetector returns SUCCESS."""
        registry = ModelRegistry()
        registry.register("tunnel_baseline_rf", "unset", lambda f: (True, 0.91))
        detector = TunnelDetector(registry=registry)
        result = detector.predict("aabbccdd.tunnel.example.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_malicious)

    def test_skipped_never_benign(self) -> None:
        """SKIPPED result from TunnelDetector has is_benign=False."""
        detector = TunnelDetector(registry=ModelRegistry())
        result = detector.predict("legit.example.com")
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)


# ---------------------------------------------------------------------------
# E. Domain normalization integration
# ---------------------------------------------------------------------------

class TestDomainNormalizationIntegration(unittest.TestCase):
    """
    Verify that predict() normalizes the input domain before inference,
    so uppercase, trailing dots, and whitespace produce the same result
    as the canonical form.
    """

    def _make_detector_with_model(self) -> _ConcreteDetector:
        registry = ModelRegistry()
        # Record which normalized domain the model saw
        self._seen_domains: list = []

        def recording_model(feats):
            # We can't recover the domain from features alone; instead,
            # verify that the detector accepts non-canonical inputs without
            # raising and returns SUCCESS (the normalization path is tested
            # indirectly via error-free completion).
            return (False, 0.1)

        registry.register("test_model", "1.0", recording_model)
        return _ConcreteDetector(
            model_name="test_model",
            model_version="1.0",
            registry=registry,
        )

    def test_uppercase_domain_is_accepted(self) -> None:
        """Uppercase domain is normalized and accepted."""
        detector = self._make_detector_with_model()
        result = detector.predict("EXAMPLE.COM")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_trailing_dot_domain_is_accepted(self) -> None:
        """FQDN trailing dot is stripped and accepted."""
        detector = self._make_detector_with_model()
        result = detector.predict("example.com.")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_whitespace_domain_is_accepted(self) -> None:
        """Leading/trailing whitespace is stripped and accepted."""
        detector = self._make_detector_with_model()
        result = detector.predict("  example.com  ")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_idna_domain_is_accepted(self) -> None:
        """IDN domain is IDNA-encoded and accepted."""
        detector = self._make_detector_with_model()
        result = detector.predict("münchen.de")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_underscore_srv_record_is_accepted(self) -> None:
        """SRV-record names with underscores are accepted (allow_underscore=True)."""
        detector = self._make_detector_with_model()
        result = detector.predict("_dmarc.example.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_invalid_domain_gives_error_not_benign(self) -> None:
        """Malformed domains produce ERROR, never benign."""
        detector = self._make_detector_with_model()
        for bad in ["", "bad..domain", "example!.com", "   "]:
            with self.subTest(domain=bad):
                result = detector.predict(bad)
                self.assertEqual(result.status, DetectionStatus.ERROR)
                self.assertFalse(result.is_benign)


# ---------------------------------------------------------------------------
# F. Safety assertion: all non-SUCCESS states are never benign
# ---------------------------------------------------------------------------

class TestSafetyInvariants(unittest.TestCase):
    """
    Cross-cutting safety: every non-SUCCESS DetectionStatus must have
    is_benign=False and is_threat=None.
    """

    def _assert_not_benign(self, result: DetectionResult, label: str) -> None:
        self.assertFalse(
            result.is_benign,
            f"{label}: is_benign must be False but got True",
        )
        self.assertIsNone(
            result.is_threat,
            f"{label}: is_threat must be None for non-SUCCESS but got {result.is_threat}",
        )
        self.assertIsNone(
            result.score,
            f"{label}: score must be None for non-SUCCESS but got {result.score}",
        )

    def test_skipped_never_benign(self) -> None:
        """DetectionStatus.SKIPPED → is_benign=False, is_threat=None."""
        result = DetectionResult.create_skipped("m", "1", reason="test")
        self._assert_not_benign(result, "SKIPPED")

    def test_timeout_never_benign(self) -> None:
        """DetectionStatus.TIMEOUT → is_benign=False, is_threat=None."""
        result = DetectionResult.create_timeout("m", "1", latency_ms=50.0)
        self._assert_not_benign(result, "TIMEOUT")

    def test_error_never_benign(self) -> None:
        """DetectionStatus.ERROR → is_benign=False, is_threat=None."""
        result = DetectionResult.create_error("m", "1", error_message="fail")
        self._assert_not_benign(result, "ERROR")

    def test_skipped_from_unregistered_detector_never_benign(self) -> None:
        """DGADetector with no registered model never returns benign."""
        detector = DGADetector(registry=ModelRegistry())
        for domain in ["example.com", "google.com", "xn--mnchen-3ya.de"]:
            with self.subTest(domain=domain):
                result = detector.predict(domain)
                self._assert_not_benign(result, f"DGA SKIPPED({domain})")

    def test_tunnel_skipped_from_unregistered_never_benign(self) -> None:
        """TunnelDetector with no registered model never returns benign."""
        detector = TunnelDetector(registry=ModelRegistry())
        result = detector.predict("data.example.com")
        self._assert_not_benign(result, "TUNNEL SKIPPED")

    def test_cannot_manually_construct_skipped_with_is_threat(self) -> None:
        """DetectionResult rejects is_threat on SKIPPED status."""
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.SKIPPED,
                model_name="m",
                model_version="1",
                is_threat=False,
            )

    def test_cannot_manually_construct_timeout_with_score(self) -> None:
        """DetectionResult rejects score on TIMEOUT status."""
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.TIMEOUT,
                model_name="m",
                model_version="1",
                score=0.5,
            )


if __name__ == "__main__":
    unittest.main()
