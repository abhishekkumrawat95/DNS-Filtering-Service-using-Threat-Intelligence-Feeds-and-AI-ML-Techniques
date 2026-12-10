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


class _ConcreteDetector(Detector):

    def _extract_features(self, normalized_domain: str) -> Optional[List[float]]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        model = self._registry.get(self.model_name, self.model_version)
        if model is None:
            raise RuntimeError("model not found")
        return model(features)


class _NoneFeatureDetector(Detector):

    def _extract_features(self, normalized_domain: str) -> None:
        return None

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        return (False, 0.0)


class _RaisingFeatureDetector(Detector):

    def _extract_features(self, normalized_domain: str) -> Any:
        raise RuntimeError("intentional extraction failure")

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        return (False, 0.0)


class _RaisingInferenceDetector(Detector):

    def _extract_features(self, normalized_domain: str) -> List[float]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        raise RuntimeError("intentional inference failure")


class _SlowModelDetector(Detector):

    def __init__(self, registry: ModelRegistry, sleep_ms: float) -> None:
        super().__init__(
            model_name="slow_model",
            model_version="1.0",
            registry=registry,
            timeout_ms=1.0,
        )
        self._sleep_ms = sleep_ms

    def _extract_features(self, normalized_domain: str) -> List[float]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        time.sleep(self._sleep_ms / 1000.0)
        return (False, 0.01)


class _BadOutputDetector(Detector):

    def _extract_features(self, normalized_domain: str) -> List[float]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Any:
        return "not_a_tuple"


class TestModelRegistry(unittest.TestCase):

    def setUp(self) -> None:
        self.registry = ModelRegistry()

    def test_register_and_retrieve(self) -> None:
        model = lambda f: (True, 0.9)
        self.registry.register("dga_rf", "1.0.0", model)
        self.assertIs(self.registry.get("dga_rf", "1.0.0"), model)

    def test_is_registered(self) -> None:
        self.assertFalse(self.registry.is_registered("dga_rf", "1.0.0"))
        self.registry.register("dga_rf", "1.0.0", lambda f: (False, 0.1))
        self.assertTrue(self.registry.is_registered("dga_rf", "1.0.0"))

    def test_get_unregistered_returns_none(self) -> None:
        self.assertIsNone(self.registry.get("nonexistent", "0.0.0"))

    def test_version_is_distinct_key(self) -> None:
        m1 = lambda f: (False, 0.1)
        m2 = lambda f: (True, 0.9)
        self.registry.register("dga_rf", "1.0.0", m1)
        self.registry.register("dga_rf", "2.0.0", m2)
        self.assertIs(self.registry.get("dga_rf", "1.0.0"), m1)
        self.assertIs(self.registry.get("dga_rf", "2.0.0"), m2)

    def test_whitespace_name_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.registry.register("   ", "1.0.0", lambda f: (True, 0.9))

    def test_empty_version_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.registry.register("dga_rf", "", lambda f: (True, 0.9))

    def test_non_callable_model_rejected(self) -> None:
        with self.assertRaises(TypeError):
            self.registry.register("dga_rf", "1.0.0", "not_a_model")

    def test_clear_removes_all(self) -> None:
        self.registry.register("m", "1", lambda f: (True, 0.9))
        self.assertEqual(len(self.registry), 1)
        self.registry.clear()
        self.assertEqual(len(self.registry), 0)


class TestFeatureExtraction(unittest.TestCase):

    def test_feature_names_are_stable(self) -> None:
        self.assertTrue(len(FEATURE_NAMES) > 0)
        self.assertEqual(FEATURE_NAMES, sorted(FEATURE_NAMES))
        feats = extract_domain_features("example.com")
        self.assertEqual(set(FEATURE_NAMES), set(feats.keys()))

    def test_all_features_are_floats(self) -> None:
        feats = extract_domain_features("test.example.com")
        for k, v in feats.items():
            self.assertIsInstance(v, float, f"{k} is not float")

    def test_feature_vector_length_matches_names(self) -> None:
        vec = feature_vector("example.com")
        self.assertEqual(len(vec), len(FEATURE_NAMES))

    def test_total_length(self) -> None:
        domain = "abc.example.com"
        feats = extract_domain_features(domain)
        self.assertEqual(feats["total_length"], float(len(domain)))

    def test_num_labels(self) -> None:
        self.assertEqual(extract_domain_features("a.b.c.com")["num_labels"], 4.0)
        self.assertEqual(extract_domain_features("example.com")["num_labels"], 2.0)

    def test_digit_ratio_pure_alpha(self) -> None:
        feats = extract_domain_features("example.com")
        self.assertEqual(feats["digit_ratio"], 0.0)

    def test_digit_ratio_pure_numeric(self) -> None:
        feats = extract_domain_features("12345.example.com")
        self.assertAlmostEqual(feats["digit_ratio"], 1.0)

    def test_entropy_single_char(self) -> None:
        feats = extract_domain_features("aaaa.com")
        self.assertAlmostEqual(feats["entropy_leftmost"], 0.0)

    def test_high_entropy_dga_like(self) -> None:
        feats_dga = extract_domain_features("x7f2kqm9.malware.com")
        feats_real = extract_domain_features("google.com")
        self.assertGreater(
            feats_dga["entropy_leftmost"],
            feats_real["entropy_leftmost"],
        )

    def test_empty_domain_raises(self) -> None:
        with self.assertRaises(ValueError):
            extract_domain_features("")

    def test_non_string_raises(self) -> None:
        with self.assertRaises(ValueError):
            extract_domain_features(None)

    def test_single_label_domain(self) -> None:
        feats = extract_domain_features("localhost")
        self.assertEqual(feats["num_labels"], 1.0)

    def test_max_char_run(self) -> None:
        feats = extract_domain_features("aaabbc.example.com")
        self.assertEqual(feats["max_char_run"], 3.0)


class TestDetectorPredict(unittest.TestCase):

    def _make_detector(self, registry: ModelRegistry) -> _ConcreteDetector:
        return _ConcreteDetector(
            model_name="test_model",
            model_version="1.0",
            registry=registry,
        )

    def test_no_model_returns_skipped(self) -> None:
        registry = ModelRegistry()
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.SKIPPED)
        self.assertTrue(result.is_skipped)

    def test_skipped_is_never_benign(self) -> None:
        registry = ModelRegistry()
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)
        self.assertIsNone(result.score)

    def test_registered_model_benign_success(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (False, 0.05))
        detector = self._make_detector(registry)
        result = detector.predict("google.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_benign)
        self.assertFalse(result.is_malicious)
        self.assertAlmostEqual(result.score, 0.05)

    def test_registered_model_malicious_success(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (True, 0.97))
        detector = self._make_detector(registry)
        result = detector.predict("dga-abc123xyz.evil.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_malicious)
        self.assertFalse(result.is_benign)
        self.assertAlmostEqual(result.score, 0.97)

    def test_success_result_carries_model_metadata(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (True, 0.8))
        detector = self._make_detector(registry)
        result = detector.predict("evil.com")
        self.assertEqual(result.model_name, "test_model")
        self.assertEqual(result.model_version, "1.0")

    def test_success_latency_is_non_negative(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda feats: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertGreaterEqual(result.latency_ms, 0.0)
        self.assertFalse(result.latency_ms != result.latency_ms)

    def test_feature_extraction_returns_none_gives_error(self) -> None:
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
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (_ for _ in ()).throw(RuntimeError("boom")))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)

    def test_invalid_domain_input_gives_error(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict("bad..domain")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_empty_domain_input_gives_error(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict("")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_non_string_domain_input_gives_error(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (False, 0.1))
        detector = self._make_detector(registry)
        result = detector.predict(None)
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_timeout_gives_timeout_result(self) -> None:
        registry = ModelRegistry()
        registry.register("slow_model", "1.0", lambda f: (False, 0.01))
        detector = _SlowModelDetector(registry=registry, sleep_ms=50)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.TIMEOUT)
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)
        self.assertIsNone(result.score)

    def test_bad_model_output_gives_error(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: "bad_output")
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_model_returns_score_above_one_gives_error(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (True, 1.5))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_model_returns_negative_score_gives_error(self) -> None:
        registry = ModelRegistry()
        registry.register("test_model", "1.0", lambda f: (True, -0.1))
        detector = self._make_detector(registry)
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.ERROR)
        self.assertFalse(result.is_benign)

    def test_detector_constructor_rejects_empty_model_name(self) -> None:
        with self.assertRaises(ValueError):
            _ConcreteDetector(
                model_name="",
                model_version="1.0",
                registry=ModelRegistry(),
            )

    def test_detector_constructor_rejects_empty_model_version(self) -> None:
        with self.assertRaises(ValueError):
            _ConcreteDetector(
                model_name="m",
                model_version="",
                registry=ModelRegistry(),
            )

    def test_detector_constructor_rejects_non_registry(self) -> None:
        with self.assertRaises(TypeError):
            _ConcreteDetector(
                model_name="m",
                model_version="1.0",
                registry={"not": "a registry"},
            )

    def test_detector_constructor_rejects_non_positive_timeout(self) -> None:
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


class TestDGADetector(unittest.TestCase):

    def test_no_model_returns_skipped(self) -> None:
        detector = DGADetector(registry=ModelRegistry())
        result = detector.predict("example.com")
        self.assertEqual(result.status, DetectionStatus.SKIPPED)
        self.assertFalse(result.is_benign)

    def test_registered_model_returns_success(self) -> None:
        registry = ModelRegistry()
        registry.register("dga_baseline_rf", "unset", lambda f: (True, 0.88))
        detector = DGADetector(registry=registry)
        result = detector.predict("xyz123abc.malware.net")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_malicious)

    def test_custom_model_name_version(self) -> None:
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
        detector = DGADetector(registry=ModelRegistry())
        result = detector.predict("safe-domain.com")
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)


class TestTunnelDetector(unittest.TestCase):

    def test_no_model_returns_skipped(self) -> None:
        detector = TunnelDetector(registry=ModelRegistry())
        result = detector.predict("data.example.com")
        self.assertEqual(result.status, DetectionStatus.SKIPPED)
        self.assertFalse(result.is_benign)

    def test_registered_model_returns_success(self) -> None:
        registry = ModelRegistry()
        registry.register("tunnel_baseline_rf", "unset", lambda f: (True, 0.91))
        detector = TunnelDetector(registry=registry)
        result = detector.predict("aabbccdd.tunnel.example.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)
        self.assertTrue(result.is_malicious)

    def test_skipped_never_benign(self) -> None:
        detector = TunnelDetector(registry=ModelRegistry())
        result = detector.predict("legit.example.com")
        self.assertFalse(result.is_benign)
        self.assertIsNone(result.is_threat)


class TestDomainNormalizationIntegration(unittest.TestCase):

    def _make_detector_with_model(self) -> _ConcreteDetector:
        registry = ModelRegistry()
        self._seen_domains: list = []

        def recording_model(feats):
            return (False, 0.1)

        registry.register("test_model", "1.0", recording_model)
        return _ConcreteDetector(
            model_name="test_model",
            model_version="1.0",
            registry=registry,
        )

    def test_uppercase_domain_is_accepted(self) -> None:
        detector = self._make_detector_with_model()
        result = detector.predict("EXAMPLE.COM")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_trailing_dot_domain_is_accepted(self) -> None:
        detector = self._make_detector_with_model()
        result = detector.predict("example.com.")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_whitespace_domain_is_accepted(self) -> None:
        detector = self._make_detector_with_model()
        result = detector.predict("  example.com  ")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_idna_domain_is_accepted(self) -> None:
        detector = self._make_detector_with_model()
        result = detector.predict("münchen.de")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_underscore_srv_record_is_accepted(self) -> None:
        detector = self._make_detector_with_model()
        result = detector.predict("_dmarc.example.com")
        self.assertEqual(result.status, DetectionStatus.SUCCESS)

    def test_invalid_domain_gives_error_not_benign(self) -> None:
        detector = self._make_detector_with_model()
        for bad in ["", "bad..domain", "example!.com", "   "]:
            with self.subTest(domain=bad):
                result = detector.predict(bad)
                self.assertEqual(result.status, DetectionStatus.ERROR)
                self.assertFalse(result.is_benign)


class TestSafetyInvariants(unittest.TestCase):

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
        result = DetectionResult.create_skipped("m", "1", reason="test")
        self._assert_not_benign(result, "SKIPPED")

    def test_timeout_never_benign(self) -> None:
        result = DetectionResult.create_timeout("m", "1", latency_ms=50.0)
        self._assert_not_benign(result, "TIMEOUT")

    def test_error_never_benign(self) -> None:
        result = DetectionResult.create_error("m", "1", error_message="fail")
        self._assert_not_benign(result, "ERROR")

    def test_skipped_from_unregistered_detector_never_benign(self) -> None:
        detector = DGADetector(registry=ModelRegistry())
        for domain in ["example.com", "google.com", "xn--mnchen-3ya.de"]:
            with self.subTest(domain=domain):
                result = detector.predict(domain)
                self._assert_not_benign(result, f"DGA SKIPPED({domain})")

    def test_tunnel_skipped_from_unregistered_never_benign(self) -> None:
        detector = TunnelDetector(registry=ModelRegistry())
        result = detector.predict("data.example.com")
        self._assert_not_benign(result, "TUNNEL SKIPPED")

    def test_cannot_manually_construct_skipped_with_is_threat(self) -> None:
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.SKIPPED,
                model_name="m",
                model_version="1",
                is_threat=False,
            )

    def test_cannot_manually_construct_timeout_with_score(self) -> None:
        with self.assertRaises(ValueError):
            DetectionResult(
                status=DetectionStatus.TIMEOUT,
                model_name="m",
                model_version="1",
                score=0.5,
            )


if __name__ == "__main__":
    unittest.main()
