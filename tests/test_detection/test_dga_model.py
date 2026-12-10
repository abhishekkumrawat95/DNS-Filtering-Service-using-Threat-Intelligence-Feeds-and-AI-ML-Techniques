from __future__ import annotations

import hashlib
import json
import math
import tempfile
import unittest
from pathlib import Path
from typing import Any, List, Tuple

import numpy as np

from common.models import DetectionResult, DetectionStatus
from detection.base import ModelRegistry
from detection.dga import (
    DEFAULT_ARTIFACT_PATH,
    DEFAULT_METADATA_PATH,
    DGAClassifierInference,
    DGADetector,
    load_trained_dga_model,
    register_trained_dga_model,
)
from detection.features import FEATURE_NAMES, extract_domain_features, feature_vector
from detection.train import (
    DEFAULT_DATASET_PATH,
    load_and_preprocess_dataset,
    split_data_leakage_safe,
)


class TestDGAFeatureConsistency(unittest.TestCase):

    def test_feature_count_and_ordering(self) -> None:
        self.assertEqual(len(FEATURE_NAMES), 12)
        self.assertEqual(FEATURE_NAMES, sorted(FEATURE_NAMES))

    def test_metadata_feature_names_match_code(self) -> None:
        self.assertTrue(DEFAULT_METADATA_PATH.exists(), "Metadata file must exist")
        with open(DEFAULT_METADATA_PATH, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(meta["feature_names"], FEATURE_NAMES)
        self.assertEqual(meta["feature_count"], 12)

    def test_extracted_feature_vector_is_valid_float_list(self) -> None:
        vec = feature_vector("test.example.com")
        self.assertEqual(len(vec), 12)
        for i, val in enumerate(vec):
            self.assertIsInstance(val, float)
            self.assertFalse(math.isnan(val), f"Feature {FEATURE_NAMES[i]} is NaN")
            self.assertFalse(math.isinf(val), f"Feature {FEATURE_NAMES[i]} is Inf")


@unittest.skipUnless(DEFAULT_DATASET_PATH.exists(), "Dataset CSV not present")
class TestDGADatasetAndSplitLeakage(unittest.TestCase):

    def test_dataset_file_exists_and_hash_matches(self) -> None:
        self.assertTrue(DEFAULT_DATASET_PATH.exists(), f"Dataset missing at {DEFAULT_DATASET_PATH}")
        with open(DEFAULT_DATASET_PATH, "rb") as f:
            h = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(h, "8e6ed2cce7cf9230c92401748847c3955b53cca355fa568263aadd615e1e1ef1")

    def test_dataset_loading_and_counts(self) -> None:
        domains, X, y, report = load_and_preprocess_dataset(DEFAULT_DATASET_PATH)
        self.assertEqual(report.total_raw_rows, 10000)
        self.assertEqual(report.valid_rows, 10000)
        self.assertEqual(report.invalid_rows, 0)
        self.assertEqual(report.unique_domains, 10000)
        self.assertEqual(report.legit_count, 5019)
        self.assertEqual(report.dga_count, 4981)
        self.assertEqual(X.shape, (10000, 12))
        self.assertEqual(y.shape, (10000,))

    def test_split_has_zero_domain_leakage(self) -> None:
        domains, X, y, _ = load_and_preprocess_dataset(DEFAULT_DATASET_PATH)
        train_d, test_d, _, _, _, _ = split_data_leakage_safe(
            domains, X, y, test_size=0.20, random_state=42
        )
        self.assertEqual(len(train_d), 8000)
        self.assertEqual(len(test_d), 2000)
        overlap = set(train_d).intersection(set(test_d))
        self.assertEqual(len(overlap), 0, "Train and test splits must be completely disjoint")


class TestDGAModelArtifactAndLoading(unittest.TestCase):

    def test_artifact_exists_and_is_non_empty(self) -> None:
        self.assertTrue(DEFAULT_ARTIFACT_PATH.exists())
        self.assertGreater(DEFAULT_ARTIFACT_PATH.stat().st_size, 100_000)

    def test_metadata_schema(self) -> None:
        self.assertTrue(DEFAULT_METADATA_PATH.exists())
        with open(DEFAULT_METADATA_PATH, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(meta["model_name"], "dga_baseline_rf")
        self.assertEqual(meta["model_version"], "1.0.0")
        self.assertEqual(meta["algorithm"], "RandomForestClassifier")
        metrics = meta["metrics"]
        self.assertIn("accuracy", metrics)
        self.assertIn("precision", metrics)
        self.assertIn("recall", metrics)
        self.assertIn("f1_score", metrics)
        self.assertIn("false_positive_rate", metrics)
        self.assertIn("confusion_matrix", metrics)

    def test_load_trained_dga_model_success(self) -> None:
        wrapper, meta = load_trained_dga_model()
        self.assertIsInstance(wrapper, DGAClassifierInference)
        self.assertEqual(meta["model_name"], "dga_baseline_rf")

    def test_load_missing_artifact_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_trained_dga_model("nonexistent/path/to/model.joblib")

    def test_load_corrupted_artifact_raises(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".joblib", delete=False) as f:
            f.write(b"not_a_valid_pickle_data")
            bad_path = f.name
        try:
            with self.assertRaises(RuntimeError):
                load_trained_dga_model(bad_path)
        finally:
            Path(bad_path).unlink(missing_ok=True)

    def test_register_trained_dga_model(self) -> None:
        reg = ModelRegistry()
        wrapper, meta = register_trained_dga_model(reg)
        self.assertTrue(reg.is_registered("dga_baseline_rf", "1.0.0"))
        self.assertIs(reg.get("dga_baseline_rf", "1.0.0"), wrapper)
        self.assertTrue(callable(wrapper))

    def test_register_rejects_non_registry(self) -> None:
        with self.assertRaises(TypeError):
            register_trained_dga_model({"not": "a registry"})

    def test_custom_artifact_metadata_path_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            custom_joblib = tmp_path / "custom_model.joblib"
            custom_joblib.write_bytes(DEFAULT_ARTIFACT_PATH.read_bytes())

            stem_meta = tmp_path / "custom_model_metadata.json"
            stem_meta.write_text(json.dumps({"model_name": "custom_model", "model_version": "2.1.0"}))

            wrapper, meta = load_trained_dga_model(custom_joblib)
            self.assertEqual(meta.get("model_name"), "custom_model")
            self.assertEqual(meta.get("model_version"), "2.1.0")

            stem_meta.unlink()
            fallback_meta = tmp_path / "metadata.json"
            fallback_meta.write_text(json.dumps({"model_name": "fallback_model", "model_version": "2.2.0"}))

            wrapper2, meta2 = load_trained_dga_model(custom_joblib)
            self.assertEqual(meta2.get("model_name"), "fallback_model")
            self.assertEqual(meta2.get("model_version"), "2.2.0")

            fallback_meta.unlink()
            wrapper3, meta3 = load_trained_dga_model(custom_joblib)
            self.assertEqual(meta3, {})

    def test_detector_metadata_and_threshold_properties(self) -> None:
        det = DGADetector.with_trained_model(threshold=0.65)
        self.assertEqual(det.threshold, 0.65)
        meta = det.metadata
        self.assertIsInstance(meta, dict)
        self.assertEqual(meta.get("model_name"), "dga_baseline_rf")
        self.assertEqual(meta.get("model_version"), "1.0.0")


class TestDGAClassifierInferenceValidation(unittest.TestCase):

    def setUp(self) -> None:
        self.wrapper, _ = load_trained_dga_model()

    def test_inference_on_valid_features_returns_tuple(self) -> None:
        feats = feature_vector("example.com")
        is_threat, score = self.wrapper(feats)
        self.assertIsInstance(is_threat, bool)
        self.assertIsInstance(score, float)
        self.assertTrue(0.0 <= score <= 1.0)

    def test_inference_rejects_wrong_length(self) -> None:
        with self.assertRaises(ValueError):
            self.wrapper([1.0, 2.0, 3.0])

        with self.assertRaises(ValueError):
            self.wrapper([1.0] * 13)

    def test_inference_rejects_non_list_input(self) -> None:
        with self.assertRaises(TypeError):
            self.wrapper("not_a_list")

    def test_inference_rejects_nan_values(self) -> None:
        feats = feature_vector("example.com")
        feats[0] = float("nan")
        with self.assertRaises(ValueError):
            self.wrapper(feats)

    def test_inference_rejects_inf_values(self) -> None:
        feats = feature_vector("example.com")
        feats[0] = float("inf")
        with self.assertRaises(ValueError):
            self.wrapper(feats)

    def test_inference_rejects_boolean_values(self) -> None:
        feats = feature_vector("example.com")
        feats[0] = True
        with self.assertRaises(TypeError):
            self.wrapper(feats)

    def test_inference_rejects_non_numeric_values(self) -> None:
        feats = feature_vector("example.com")
        feats[0] = "bad"
        with self.assertRaises(TypeError):
            self.wrapper(feats)

    def test_wrapper_rejects_invalid_model(self) -> None:
        with self.assertRaises(TypeError):
            DGAClassifierInference(model="not_a_model")

    def test_wrapper_rejects_invalid_threshold(self) -> None:
        raw = self.wrapper.model
        with self.assertRaises(ValueError):
            DGAClassifierInference(raw, threshold=-0.1)
        with self.assertRaises(ValueError):
            DGAClassifierInference(raw, threshold=1.5)
        with self.assertRaises(TypeError):
            DGAClassifierInference(raw, threshold="0.5")


class TestDGADetectorEndToEndInference(unittest.TestCase):

    def setUp(self) -> None:
        self.detector = DGADetector.with_trained_model()

    def test_benign_domain_predictions(self) -> None:
        benign_samples = ["google.com", "wikipedia.org", "microsoft.com", "amazon.com"]
        for domain in benign_samples:
            with self.subTest(domain=domain):
                res = self.detector.predict(domain)
                self.assertEqual(res.status, DetectionStatus.SUCCESS)
                self.assertTrue(res.is_benign)
                self.assertFalse(res.is_threat)
                self.assertIsNotNone(res.score)
                self.assertLess(res.score, 0.5)
                self.assertEqual(res.model_name, "dga_baseline_rf")
                self.assertEqual(res.model_version, "1.0.0")
                self.assertGreaterEqual(res.latency_ms, 0.0)

    def test_malicious_dga_predictions(self) -> None:
        dga_samples = [
            "cvyh1po636avyrsxebwbkn7.ddns.net",
            "rjyuosmhfnaedlyg.eu",
            "txumyqrubwutbb.cc",
            "mortiscontrastatim.com",
        ]
        for domain in dga_samples:
            with self.subTest(domain=domain):
                res = self.detector.predict(domain)
                self.assertEqual(res.status, DetectionStatus.SUCCESS)
                self.assertTrue(res.is_malicious)
                self.assertTrue(res.is_threat)
                self.assertIsNotNone(res.score)
                self.assertGreaterEqual(res.score, 0.5)
                self.assertEqual(res.model_name, "dga_baseline_rf")
                self.assertEqual(res.model_version, "1.0.0")

    def test_constructor_load_artifact_flag(self) -> None:
        reg = ModelRegistry()
        det = DGADetector(registry=reg, load_artifact=True)
        res = det.predict("wikipedia.org")
        self.assertEqual(res.status, DetectionStatus.SUCCESS)
        self.assertTrue(res.is_benign)
        self.assertEqual(det.model_version, "1.0.0")

    def test_load_trained_model_method_transitions_from_skipped(self) -> None:
        det = DGADetector(registry=ModelRegistry())
        r1 = det.predict("example.com")
        self.assertEqual(r1.status, DetectionStatus.SKIPPED)
        self.assertFalse(r1.is_benign)

        det.load_trained_model()
        r2 = det.predict("example.com")
        self.assertEqual(r2.status, DetectionStatus.SUCCESS)
        self.assertEqual(r2.model_version, "1.0.0")


class TestModelRegistryCallableIntegration(unittest.TestCase):

    def test_raw_estimator_rejected_by_model_registry(self) -> None:
        wrapper, _ = load_trained_dga_model()
        raw_estimator = wrapper.model
        reg = ModelRegistry()
        with self.assertRaises(TypeError) as ctx:
            reg.register("raw_model", "1.0.0", raw_estimator)
        self.assertIn("callable", str(ctx.exception).lower())

    def test_registered_wrapper_obtains_valid_result_through_registry(self) -> None:
        reg = ModelRegistry()
        wrapper, meta = register_trained_dga_model(
            registry=reg,
            model_name="custom_dga_name",
            model_version="3.0.0",
        )
        self.assertTrue(reg.is_registered("custom_dga_name", "3.0.0"))
        self.assertIs(reg.get("custom_dga_name", "3.0.0"), wrapper)

        detector = DGADetector(
            registry=reg,
            model_name="custom_dga_name",
            model_version="3.0.0",
        )
        res = detector.predict("google.com")
        self.assertEqual(res.status, DetectionStatus.SUCCESS)
        self.assertTrue(res.is_benign)
        self.assertFalse(res.is_threat)
        self.assertEqual(res.model_name, "custom_dga_name")
        self.assertEqual(res.model_version, "3.0.0")
        self.assertIsNotNone(res.score)
        self.assertGreater(res.latency_ms, 0.0)


class TestClassLabelSemantics(unittest.TestCase):

    def test_trained_estimator_classes_attribute(self) -> None:
        wrapper, _ = load_trained_dga_model()
        classes = wrapper.classes_
        self.assertIsInstance(classes, np.ndarray)
        self.assertEqual(list(classes), [0, 1])

    def test_inverted_classes_ordering_extracts_class_1_probability(self) -> None:
        class MockInvertedEstimator:
            def __init__(self) -> None:
                self.classes_ = np.array([1, 0])

            def predict_proba(self, X: Any) -> np.ndarray:
                return np.array([[0.85, 0.15]])

        mock_model = MockInvertedEstimator()
        inference = DGAClassifierInference(mock_model, threshold=0.5)
        self.assertEqual(inference._malicious_class_index, 0)

        feats = feature_vector("example.com")
        is_threat, score = inference(feats)
        self.assertTrue(is_threat)
        self.assertAlmostEqual(score, 0.85)

    def test_string_class_labels_resolution(self) -> None:
        class MockStringClassEstimator:
            def __init__(self, classes: List[str], proba: List[float]) -> None:
                self.classes_ = np.array(classes)
                self._proba = proba

            def predict_proba(self, X: Any) -> np.ndarray:
                return np.array([self._proba])

        m_a = MockStringClassEstimator(["legit", "dga"], [0.20, 0.80])
        inf_a = DGAClassifierInference(m_a, threshold=0.5)
        self.assertEqual(inf_a._malicious_class_index, 1)
        threat_a, score_a = inf_a(feature_vector("example.com"))
        self.assertTrue(threat_a)
        self.assertAlmostEqual(score_a, 0.80)

        m_b = MockStringClassEstimator(["dga", "legit"], [0.75, 0.25])
        inf_b = DGAClassifierInference(m_b, threshold=0.5)
        self.assertEqual(inf_b._malicious_class_index, 0)
        threat_b, score_b = inf_b(feature_vector("example.com"))
        self.assertTrue(threat_b)
        self.assertAlmostEqual(score_b, 0.75)

    def test_threshold_boundary_interpretation(self) -> None:
        class MockExactScoreEstimator:
            def __init__(self, proba: float) -> None:
                self.classes_ = np.array([0, 1])
                self.proba = proba

            def predict_proba(self, X: Any) -> np.ndarray:
                return np.array([[1.0 - self.proba, self.proba]])

        feats = feature_vector("example.com")

        inf_boundary = DGAClassifierInference(MockExactScoreEstimator(0.50), threshold=0.5)
        threat, score = inf_boundary(feats)
        self.assertTrue(threat)
        self.assertAlmostEqual(score, 0.50)

        inf_below = DGAClassifierInference(MockExactScoreEstimator(0.499), threshold=0.5)
        threat_below, score_below = inf_below(feats)
        self.assertFalse(threat_below)
        self.assertAlmostEqual(score_below, 0.499)

        inf_above = DGAClassifierInference(MockExactScoreEstimator(0.501), threshold=0.5)
        threat_above, score_above = inf_above(feats)
        self.assertTrue(threat_above)
        self.assertAlmostEqual(score_above, 0.501)


class TestDGADetectorSafetyInvariants(unittest.TestCase):

    def _assert_never_benign(self, res: DetectionResult, label: str) -> None:
        self.assertFalse(res.is_benign, f"{label}: is_benign must be False")
        self.assertIsNone(res.is_threat, f"{label}: is_threat must be None")
        self.assertIsNone(res.score, f"{label}: score must be None")

    def test_invalid_domain_input_gives_error_never_benign(self) -> None:
        det = DGADetector.with_trained_model()
        for bad in ["", "bad..domain", "example!.com", None]:
            with self.subTest(domain=bad):
                res = det.predict(bad)
                self.assertEqual(res.status, DetectionStatus.ERROR)
                self._assert_never_benign(res, f"Invalid domain '{bad}'")

    def test_missing_model_gives_skipped_never_benign(self) -> None:
        det = DGADetector(registry=ModelRegistry())
        res = det.predict("google.com")
        self.assertEqual(res.status, DetectionStatus.SKIPPED)
        self._assert_never_benign(res, "Missing model")

    def test_timeout_gives_timeout_never_benign(self) -> None:
        det = DGADetector.with_trained_model(timeout_ms=0.001)
        res = det.predict("google.com")
        self.assertEqual(res.status, DetectionStatus.TIMEOUT)
        self._assert_never_benign(res, "Timeout")

    def test_model_exception_gives_error_never_benign(self) -> None:
        reg = ModelRegistry()
        reg.register("dga_baseline_rf", "1.0.0", lambda f: (_ for _ in ()).throw(RuntimeError("crash")))
        det = DGADetector(registry=reg, model_version="1.0.0")
        res = det.predict("google.com")
        self.assertEqual(res.status, DetectionStatus.ERROR)
        self._assert_never_benign(res, "Inference exception")


if __name__ == "__main__":
    unittest.main()
