from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import joblib
import sklearn.ensemble
import sklearn.ensemble._forest
import sklearn.tree
import sklearn.tree._classes
import sklearn.tree._tree

from common.domain import is_known_trusted_domain, normalize_domain
from common.models import DetectionResult, DetectionStatus
from detection.base import Detector, ModelRegistry
from detection.features import FEATURE_NAMES, feature_vector

_DEFAULT_MODEL_NAME = "dga_baseline_rf"
_DEFAULT_MODEL_VERSION = "unset"
_TRAINED_MODEL_VERSION = "1.0.0"

DEFAULT_ARTIFACT_PATH = Path(__file__).resolve().parent / "models" / "dga_baseline_rf.joblib"
DEFAULT_METADATA_PATH = Path(__file__).resolve().parent / "models" / "dga_baseline_rf_metadata.json"


class DGAClassifierInference:

    def __init__(self, model: Any, threshold: float = 0.5) -> None:
        if not hasattr(model, "predict_proba") and not hasattr(model, "predict") and not callable(model):
            raise TypeError("Model must implement 'predict_proba', 'predict', or be callable")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise TypeError("Threshold must be a float between 0.0 and 1.0")
        if not (0.0 <= float(threshold) <= 1.0):
            raise ValueError(f"Threshold must be in [0.0, 1.0], got {threshold}")

        self.model = model
        self.threshold = float(threshold)

        if hasattr(self.model, "n_jobs"):
            try:
                self.model.n_jobs = 1
            except Exception:
                pass

        self._malicious_class_index = 1
        if hasattr(self.model, "classes_"):
            classes = list(self.model.classes_)
            if 1 in classes:
                self._malicious_class_index = classes.index(1)
            elif "1" in classes:
                self._malicious_class_index = classes.index("1")
            elif "dga" in classes:
                self._malicious_class_index = classes.index("dga")
            elif "malicious" in classes:
                self._malicious_class_index = classes.index("malicious")
            elif len(classes) == 2:
                self._malicious_class_index = 1

    def __getattr__(self, name: str) -> Any:
        return getattr(self.model, name)

    def __dir__(self) -> List[str]:
        return sorted(set(super().__dir__() + dir(self.model)))

    def predict_features(self, features: Any) -> Tuple[bool, float]:
        if not isinstance(features, (list, tuple)):
            raise TypeError(f"Features must be a list or tuple, got {type(features).__name__}")
        if len(features) != len(FEATURE_NAMES):
            raise ValueError(
                f"Feature vector length mismatch: expected {len(FEATURE_NAMES)}, got {len(features)}"
            )

        for i, val in enumerate(features):
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise TypeError(
                    f"Feature at index {i} ('{FEATURE_NAMES[i]}') must be numeric, got {type(val).__name__}"
                )
            if math.isnan(val) or math.isinf(val):
                raise ValueError(
                    f"Feature at index {i} ('{FEATURE_NAMES[i]}') must be finite, got {val}"
                )

        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba([features])[0]
            if len(proba) > self._malicious_class_index:
                score = float(proba[self._malicious_class_index])
            else:
                score = float(proba[-1])
        elif hasattr(self.model, "predict"):
            pred = self.model.predict([features])[0]
            score = 1.0 if pred in (1, "1", "dga", "malicious", True) else 0.0
        elif callable(self.model):
            res = self.model(features)
            if isinstance(res, tuple) and len(res) == 2:
                return (bool(res[0]), float(res[1]))
            score = float(res)
        else:
            raise RuntimeError("Model does not implement predict or predict_proba")

        if not (0.0 <= score <= 1.0):
            raise ValueError(f"Model output probability out of bounds: {score}")

        is_threat = score >= self.threshold
        return is_threat, score

    def __call__(self, features: Any) -> Tuple[bool, float]:
        return self.predict_features(features)


def load_trained_dga_model(
    artifact_path: Optional[Union[Path, str]] = None,
    metadata_path: Optional[Union[Path, str]] = None,
    threshold: float = 0.5,
) -> Tuple[DGAClassifierInference, Dict[str, Any]]:
    path = Path(artifact_path) if artifact_path is not None else DEFAULT_ARTIFACT_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"Trained DGA model artifact not found at {path}. "
            "Run 'python -m detection.train' to train and generate the artifact."
        )

    try:
        raw_model = joblib.load(path)
    except Exception as exc:
        raise RuntimeError(f"Failed to deserialize DGA model artifact at {path}: {exc}") from exc

    wrapper = DGAClassifierInference(raw_model, threshold=threshold)

    candidates: List[Path] = []
    if metadata_path is not None:
        candidates.append(Path(metadata_path))
    elif artifact_path is None:
        candidates.append(DEFAULT_METADATA_PATH)
        candidates.append(path.with_name(f"{path.stem}_metadata.json"))
        candidates.append(path.with_name("metadata.json"))
    else:
        candidates.append(path.with_name(f"{path.stem}_metadata.json"))
        candidates.append(path.with_name("metadata.json"))
        candidates.append(path.with_suffix(".json"))

    metadata: Dict[str, Any] = {}
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            try:
                with open(candidate, "r", encoding="utf-8") as f:
                    metadata = json.load(f)
                break
            except Exception:
                metadata = {}

    return wrapper, metadata


def register_trained_dga_model(
    registry: ModelRegistry,
    artifact_path: Optional[Union[Path, str]] = None,
    metadata_path: Optional[Union[Path, str]] = None,
    model_name: str = _DEFAULT_MODEL_NAME,
    model_version: Optional[str] = None,
    threshold: float = 0.5,
) -> Tuple[DGAClassifierInference, Dict[str, Any]]:
    if not isinstance(registry, ModelRegistry):
        raise TypeError("registry must be a ModelRegistry instance")

    wrapper, metadata = load_trained_dga_model(
        artifact_path=artifact_path,
        metadata_path=metadata_path,
        threshold=threshold,
    )
    version = (
        model_version
        if model_version is not None
        else metadata.get("model_version") or metadata.get("version") or _TRAINED_MODEL_VERSION
    )
    registry.register(model_name, version, wrapper)
    return wrapper, metadata


class DGADetector(Detector):

    def __init__(
        self,
        registry: ModelRegistry,
        model_name: str = _DEFAULT_MODEL_NAME,
        model_version: str = _DEFAULT_MODEL_VERSION,
        timeout_ms: float = 40.0,
        load_artifact: bool = False,
        artifact_path: Optional[Union[Path, str]] = None,
        metadata_path: Optional[Union[Path, str]] = None,
        threshold: float = 0.5,
    ) -> None:
        self._metadata: Dict[str, Any] = {}
        self._threshold = float(threshold)
        target_version = model_version

        if load_artifact:
            effective_version = (
                None if model_version == _DEFAULT_MODEL_VERSION else model_version
            )
            _, meta = register_trained_dga_model(
                registry=registry,
                artifact_path=artifact_path,
                metadata_path=metadata_path,
                model_name=model_name,
                model_version=effective_version,
                threshold=threshold,
            )
            self._metadata = meta
            target_version = (
                model_version
                if model_version != _DEFAULT_MODEL_VERSION
                else meta.get("model_version", _TRAINED_MODEL_VERSION)
            )

        super().__init__(
            model_name=model_name,
            model_version=target_version,
            registry=registry,
            timeout_ms=timeout_ms,
        )

    @classmethod
    def with_trained_model(
        cls,
        registry: Optional[ModelRegistry] = None,
        artifact_path: Optional[Union[Path, str]] = None,
        metadata_path: Optional[Union[Path, str]] = None,
        model_name: str = _DEFAULT_MODEL_NAME,
        model_version: Optional[str] = None,
        timeout_ms: float = 40.0,
        threshold: float = 0.5,
    ) -> DGADetector:
        reg = registry if registry is not None else ModelRegistry()
        version = model_version if model_version is not None else _DEFAULT_MODEL_VERSION
        return cls(
            registry=reg,
            model_name=model_name,
            model_version=version,
            timeout_ms=timeout_ms,
            load_artifact=True,
            artifact_path=artifact_path,
            metadata_path=metadata_path,
            threshold=threshold,
        )

    def load_trained_model(
        self,
        artifact_path: Optional[Union[Path, str]] = None,
        metadata_path: Optional[Union[Path, str]] = None,
        threshold: Optional[float] = None,
    ) -> None:
        thresh = self._threshold if threshold is None else float(threshold)
        effective_version = (
            None if self.model_version == _DEFAULT_MODEL_VERSION else self.model_version
        )
        _, meta = register_trained_dga_model(
            registry=self._registry,
            artifact_path=artifact_path,
            metadata_path=metadata_path,
            model_name=self.model_name,
            model_version=effective_version,
            threshold=thresh,
        )
        self._metadata = meta
        self._threshold = thresh
        if self.model_version == _DEFAULT_MODEL_VERSION:
            self.model_version = meta.get("model_version", _TRAINED_MODEL_VERSION)

    @property
    def metadata(self) -> Dict[str, Any]:
        return dict(self._metadata)

    @property
    def threshold(self) -> float:
        return self._threshold

    def _extract_features(self, normalized_domain: str) -> Optional[List[float]]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        model = self._registry.get(self.model_name, self.model_version)
        if model is None:
            raise RuntimeError(
                f"Model '{self.model_name}' v{self.model_version} "
                "disappeared from registry between lookup and inference."
            )

        if isinstance(model, DGAClassifierInference):
            return model(features)

        if callable(model):
            res = model(features)
            if isinstance(res, tuple) and len(res) == 2:
                return (bool(res[0]), float(res[1]))
            if isinstance(res, (int, float, bool)):
                score = float(res)
                return (score >= self._threshold, score)

        if hasattr(model, "predict_proba") or hasattr(model, "predict"):
            inf = DGAClassifierInference(model, threshold=self._threshold)
            return inf(features)

        raise TypeError(
            f"Registered model for '{self.model_name}' v{self.model_version} "
            f"({type(model).__name__}) is not a supported callable or estimator."
        )
