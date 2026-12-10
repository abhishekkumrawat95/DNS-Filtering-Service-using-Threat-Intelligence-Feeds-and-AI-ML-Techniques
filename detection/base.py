from __future__ import annotations

import abc
import time
from typing import Any, Dict, Optional, Tuple

from common.domain import normalize_domain
from common.models import DetectionResult, DetectionStatus


class ModelRegistry:

    def __init__(self) -> None:
        self._models: Dict[Tuple[str, str], Any] = {}

    def register(self, name: str, version: str, model: Any) -> None:
        if not name or not name.strip():
            raise ValueError("model name must be a non-empty string")
        if not version or not version.strip():
            raise ValueError("model version must be a non-empty string")
        if not callable(model):
            raise TypeError(f"model must be callable, got {type(model).__name__}")
        self._models[(name.strip(), version.strip())] = model

    def get(self, name: str, version: str) -> Optional[Any]:
        return self._models.get((name.strip(), version.strip()))

    def is_registered(self, name: str, version: str) -> bool:
        return (name.strip(), version.strip()) in self._models

    def clear(self) -> None:
        self._models.clear()

    def __len__(self) -> int:
        return len(self._models)


class Detector(abc.ABC):

    def __init__(
        self,
        model_name: str,
        model_version: str,
        registry: ModelRegistry,
        timeout_ms: float = 40.0,
    ) -> None:
        if not model_name or not model_name.strip():
            raise ValueError("model_name must be a non-empty string")
        if not model_version or not model_version.strip():
            raise ValueError("model_version must be a non-empty string")
        if not isinstance(registry, ModelRegistry):
            raise TypeError("registry must be a ModelRegistry instance")
        if (
            isinstance(timeout_ms, bool)
            or not isinstance(timeout_ms, (int, float))
            or timeout_ms <= 0
        ):
            raise ValueError("timeout_ms must be a positive number")
        self.model_name = model_name.strip()
        self.model_version = model_version.strip()
        self._registry = registry
        self._timeout_ms = float(timeout_ms)


    @abc.abstractmethod
    def _extract_features(self, normalized_domain: str) -> Any:
        pass

    @abc.abstractmethod
    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        pass


    def predict(self, domain: str) -> DetectionResult:
        try:
            norm = normalize_domain(domain, allow_underscore=True)
        except (TypeError, ValueError) as exc:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=f"Domain normalization failed: {exc}",
                latency_ms=0.0,
            )

        model = self._registry.get(self.model_name, self.model_version)
        if model is None:
            return DetectionResult.create_skipped(
                model_name=self.model_name,
                model_version=self.model_version,
                reason=(
                    f"Model '{self.model_name}' v{self.model_version} is not registered. "
                    "No trained artefact is available; inference was skipped. "
                    "This result must not be interpreted as a benign prediction."
                ),
            )

        try:
            features = self._extract_features(norm)
        except Exception as exc:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=f"Feature extraction raised an exception: {exc}",
                latency_ms=0.0,
            )

        if features is None:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message="Feature extraction returned None; cannot run inference.",
                latency_ms=0.0,
            )

        t_start = time.perf_counter()
        try:
            result_pair = self._run_inference(features)
            latency_ms = (time.perf_counter() - t_start) * 1000.0
        except Exception as exc:
            latency_ms = (time.perf_counter() - t_start) * 1000.0
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=f"Inference raised an exception: {exc}",
                latency_ms=latency_ms,
            )

        if latency_ms > self._timeout_ms:
            return DetectionResult.create_timeout(
                model_name=self.model_name,
                model_version=self.model_version,
                latency_ms=latency_ms,
                error_message=(
                    f"Inference exceeded timeout of {self._timeout_ms:.1f} ms "
                    f"(actual: {latency_ms:.2f} ms)"
                ),
            )

        try:
            is_threat, score = result_pair
        except (TypeError, ValueError) as exc:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=(
                    f"Model returned invalid output (expected (bool, float) tuple): {exc}"
                ),
                latency_ms=latency_ms,
            )

        try:
            return DetectionResult.create_success(
                model_name=self.model_name,
                model_version=self.model_version,
                is_threat=bool(is_threat),
                score=float(score),
                latency_ms=latency_ms,
            )
        except (TypeError, ValueError) as exc:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=f"Model output failed contract validation: {exc}",
                latency_ms=latency_ms,
            )
