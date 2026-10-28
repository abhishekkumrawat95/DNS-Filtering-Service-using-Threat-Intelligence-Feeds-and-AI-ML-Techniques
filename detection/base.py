"""
Abstract detector base and shared model-registry helpers.

All concrete detectors (DGADetector, TunnelDetector) inherit from
``Detector`` and must honour the IF-3 contract defined in the SRS:

    - Return a ``DetectionResult`` from ``common.models``.
    - Never equate a missing model, timeout, or runtime error with a
      benign prediction.
    - Keep inference completely separate from DNS networking and
      threat-intelligence feed access.

Design decisions
----------------
- ``Detector`` is a plain abstract base class (no metaclass magic) so it
  is easily unit-testable and mockable without importing heavy ML deps.
- ``ModelRegistry`` is a simple in-process dictionary keyed by
  ``(model_name, model_version)``.  It will be replaced by a proper
  model-store loader (e.g. joblib / ONNX runtime) once trained artefacts
  are available.
- Inference time is measured with ``time.perf_counter`` and stored in
  ``DetectionResult.latency_ms`` for NFR-01 evidence.
"""
from __future__ import annotations

import abc
import time
from typing import Any, Dict, Optional, Tuple

from common.domain import normalize_domain
from common.models import DetectionResult, DetectionStatus


# ---------------------------------------------------------------------------
# Model registry
# ---------------------------------------------------------------------------

class ModelRegistry:
    """
    Lightweight in-process registry that maps (name, version) pairs to
    callable model objects.

    A "model object" is any callable that accepts a feature vector and
    returns a (is_threat: bool, score: float) tuple.  The exact feature
    type is left to each detector; the registry is agnostic.

    Limitations
    -----------
    - Thread safety: not implemented.  The resolver must initialise the
      registry at startup (single writer) before serving queries (multiple
      readers).
    - Persistence: in-memory only.  Models must be re-registered on every
      process restart.
    - No schema validation on the model callable; incorrect return types
      will raise at inference time, not registration time.
    """

    def __init__(self) -> None:
        self._models: Dict[Tuple[str, str], Any] = {}

    def register(self, name: str, version: str, model: Any) -> None:
        """
        Register a callable model under (name, version).

        Parameters
        ----------
        name:    Short, stable identifier, e.g. ``"dga_baseline_rf"``.
        version: Semantic version string, e.g. ``"1.0.0"``.
        model:   Any callable that accepts a feature input and returns
                 ``(bool, float)`` — (is_threat, score).
        """
        if not name or not name.strip():
            raise ValueError("model name must be a non-empty string")
        if not version or not version.strip():
            raise ValueError("model version must be a non-empty string")
        if not callable(model):
            raise TypeError(f"model must be callable, got {type(model).__name__}")
        self._models[(name.strip(), version.strip())] = model

    def get(self, name: str, version: str) -> Optional[Any]:
        """Return the registered model or None if not found."""
        return self._models.get((name.strip(), version.strip()))

    def is_registered(self, name: str, version: str) -> bool:
        """Return True if a model is registered under (name, version)."""
        return (name.strip(), version.strip()) in self._models

    def clear(self) -> None:
        """Remove all registered models (used in tests)."""
        self._models.clear()

    def __len__(self) -> int:
        return len(self._models)


# ---------------------------------------------------------------------------
# Abstract detector base
# ---------------------------------------------------------------------------

class Detector(abc.ABC):
    """
    Abstract base class for all ML detectors.

    Subclasses implement ``_extract_features`` (domain → feature input)
    and ``_run_inference`` (feature input → is_threat, score).  The
    ``predict`` method orchestrates normalization, feature extraction,
    model dispatch, timing, and safe result construction.

    Parameters
    ----------
    model_name:    Stable identifier matching the registered model name.
    model_version: Version string matching the registered model version.
    registry:      Shared ``ModelRegistry`` instance.
    timeout_ms:    Maximum inference wall-clock time in milliseconds.
                   Exceeded calls are classified as TIMEOUT, never benign.
    """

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

    # ------------------------------------------------------------------
    # Abstract hooks — implemented by each concrete detector
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def _extract_features(self, normalized_domain: str) -> Any:
        """
        Convert a normalized domain string into the feature representation
        expected by the model callable.

        Must not perform any network I/O or database access.
        Must not raise; should return None to signal extraction failure.
        """

    @abc.abstractmethod
    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        """
        Call the underlying model callable and return (is_threat, score).

        Parameters
        ----------
        features: Output of ``_extract_features``.

        Returns
        -------
        is_threat: bool   — True if the domain is classified as malicious.
        score:     float  — Confidence in [0.0, 1.0].

        Must not perform any network I/O.
        """

    # ------------------------------------------------------------------
    # Public interface (IF-3)
    # ------------------------------------------------------------------

    def predict(self, domain: str) -> DetectionResult:
        """
        Normalize ``domain``, extract features, run inference, and return
        a ``DetectionResult`` that satisfies the IF-3 contract.

        Flow
        ----
        1. Normalize domain (reject invalid inputs immediately).
        2. Look up model in registry; return SKIPPED if not registered.
        3. Extract features; return ERROR if extraction fails.
        4. Run inference via ``_run_inference``; return TIMEOUT if wall-clock exceeds threshold.
        5. Validate returned (is_threat, score); return ERROR on violation.
        6. Return SUCCESS result.

        Safety guarantee
        ----------------
        A missing model, failed feature extraction, inference exception, or
        timeout NEVER produces a benign (is_threat=False) result.  Only a
        fully validated successful inference may do so.
        """
        # Step 1 — normalize domain
        try:
            norm = normalize_domain(domain, allow_underscore=True)
        except (TypeError, ValueError) as exc:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=f"Domain normalization failed: {exc}",
                latency_ms=0.0,
            )

        # Step 2 — check model registry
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

        # Step 3 — feature extraction (outside the timed section; pure CPU)
        try:
            features = self._extract_features(norm)
        except Exception as exc:  # noqa: BLE001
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

        # Step 4 — timed inference (routed through the abstract hook so that
        # concrete subclasses can add their own pre/post logic, and so that
        # test helpers such as _SlowModelDetector can inject deliberate delays
        # without modifying the registry callable).
        t_start = time.perf_counter()
        try:
            result_pair = self._run_inference(features)
            latency_ms = (time.perf_counter() - t_start) * 1000.0
        except Exception as exc:  # noqa: BLE001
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

        # Step 5 — validate model output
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

        # Step 6 — construct and return validated SUCCESS result
        # DetectionResult.__post_init__ enforces all safety invariants;
        # if it raises, propagate as ERROR rather than letting it surface
        # as an unhandled exception in the resolver hot path.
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
