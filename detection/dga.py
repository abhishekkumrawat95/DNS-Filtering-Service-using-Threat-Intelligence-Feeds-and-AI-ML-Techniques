"""
DGA (Domain Generation Algorithm) detection.

Plan reference: PLAN-W10-A — "Build reproducible DGA baseline and
inference contract; expose predict(domain) with label/score/model version."

Current status
--------------
No trained DGA classifier exists in this repository.  ``DGADetector``
returns ``DetectionStatus.SKIPPED`` on every call until a real model
artefact is registered in the shared ``ModelRegistry``.

This is intentional and safe: a missing model is NEVER silently converted
to a benign prediction.  See the safety invariant documented in
``common/models.py::DetectionResult``.

How to integrate a real model (future work — PLAN-W10-A)
----------------------------------------------------------
1. Train / load a classifier (e.g. RandomForest, LSTM) on an authorised
   DGA dataset (Alexa benign + DGA Archive malicious).
2. Wrap it as a callable: ``model(features: List[float]) -> (bool, float)``
   where ``features`` is ``detection.features.feature_vector(domain)``.
3. Register it at resolver startup::

       from detection.dga import DGADetector
       from detection.base import ModelRegistry

       registry = ModelRegistry()
       registry.register("dga_baseline_rf", "1.0.0", my_sklearn_pipeline)
       detector = DGADetector(registry=registry)

4. Call ``detector.predict(domain)`` on every resolver query.
5. Record ``result.model_name`` and ``result.score`` in ``query_log``
   (IF-3: §3.2 of the SRS).

Feature vector
--------------
``detection.features.feature_vector(domain)`` produces a 12-element list
of lexical features (lengths, entropy, character ratios).  See
``detection/features.py`` for the stable column order.

Limitations
-----------
- Lexical features alone cannot detect DGA families that use dictionary
  words (e.g. some Suppobox variants).  A trained language model or n-gram
  prior is needed for those.
- No multi-query context (single-domain prediction only at this stage).
- No WHOIS, passive-DNS, or certificate-transparency signals.
"""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

from detection.base import Detector, ModelRegistry
from detection.features import feature_vector

# Default model identifiers.  These must match the name/version used when
# registering the real model artefact in the registry.
_DEFAULT_MODEL_NAME = "dga_baseline_rf"
_DEFAULT_MODEL_VERSION = "unset"   # updated when a real artefact is registered


class DGADetector(Detector):
    """
    DGA detection detector.

    Inherits all orchestration logic (normalization → feature extraction →
    model dispatch → timing → safe result construction) from ``Detector``.

    Parameters
    ----------
    model_name:    Matches the name used in ``registry.register()``.
    model_version: Matches the version used in ``registry.register()``.
    registry:      Shared ``ModelRegistry`` instance.
    timeout_ms:    Inference wall-clock budget in milliseconds (default 40 ms,
                   leaving 10 ms headroom inside the 50 ms NFR-01 budget).
    """

    def __init__(
        self,
        registry: ModelRegistry,
        model_name: str = _DEFAULT_MODEL_NAME,
        model_version: str = _DEFAULT_MODEL_VERSION,
        timeout_ms: float = 40.0,
    ) -> None:
        super().__init__(
            model_name=model_name,
            model_version=model_version,
            registry=registry,
            timeout_ms=timeout_ms,
        )

    def _extract_features(self, normalized_domain: str) -> Optional[List[float]]:
        """
        Return a 12-element lexical feature vector for the normalized domain.

        Returns None only if feature extraction raises (caught by caller).
        """
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        """
        Call the registered model callable with the feature vector.

        The registered model must accept a ``List[float]`` and return
        ``(bool, float)`` — (is_threat, confidence_score).

        This method is only reached when a real model is registered; it is
        never called on SKIPPED results.
        """
        model = self._registry.get(self.model_name, self.model_version)
        # Guard: should not be None here (caller already checked), but be safe.
        if model is None:  # pragma: no cover
            raise RuntimeError(
                f"Model '{self.model_name}' v{self.model_version} "
                "disappeared from registry between lookup and inference."
            )
        return model(features)
