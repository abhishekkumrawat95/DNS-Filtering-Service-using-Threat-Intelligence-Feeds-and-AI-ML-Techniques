"""
DNS-tunnelling detection.

Plan reference: PLAN-W11-A — "Add tunnelling windows and passive-analysis
prototype; integrate model behind agreed interface."

Current status
--------------
No trained tunnelling classifier exists in this repository.
``TunnelDetector`` returns ``DetectionStatus.SKIPPED`` on every call until
a real model artefact is registered in the shared ``ModelRegistry``.

A missing model is NEVER silently converted to a benign prediction.

Tunnelling vs DGA — feature differences
-----------------------------------------
DGA detection operates on a single domain name.  Tunnelling detection
is more powerful when it has a window of queries from the same client
(payload volume, query rate, response-size ratio, subdomain length
distribution).

At this stage ``TunnelDetector`` uses the same lexical feature set as
``DGADetector`` (single-domain mode).  Multi-query window features are
planned for PLAN-W11-A once the resolver can pass query-window context.

How to integrate a real model (future work — PLAN-W11-A)
----------------------------------------------------------
1. Collect authorised PCAP/Zeek samples with labelled tunnelling traffic.
2. Compute multi-query window features (PLAN-W11-A scope).
3. Train a classifier and wrap it:
   ``model(features: List[float]) -> (bool, float)``
4. Register and use exactly as described in ``detection/dga.py``.

Limitations
-----------
- Single-domain mode only; no query-window context yet.
- Lexical features have limited power against well-crafted tunnelling that
  mimics legitimate subdomain lengths and entropy.
- No payload-size or query-rate signals (require resolver context).
"""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

from detection.base import Detector, ModelRegistry
from detection.features import feature_vector

_DEFAULT_MODEL_NAME = "tunnel_baseline_rf"
_DEFAULT_MODEL_VERSION = "unset"


class TunnelDetector(Detector):
    """
    DNS-tunnelling detection detector.

    Parameters
    ----------
    model_name:    Matches the name used in ``registry.register()``.
    model_version: Matches the version used in ``registry.register()``.
    registry:      Shared ``ModelRegistry`` instance.
    timeout_ms:    Inference wall-clock budget in milliseconds (default 40 ms).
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
        Return a 12-element lexical feature vector.

        Future: extend with multi-query window features (PLAN-W11-A).
        """
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        """
        Call the registered model callable.  Only reached when a real
        model is registered.
        """
        model = self._registry.get(self.model_name, self.model_version)
        if model is None:  # pragma: no cover
            raise RuntimeError(
                f"Model '{self.model_name}' v{self.model_version} "
                "disappeared from registry between lookup and inference."
            )
        return model(features)
