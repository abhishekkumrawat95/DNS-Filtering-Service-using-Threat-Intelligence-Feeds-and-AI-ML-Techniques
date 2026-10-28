"""
Detection subsystem for the DNS Filtering Service.

Exposes the inference interface (IF-3) consumed by the DNS resolver:
    predict(domain) -> DetectionResult

Owner: Abhishek Kumrawat — AI/ML & Detection Lead (PLAN-W10-A)

Modules
-------
base        Abstract Detector protocol and shared helpers.
dga         DGA (Domain Generation Algorithm) detection.
tunnel      DNS-tunnelling detection.
features    Domain feature extraction utilities (shared by both detectors).

Current status
--------------
No trained model files (.pkl / .pt / .h5) exist in this repository yet.
Both DGADetector and TunnelDetector return DetectionStatus.SKIPPED until a
real model artefact is registered via ``register_model()``.  This is
intentional: a missing model must never be silently treated as a benign
prediction (see DetectionResult safety invariant in common/models.py).
"""
from detection.base import Detector, ModelRegistry
from detection.dga import DGADetector
from detection.tunnel import TunnelDetector

__all__ = [
    "Detector",
    "DGADetector",
    "ModelRegistry",
    "TunnelDetector",
]
