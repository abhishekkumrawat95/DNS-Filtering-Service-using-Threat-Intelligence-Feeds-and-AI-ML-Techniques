from __future__ import annotations

import collections
import math
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from common.domain import extract_registered_domain, normalize_domain
from common.models import DetectionResult, DetectionStatus
from detection.base import Detector, ModelRegistry
from detection.features import feature_vector

_DEFAULT_MODEL_NAME = "tunnel_baseline_rf"
_DEFAULT_MODEL_VERSION = "unset"
_DEFAULT_WINDOW_SECONDS = 60.0
_DEFAULT_MAX_TRACKED_KEYS = 10_000
_DEFAULT_MAX_QUERIES_PER_WINDOW = 200
_DEFAULT_MIN_QUERIES = 5
_DEFAULT_THRESHOLD = 0.65


def calculate_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    freq = collections.Counter(text)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())


@dataclass(frozen=True)
class TunnelQueryRecord:
    timestamp: float
    subdomain: str
    qtype: str
    subdomain_length: int
    subdomain_entropy: float


@dataclass(frozen=True)
class TunnelWindowFeatures:
    query_count: int
    query_rate: float
    distinct_subdomain_count: int
    distinct_ratio: float
    mean_subdomain_length: float
    max_subdomain_length: int
    mean_entropy: float
    max_entropy: float
    txt_ratio: float
    registered_domain: str
    client_ip: str


class TunnelWindowTracker:

    def __init__(
        self,
        window_duration_s: float = _DEFAULT_WINDOW_SECONDS,
        max_tracked_keys: int = _DEFAULT_MAX_TRACKED_KEYS,
        max_queries_per_window: int = _DEFAULT_MAX_QUERIES_PER_WINDOW,
    ) -> None:
        if window_duration_s <= 0:
            raise ValueError("window_duration_s must be positive")
        if max_tracked_keys <= 0:
            raise ValueError("max_tracked_keys must be positive")
        if max_queries_per_window <= 0:
            raise ValueError("max_queries_per_window must be positive")

        self.window_duration_s = float(window_duration_s)
        self.max_tracked_keys = int(max_tracked_keys)
        self.max_queries_per_window = int(max_queries_per_window)

        self._lock = threading.Lock()
        self._windows: collections.OrderedDict[Tuple[str, str], collections.deque[TunnelQueryRecord]] = (
            collections.OrderedDict()
        )

    def record_query(
        self,
        client_ip: str,
        normalized_domain: str,
        qtype: str = "A",
        timestamp: Optional[float] = None,
    ) -> Tuple[str, Optional[TunnelWindowFeatures]]:
        now = time.time() if timestamp is None else float(timestamp)
        reg_domain = extract_registered_domain(normalized_domain, allow_underscore=True)

        if normalized_domain == reg_domain:
            subdomain = ""
        else:
            suffix_len = len(reg_domain) + 1
            subdomain = normalized_domain[:-suffix_len]

        sub_len = len(subdomain)
        sub_ent = calculate_shannon_entropy(subdomain) if sub_len > 0 else 0.0

        rec = TunnelQueryRecord(
            timestamp=now,
            subdomain=subdomain,
            qtype=qtype.upper(),
            subdomain_length=sub_len,
            subdomain_entropy=sub_ent,
        )

        key = (client_ip.strip(), reg_domain)

        with self._lock:
            if key in self._windows:
                self._windows.move_to_end(key)
                window = self._windows[key]
            else:
                if len(self._windows) >= self.max_tracked_keys:
                    self._windows.popitem(last=False)
                window = collections.deque(maxlen=self.max_queries_per_window)
                self._windows[key] = window

            window.append(rec)

            cutoff = now - self.window_duration_s
            while window and window[0].timestamp < cutoff:
                window.popleft()

            features = self._calculate_features_locked(client_ip, reg_domain, window, now)

        return reg_domain, features

    def get_window_features(
        self,
        client_ip: str,
        registered_domain: str,
        timestamp: Optional[float] = None,
    ) -> Optional[TunnelWindowFeatures]:
        now = time.time() if timestamp is None else float(timestamp)
        key = (client_ip.strip(), registered_domain.strip().lower())

        with self._lock:
            if key not in self._windows:
                return None
            window = self._windows[key]

            cutoff = now - self.window_duration_s
            while window and window[0].timestamp < cutoff:
                window.popleft()

            if not window:
                return None

            return self._calculate_features_locked(client_ip, registered_domain, window, now)

    def _calculate_features_locked(
        self,
        client_ip: str,
        registered_domain: str,
        window: collections.deque[TunnelQueryRecord],
        now: float,
    ) -> TunnelWindowFeatures:
        query_count = len(window)
        if query_count == 0:
            return TunnelWindowFeatures(
                query_count=0,
                query_rate=0.0,
                distinct_subdomain_count=0,
                distinct_ratio=0.0,
                mean_subdomain_length=0.0,
                max_subdomain_length=0,
                mean_entropy=0.0,
                max_entropy=0.0,
                txt_ratio=0.0,
                registered_domain=registered_domain,
                client_ip=client_ip,
            )

        duration = max(0.1, window[-1].timestamp - window[0].timestamp)
        query_rate = float(query_count) / duration

        distinct_subs = {r.subdomain for r in window if r.subdomain}
        distinct_count = len(distinct_subs)
        distinct_ratio = float(distinct_count) / float(query_count)

        lengths = [r.subdomain_length for r in window]
        entropies = [r.subdomain_entropy for r in window]
        txt_count = sum(1 for r in window if r.qtype == "TXT")

        return TunnelWindowFeatures(
            query_count=query_count,
            query_rate=query_rate,
            distinct_subdomain_count=distinct_count,
            distinct_ratio=distinct_ratio,
            mean_subdomain_length=sum(lengths) / query_count,
            max_subdomain_length=max(lengths),
            mean_entropy=sum(entropies) / query_count,
            max_entropy=max(entropies),
            txt_ratio=float(txt_count) / float(query_count),
            registered_domain=registered_domain,
            client_ip=client_ip,
        )

    def prune_stale(self, now: Optional[float] = None) -> int:
        current_time = time.time() if now is None else float(now)
        cutoff = current_time - self.window_duration_s
        pruned_count = 0

        with self._lock:
            keys_to_delete = []
            for key, window in self._windows.items():
                while window and window[0].timestamp < cutoff:
                    window.popleft()
                if not window:
                    keys_to_delete.append(key)

            for key in keys_to_delete:
                del self._windows[key]
                pruned_count += 1

        return pruned_count

    def clear(self) -> None:
        with self._lock:
            self._windows.clear()

    @property
    def active_key_count(self) -> int:
        with self._lock:
            return len(self._windows)


class TunnelDetector(Detector):

    def __init__(
        self,
        registry: ModelRegistry,
        model_name: str = _DEFAULT_MODEL_NAME,
        model_version: str = _DEFAULT_MODEL_VERSION,
        timeout_ms: float = 40.0,
        tracker: Optional[TunnelWindowTracker] = None,
        threshold: float = _DEFAULT_THRESHOLD,
        min_queries: int = _DEFAULT_MIN_QUERIES,
        enable_tracker: bool = True,
    ) -> None:
        super().__init__(
            model_name=model_name,
            model_version=model_version,
            registry=registry,
            timeout_ms=timeout_ms,
        )
        self.threshold = float(threshold)
        self.min_queries = int(min_queries)
        self.enable_tracker = enable_tracker
        self.tracker = (
            tracker if tracker is not None else (TunnelWindowTracker() if enable_tracker else None)
        )

    @classmethod
    def with_telemetry_tracker(
        cls,
        registry: Optional[ModelRegistry] = None,
        window_duration_s: float = _DEFAULT_WINDOW_SECONDS,
        threshold: float = _DEFAULT_THRESHOLD,
        min_queries: int = _DEFAULT_MIN_QUERIES,
    ) -> TunnelDetector:
        reg = registry if registry is not None else ModelRegistry()
        tracker = TunnelWindowTracker(window_duration_s=window_duration_s)
        return cls(
            registry=reg,
            model_name="tunnel_window_analyzer",
            model_version="1.0.0",
            tracker=tracker,
            threshold=threshold,
            min_queries=min_queries,
            enable_tracker=True,
        )

    def predict(
        self,
        domain: str,
        client_ip: str = "127.0.0.1",
        qtype: str = "A",
        timestamp: Optional[float] = None,
    ) -> DetectionResult:
        try:
            norm_domain = normalize_domain(domain, allow_underscore=True)
        except (TypeError, ValueError) as exc:
            return DetectionResult.create_error(
                model_name=self.model_name,
                model_version=self.model_version,
                error_message=f"Domain normalization failed: {exc}",
                latency_ms=0.0,
            )

        registered_model = self._registry.get(self.model_name, self.model_version)
        if registered_model is not None:
            return super().predict(norm_domain)

        if not self.enable_tracker or self.tracker is None:
            return DetectionResult.create_skipped(
                model_name=self.model_name,
                model_version=self.model_version,
                reason=(
                    f"Model '{self.model_name}' v{self.model_version} is not registered "
                    "and telemetry tracker is disabled."
                ),
            )

        t0 = time.perf_counter()
        reg_domain, features = self.tracker.record_query(
            client_ip=client_ip,
            normalized_domain=norm_domain,
            qtype=qtype,
            timestamp=timestamp,
        )

        if features is None or features.query_count < self.min_queries:
            count = 0 if features is None else features.query_count
            return DetectionResult.create_skipped(
                model_name=self.model_name,
                model_version=self.model_version,
                reason=(
                    f"Insufficient query history in sliding window for ({client_ip}, {reg_domain}): "
                    f"observed {count}/{self.min_queries} required queries."
                ),
            )

        score, is_threat = self._evaluate_window_features(features)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        return DetectionResult.create_success(
            model_name=self.model_name,
            model_version=self.model_version,
            is_threat=is_threat,
            score=score,
            latency_ms=latency_ms,
        )

    def _evaluate_window_features(self, feats: TunnelWindowFeatures) -> Tuple[float, bool]:
        u_score = min(1.0, max(0.0, (feats.distinct_ratio - 0.40) / 0.55))

        l_score = min(1.0, max(0.0, (feats.mean_subdomain_length - 12.0) / 24.0))

        e_score = min(1.0, max(0.0, (feats.mean_entropy - 2.8) / 1.4))

        r_score = min(1.0, max(0.0, feats.query_rate / 3.0))

        composite = (
            0.35 * e_score
            + 0.35 * l_score
            + 0.20 * u_score
            + 0.10 * r_score
        )

        if feats.txt_ratio > 0.3:
            composite = min(1.0, composite + 0.10)

        score = round(min(1.0, max(0.0, composite)), 4)
        is_threat = score >= self.threshold
        return score, is_threat

    def _extract_features(self, normalized_domain: str) -> Optional[List[float]]:
        return feature_vector(normalized_domain)

    def _run_inference(self, features: Any) -> Tuple[bool, float]:
        model = self._registry.get(self.model_name, self.model_version)
        if model is None:
            raise RuntimeError(
                f"Model '{self.model_name}' v{self.model_version} "
                "disappeared from registry between lookup and inference."
            )
        return model(features)
