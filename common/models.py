"""
Shared typed data models for the DNS Filtering Service.

Defines the interface data transfer objects (DTOs) between:
- Saksham's DNS Resolver (query pipeline, cache, query logging)
- Gayatri's Threat Intelligence & Indicator Store (allowlist, feed lookup)
- Abhishek's AI/ML Detection Subsystem (DGA and DNS-tunnelling prediction)
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, Optional

from common.domain import normalize_domain


class DetectionStatus(str, Enum):
    """Execution status for an AI/ML detection or inference call."""
    SUCCESS = "success"
    TIMEOUT = "timeout"
    ERROR = "error"
    SKIPPED = "skipped"


class ThreatLookupAction(str, Enum):
    """Resolution action resulting from threat intelligence lookup."""
    ALLOWED = "allowed"
    BLOCKED = "blocked"


class QueryLogReasonCode(str, Enum):
    """
    The exact 7 canonical resolver decision reason codes defined in schema.sql:
    query_log.reason_code (cache_hit | allowlist | feed_match | dga_model | tunnel_model | policy | upstream)

    These are the ONLY reason codes permitted to be persisted in query_log.
    """
    CACHE_HIT = "cache_hit"
    ALLOWLIST = "allowlist"
    FEED_MATCH = "feed_match"
    DGA_MODEL = "dga_model"
    TUNNEL_MODEL = "tunnel_model"
    POLICY = "policy"
    UPSTREAM = "upstream"


# Frozen set of the 7 documented query_log reason codes for fast O(1) membership validation
VALID_QUERY_LOG_REASON_CODES: FrozenSet[str] = frozenset(
    code.value for code in QueryLogReasonCode
)


class ThreatLookupReasonCode(str, Enum):
    """
    Intermediate reason codes returned by threat_intel lookup (IF-1).

    Note:
    - 'allowlist' and 'feed_match' may translate to final query_log reasons.
    - 'clean' and 'error' are internal intermediate lookup signals and must
      NEVER be written into query_log.
    """
    ALLOWLIST = "allowlist"
    FEED_MATCH = "feed_match"
    CLEAN = "clean"
    ERROR = "error"


@dataclass
class ThreatLookupResult:
    """
    Contract for threat intelligence / allowlist lookup (IF-1).

    Satisfies Gayatri's SRS Section 3.2 (IF-1):
    In-process, synchronous lookup of a domain against the allowlist and indicator store.
    """
    action: ThreatLookupAction
    reason_code: str  # 'allowlist', 'feed_match', 'clean', 'error'
    matched_pattern: Optional[str] = None
    threat_type: Optional[str] = None  # 'phishing', 'malware', 'c2', 'dga', etc.
    confidence: float = 0.0  # 0.0 to 1.0
    indicator_id: Optional[int] = None
    source_name: Optional[str] = None

    def __post_init__(self) -> None:
        if isinstance(self.action, str):
            self.action = ThreatLookupAction(self.action)
        if isinstance(self.reason_code, Enum):
            self.reason_code = self.reason_code.value
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"Confidence must be between 0.0 and 1.0, got {self.confidence}")

    @classmethod
    def allow(
        cls,
        reason_code: str = ThreatLookupReasonCode.CLEAN.value,
        matched_pattern: Optional[str] = None,
        source_name: Optional[str] = None,
    ) -> ThreatLookupResult:
        """Helper to create an allowed result."""
        return cls(
            action=ThreatLookupAction.ALLOWED,
            reason_code=reason_code,
            matched_pattern=matched_pattern,
            confidence=0.0,
            source_name=source_name,
        )

    @classmethod
    def block(
        cls,
        reason_code: str = ThreatLookupReasonCode.FEED_MATCH.value,
        threat_type: str = "unknown",
        confidence: float = 1.0,
        indicator_id: Optional[int] = None,
        source_name: Optional[str] = None,
        matched_pattern: Optional[str] = None,
    ) -> ThreatLookupResult:
        """Helper to create a blocked result."""
        return cls(
            action=ThreatLookupAction.BLOCKED,
            reason_code=reason_code,
            matched_pattern=matched_pattern,
            threat_type=threat_type,
            confidence=confidence,
            indicator_id=indicator_id,
            source_name=source_name,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        d = asdict(self)
        d["action"] = self.action.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ThreatLookupResult:
        """Instantiate result from dictionary."""
        return cls(
            action=ThreatLookupAction(data["action"]),
            reason_code=data["reason_code"],
            matched_pattern=data.get("matched_pattern"),
            threat_type=data.get("threat_type"),
            confidence=float(data.get("confidence", 0.0)),
            indicator_id=data.get("indicator_id"),
            source_name=data.get("source_name"),
        )


@dataclass
class DetectionResult:
    """
    Contract for AI/ML model inference calls (DGA and DNS tunnelling).

    Safety Invariant:
    A prediction failure (timeout or runtime error) or skipped inference must NEVER
    be equated with a benign prediction. When status is TIMEOUT, ERROR, or SKIPPED:
    - is_threat is strictly None (preventing caller from treating it as benign).
    - score is strictly None (failed or skipped runs cannot report confidence).
    """
    status: DetectionStatus
    model_name: str
    model_version: str
    is_threat: Optional[bool] = None
    score: Optional[float] = None  # Model confidence/probability in [0.0, 1.0]
    error_message: Optional[str] = None
    latency_ms: float = 0.0

    def __post_init__(self) -> None:
        if isinstance(self.status, str):
            self.status = DetectionStatus(self.status)

        if not self.model_name or not isinstance(self.model_name, str) or not self.model_name.strip():
            raise ValueError("model_name must be a non-empty string")
        if not self.model_version or not isinstance(self.model_version, str) or not self.model_version.strip():
            raise ValueError("model_version must be a non-empty string")
        if (
            isinstance(self.latency_ms, bool)
            or not isinstance(self.latency_ms, (int, float))
            or math.isnan(float(self.latency_ms))
            or math.isinf(float(self.latency_ms))
            or float(self.latency_ms) < 0
        ):
            raise ValueError(
                f"latency_ms must be a finite, non-negative number "
                f"(got {self.latency_ms!r}; NaN, Inf, -Inf, booleans, and non-numeric values are rejected)"
            )
        self.latency_ms = float(self.latency_ms)

        if self.status == DetectionStatus.SUCCESS:
            if self.is_threat is None or not isinstance(self.is_threat, bool):
                raise ValueError("Successful detection must provide an explicit boolean is_threat value")
            if (
                self.score is None
                or isinstance(self.score, bool)
                or not isinstance(self.score, (int, float))
                or math.isnan(float(self.score))
                or math.isinf(float(self.score))
                or not (0.0 <= float(self.score) <= 1.0)
            ):
                raise ValueError(f"Successful detection must provide numeric score in [0.0, 1.0], got {self.score}")
            self.score = float(self.score)
        elif self.status in (DetectionStatus.TIMEOUT, DetectionStatus.ERROR, DetectionStatus.SKIPPED):
            # Strict safety enforcement: do not allow is_threat or score to be set on failure/skip
            if self.is_threat is not None:
                raise ValueError(
                    f"Detection failures or skips ({self.status.value}) must have is_threat=None; "
                    "never equate a timeout, failed score, or skipped evaluation with a prediction."
                )
            if self.score is not None:
                raise ValueError(
                    f"Detection failures or skips ({self.status.value}) must have score=None; "
                    "non-successful inferences cannot carry a confidence score."
                )

    @property
    def is_benign(self) -> bool:
        """True ONLY if inference succeeded and determined the input is not a threat."""
        return self.status == DetectionStatus.SUCCESS and self.is_threat is False

    @property
    def is_malicious(self) -> bool:
        """True ONLY if inference succeeded and determined the input is a threat."""
        return self.status == DetectionStatus.SUCCESS and self.is_threat is True

    @property
    def is_failure(self) -> bool:
        """True if the prediction timed out or encountered an error."""
        return self.status in (DetectionStatus.TIMEOUT, DetectionStatus.ERROR)

    @property
    def is_skipped(self) -> bool:
        """True if inference was intentionally skipped."""
        return self.status == DetectionStatus.SKIPPED

    @classmethod
    def create_success(
        cls,
        model_name: str,
        model_version: str,
        is_threat: bool,
        score: float,
        latency_ms: float = 0.0,
    ) -> DetectionResult:
        """Factory for successful prediction."""
        return cls(
            status=DetectionStatus.SUCCESS,
            model_name=model_name,
            model_version=model_version,
            is_threat=is_threat,
            score=score,
            latency_ms=latency_ms,
        )

    @classmethod
    def create_timeout(
        cls,
        model_name: str,
        model_version: str,
        latency_ms: float = 0.0,
        error_message: str = "Inference timed out",
    ) -> DetectionResult:
        """Factory for prediction timeout."""
        return cls(
            status=DetectionStatus.TIMEOUT,
            model_name=model_name,
            model_version=model_version,
            is_threat=None,
            score=None,
            error_message=error_message,
            latency_ms=latency_ms,
        )

    @classmethod
    def create_error(
        cls,
        model_name: str,
        model_version: str,
        error_message: str,
        latency_ms: float = 0.0,
    ) -> DetectionResult:
        """Factory for prediction error/exception."""
        return cls(
            status=DetectionStatus.ERROR,
            model_name=model_name,
            model_version=model_version,
            is_threat=None,
            score=None,
            error_message=error_message,
            latency_ms=latency_ms,
        )

    @classmethod
    def create_skipped(
        cls,
        model_name: str,
        model_version: str,
        reason: str = "Detection skipped",
    ) -> DetectionResult:
        """Factory for intentionally skipped detection."""
        return cls(
            status=DetectionStatus.SKIPPED,
            model_name=model_name,
            model_version=model_version,
            is_threat=None,
            score=None,
            error_message=reason,
            latency_ms=0.0,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DetectionResult:
        """Instantiate result from dictionary."""
        return cls(
            status=DetectionStatus(data["status"]),
            model_name=data["model_name"],
            model_version=data["model_version"],
            is_threat=data.get("is_threat"),
            score=float(data["score"]) if data.get("score") is not None else None,
            error_message=data.get("error_message"),
            latency_ms=float(data.get("latency_ms", 0.0)),
        )


def _current_utc_iso() -> str:
    """Return current UTC timestamp with millisecond precision in ISO-8601 format."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@dataclass
class QueryLogRecord:
    """
    Contract for query_log database persistence and dashboard telemetry (IF-2).

    Directly matches the schema.sql query_log table:
    - ts: ISO-8601 UTC timestamp string
    - client_ip: Nullable string (allows internal/passive queries without known client IP)
    - qname: Normalized domain query name
    - qtype: Query type (A, AAAA, TXT, etc.)
    - transport: 'udp', 'tcp', 'dot', 'doh', 'dtls'
    - action: 'allowed' or 'blocked'
    - reason_code: Exact one of the 7 documented schema codes in QueryLogReasonCode
    - matched_indicator_id: ID of matched indicator (if feed match)
    - model_name: Name of model that decided (if ML decided)
    - model_score: Score returned by model (if ML decided)
    - latency_ms: Resolution latency in milliseconds
    - upstream_rcode: Response code from upstream (if forwarded)
    - id: Database primary key (assigned upon insertion)
    """
    qname: str
    action: str  # 'allowed' | 'blocked'
    reason_code: str  # Must be one of QueryLogReasonCode
    client_ip: Optional[str] = None  # Nullable per project requirements
    ts: str = field(default_factory=_current_utc_iso)
    qtype: str = "A"
    transport: str = "udp"
    matched_indicator_id: Optional[int] = None
    model_name: Optional[str] = None
    model_score: Optional[float] = None
    latency_ms: float = 0.0
    upstream_rcode: Optional[str] = None
    id: Optional[int] = None

    def __post_init__(self) -> None:
        # qname is validated and canonicalized using the shared normalizer.
        # allow_underscore=True permits valid DNS service/discovery records (e.g. _dmarc, _tcp)
        # while enforcing RFC label length, total length, trailing dot, and IDNA constraints.
        self.qname = normalize_domain(self.qname, allow_underscore=True)

        if isinstance(self.reason_code, Enum):
            self.reason_code = self.reason_code.value

        if self.action not in ("allowed", "blocked"):
            raise ValueError(f"action must be 'allowed' or 'blocked', got '{self.action}'")

        # Enforce that only the 7 documented schema reason codes can be stored in query_log.
        # Intermediate values like 'clean' or 'error' are explicitly disallowed.
        if self.reason_code not in VALID_QUERY_LOG_REASON_CODES:
            raise ValueError(
                f"Invalid query_log reason_code '{self.reason_code}'. Must be one of the 7 "
                f"documented schema codes: {sorted(VALID_QUERY_LOG_REASON_CODES)}. Intermediate "
                f"or internal lookup values like 'clean' or 'error' cannot be persisted to query_log."
            )

        if self.transport not in ("udp", "tcp", "dot", "doh", "dtls"):
            raise ValueError(f"Invalid transport: '{self.transport}'")
        if (
            isinstance(self.latency_ms, bool)
            or not isinstance(self.latency_ms, (int, float))
            or math.isnan(float(self.latency_ms))
            or math.isinf(float(self.latency_ms))
            or float(self.latency_ms) < 0
        ):
            raise ValueError(
                f"latency_ms must be a finite, non-negative number "
                f"(got {self.latency_ms!r}; NaN, Inf, -Inf, booleans, and non-numeric values are rejected)"
            )
        self.latency_ms = float(self.latency_ms)

        if self.model_score is not None:
            if (
                isinstance(self.model_score, bool)
                or not isinstance(self.model_score, (int, float))
                or math.isnan(float(self.model_score))
                or math.isinf(float(self.model_score))
                or not (0.0 <= float(self.model_score) <= 1.0)
            ):
                raise ValueError(f"model_score, if provided, must be numeric in [0.0, 1.0], got {self.model_score}")
            self.model_score = float(self.model_score)

        if self.client_ip is not None:
            if not isinstance(self.client_ip, str) or not self.client_ip.strip():
                raise ValueError("client_ip, if provided, must be a non-empty string")

    def to_dict(self) -> Dict[str, Any]:
        """Convert record to dictionary for serialization, logging, or APIs."""
        return asdict(self)

    def to_db_dict(self, strict_not_null: bool = True) -> Dict[str, Any]:
        """
        Database logging adapter: adapts the record for insertion into the SQLite query_log table.

        Logging Adapter Strategy (schema.sql compliance):
        schema.sql defines `client_ip TEXT NOT NULL` for client attribution (DASH-04).
        If a QueryLogRecord has client_ip=None (e.g. from an internal health-check, synthetic probe,
        or offline analysis without client IP):

        - By default (strict_not_null=True), this adapter raises ValueError rather than
          silently inserting a fake IP address (like 0.0.0.0 or 127.0.0.1) or failing at the
          database NOT NULL constraint.

        - strict_not_null=False suppresses this guard and emits client_ip as None (SQL NULL).
          IMPORTANT: This option does NOT inspect or verify the actual database schema. It is
          the caller's sole responsibility to confirm — independently and out-of-band — that
          the target database schema has been amended to permit NULL in client_ip before passing
          this flag. Passing strict_not_null=False against an unamended NOT NULL schema will
          result in a database-level IntegrityError at insertion time, not a Python error.

        - If id is None (autoincrement primary key), it is omitted from the insertion dictionary
          so that the database assigns the next sequential ID.
        """
        if strict_not_null and self.client_ip is None:
            raise ValueError(
                "Cannot adapt QueryLogRecord for schema.sql query_log insert: client_ip is None. "
                "schema.sql specifies 'client_ip TEXT NOT NULL' for attribution (DASH-04). "
                "An authentic client IP is required, or a schema amendment making client_ip nullable "
                "must be adopted by the schema owner. To insert into an amended schema that permits NULL, "
                "explicitly set strict_not_null=False."
            )
        d = asdict(self)
        if self.id is None:
            d.pop("id", None)
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> QueryLogRecord:
        """Instantiate record from dictionary."""
        return cls(
            qname=data["qname"],
            action=data["action"],
            reason_code=data["reason_code"],
            client_ip=data.get("client_ip"),
            ts=data.get("ts") or _current_utc_iso(),
            qtype=data.get("qtype", "A"),
            transport=data.get("transport", "udp"),
            matched_indicator_id=data.get("matched_indicator_id"),
            model_name=data.get("model_name"),
            model_score=float(data["model_score"]) if data.get("model_score") is not None else None,
            latency_ms=float(data.get("latency_ms", 0.0)),
            upstream_rcode=data.get("upstream_rcode"),
            id=data.get("id"),
        )
