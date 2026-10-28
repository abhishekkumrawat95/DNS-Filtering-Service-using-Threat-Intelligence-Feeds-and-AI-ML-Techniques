"""
Common shared library for DNS Filtering Service.

Contains:
- Domain normalization, IDNA conversion, and domain reversal utilities
- Shared typed data models for threat intelligence lookups, detection predictions, and query logging
"""
from common.domain import (
    MAX_DOMAIN_LENGTH,
    MAX_LABEL_LENGTH,
    is_subdomain_or_exact,
    normalize_dns_name,
    normalize_domain,
    reverse_domain,
)
from common.models import (
    VALID_QUERY_LOG_REASON_CODES,
    DetectionResult,
    DetectionStatus,
    QueryLogReasonCode,
    QueryLogRecord,
    ThreatLookupAction,
    ThreatLookupReasonCode,
    ThreatLookupResult,
)

__all__ = [
    "MAX_DOMAIN_LENGTH",
    "MAX_LABEL_LENGTH",
    "VALID_QUERY_LOG_REASON_CODES",
    "DetectionResult",
    "DetectionStatus",
    "QueryLogReasonCode",
    "QueryLogRecord",
    "ThreatLookupAction",
    "ThreatLookupReasonCode",
    "ThreatLookupResult",
    "is_subdomain_or_exact",
    "normalize_dns_name",
    "normalize_domain",
    "reverse_domain",
]
