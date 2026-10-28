"""
Canonical domain name normalization and reversal utilities.

Complies with RFC 1034, RFC 1035, and RFC 5890 (IDNA):
- Lowercase conversion
- Whitespace stripping
- Trailing dot removal
- IDNA / Punycode encoding
- RFC label length (1-63 octets) and total length (<= 253 octets) validation
- Reversed domain labels for prefix-based suffix matching
- Strict RFC 952 / 1123 hostname syntax by default (rejects underscores)
- Optional underscore support for general DNS service records (RFC 2782)
"""
from __future__ import annotations

import re

# RFC 952 / RFC 1123 hostname labels: alphanumeric and hyphens only
_HOSTNAME_LABEL_REGEX = re.compile(r"^[a-z0-9-]+$")

# Extended DNS record labels (e.g. RFC 2782 SRV, DKIM/DMARC) which permit underscores
_DNS_LABEL_REGEX = re.compile(r"^[a-z0-9_-]+$")

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63


def normalize_domain(domain: str, allow_underscore: bool = False) -> str:
    """
    Normalize a domain name to its canonical ASCII / Punycode representation.

    Rules applied:
    1. Validates input type (must be str).
    2. Strips leading and trailing whitespace.
    3. Strips trailing dots (FQDN notation).
    4. Converts to lowercase.
    5. Encodes non-ASCII unicode characters via IDNA (Punycode).
    6. Validates total domain length (<= 253 characters) and label length (1-63 characters).
    7. Validates label syntax:
       - By default (allow_underscore=False), enforces strict RFC 952 / RFC 1123 hostname syntax:
         only letters a-z, digits 0-9, and hyphen '-'; underscores are rejected.
       - If allow_underscore=True (or via normalize_dns_name), permits underscores for DNS
         service records (e.g. '_dmarc', '_tcp').
       - Hyphens cannot start or end any label.

    Args:
        domain: Raw domain string (e.g. '  WwW.ExAmPlE.CoM.  ' or 'münchen.de')
        allow_underscore: Whether to permit underscores in labels (default False).

    Returns:
        Canonical normalized ASCII domain string (e.g. 'www.example.com' or 'xn--mnchen-3ya.de')

    Raises:
        TypeError: If domain is not a string.
        ValueError: If domain is empty, exceeds length limits, or contains invalid labels/characters.
    """
    if not isinstance(domain, str):
        raise TypeError(f"Domain must be a string, got {type(domain).__name__}")

    cleaned = domain.strip()
    if not cleaned:
        raise ValueError("Domain name cannot be empty or whitespace only")

    # Strip trailing FQDN dots (e.g., 'example.com.' -> 'example.com')
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        raise ValueError("Domain name cannot be empty or root dot only")

    cleaned = cleaned.lower()

    # Convert IDN to ASCII (Punycode)
    try:
        ascii_domain = cleaned.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeEncodeError, UnicodeDecodeError) as err:
        raise ValueError(f"Domain '{domain}' failed IDNA encoding: {err}") from err

    if len(ascii_domain) > MAX_DOMAIN_LENGTH:
        raise ValueError(
            f"Domain name exceeds maximum allowed length of {MAX_DOMAIN_LENGTH} characters "
            f"(got {len(ascii_domain)} characters in '{ascii_domain}')"
        )

    pattern = _DNS_LABEL_REGEX if allow_underscore else _HOSTNAME_LABEL_REGEX
    labels = ascii_domain.split(".")
    for idx, label in enumerate(labels):
        if not label:
            raise ValueError(
                f"Domain '{domain}' contains empty label (consecutive or leading/trailing dots)"
            )
        if len(label) > MAX_LABEL_LENGTH:
            raise ValueError(
                f"Domain label '{label}' exceeds maximum allowed length of {MAX_LABEL_LENGTH} "
                f"characters (got {len(label)} characters)"
            )
        if not pattern.match(label):
            if "_" in label and not allow_underscore:
                raise ValueError(
                    f"Domain label '{label}' contains underscores; underscores are disallowed in standard "
                    f"hostnames by RFC 952/1123 (use allow_underscore=True or normalize_dns_name for DNS service records)"
                )
            raise ValueError(
                f"Domain label '{label}' contains invalid characters (only a-z, 0-9, and '-' permitted)"
            )
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(
                f"Domain label '{label}' cannot start or end with a hyphen"
            )

    return ascii_domain


def normalize_dns_name(domain: str) -> str:
    """
    Normalize a general DNS resource record name, permitting underscores
    for service records (RFC 2782) and TXT/DKIM/DMARC records.

    Convenience wrapper around normalize_domain(domain, allow_underscore=True).
    """
    return normalize_domain(domain, allow_underscore=True)


def reverse_domain(domain: str, allow_underscore: bool = False) -> str:
    """
    Convert a domain name into its reversed-label format for prefix-based suffix matching.

    Example:
        'api.threat.example.com' -> 'com.example.threat.api'

    Why reversed domains?
    As defined in the project SRS (Section 6.2):
    Storing the reversed domain ('com.example.www') enables indexed prefix scans
    in SQL/tries for parent domain rules. For example, blocking 'example.com'
    (reversed 'com.example') matches any subdomain 'sub.example.com'
    (reversed 'com.example.sub') because 'com.example.sub'.startswith('com.example.').

    Args:
        domain: Raw or normalized domain name.
        allow_underscore: Whether to permit underscores in labels (default False).

    Returns:
        Reversed dot-separated label string.
    """
    normalized = normalize_domain(domain, allow_underscore=allow_underscore)
    labels = normalized.split(".")
    labels.reverse()
    return ".".join(labels)


def is_subdomain_or_exact(query_domain: str, target_domain: str, allow_underscore: bool = False) -> bool:
    """
    Check if query_domain exactly matches or is a subdomain of target_domain.

    Example:
        is_subdomain_or_exact('login.example.com', 'example.com') -> True
        is_subdomain_or_exact('example.com', 'example.com') -> True
        is_subdomain_or_exact('anotherexample.com', 'example.com') -> False

    Args:
        query_domain: The domain being resolved / looked up.
        target_domain: The rule domain (e.g. from an allowlist or blocklist).
        allow_underscore: Whether to permit underscores in labels.

    Returns:
        True if query_domain is equal to target_domain or is a subdomain of target_domain.
    """
    rev_query = reverse_domain(query_domain, allow_underscore=allow_underscore)
    rev_target = reverse_domain(target_domain, allow_underscore=allow_underscore)
    return rev_query == rev_target or rev_query.startswith(rev_target + ".")
