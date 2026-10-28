"""
Domain-level lexical features for ML detection.

All features are computed from the normalized ASCII domain string alone —
no DNS resolution, no network I/O, no database access.

These features are intentionally minimal: they are chosen to be fast
(sub-millisecond on a single domain) and to satisfy the NFR-01 latency
budget (< 50 ms total resolver latency).

Limitations
-----------
- No n-gram language-model features (need trained prior).
- No WHOIS or passive-DNS context (network I/O, not suitable for hot path).
- Entropy and character-ratio features are known to have moderate false-
  positive rates on technical subdomains (CDN tokens, UUIDs in hostnames).
  A trained classifier will calibrate these; the raw feature vector is an
  input to the model, not a decision.
"""
from __future__ import annotations

import math
import string
from typing import Dict, List


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy (bits) of a string."""
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_domain_features(normalized_domain: str) -> Dict[str, float]:
    """
    Extract a flat dictionary of numeric features from a normalized domain.

    Parameters
    ----------
    normalized_domain:
        Output of ``common.domain.normalize_domain`` — lowercase ASCII,
        no trailing dot, IDNA-encoded.

    Returns
    -------
    Dict[str, float]
        Feature dictionary.  All values are floats in a defined range.
        Keys are stable across calls (no dynamic column names).

    Raises
    ------
    ValueError
        If ``normalized_domain`` is empty or not a string.
    """
    if not isinstance(normalized_domain, str) or not normalized_domain:
        raise ValueError("normalized_domain must be a non-empty string")

    labels: List[str] = normalized_domain.split(".")
    # Use the full domain for most features; use only the leftmost label
    # (subdomain / hostname) for DGA-specific entropy features.
    leftmost: str = labels[0]
    # Strip the TLD for character-ratio features (TLDs bias toward alpha).
    sld_and_below: str = ".".join(labels[:-1]) if len(labels) > 1 else labels[0]

    total_len = len(normalized_domain)
    leftmost_len = len(leftmost)
    num_labels = len(labels)
    tld = labels[-1] if labels else ""

    # Character class counts on the leftmost label (most DGA-indicative)
    digits = sum(1 for c in leftmost if c.isdigit())
    alpha = sum(1 for c in leftmost if c.isalpha())
    hyphens = leftmost.count("-")
    consonants = sum(1 for c in leftmost.lower() if c in "bcdfghjklmnpqrstvwxyz")
    vowels = sum(1 for c in leftmost.lower() if c in "aeiou")

    vowel_ratio = vowels / leftmost_len if leftmost_len else 0.0
    digit_ratio = digits / leftmost_len if leftmost_len else 0.0
    consonant_ratio = consonants / leftmost_len if leftmost_len else 0.0

    entropy_leftmost = _shannon_entropy(leftmost)
    entropy_full = _shannon_entropy(normalized_domain.replace(".", ""))

    # Longest run of a single character (e.g. "aaaa" in DGA domains)
    max_run = 1
    run = 1
    for i in range(1, len(leftmost)):
        if leftmost[i] == leftmost[i - 1]:
            run += 1
            max_run = max(max_run, run)
        else:
            run = 1

    # Unique character ratio (low = repeated characters, DGA indicator)
    unique_ratio = len(set(leftmost)) / leftmost_len if leftmost_len else 0.0

    return {
        # Structural
        "total_length": float(total_len),
        "num_labels": float(num_labels),
        "leftmost_length": float(leftmost_len),
        "tld_length": float(len(tld)),
        # Character composition (leftmost label)
        "digit_ratio": digit_ratio,
        "vowel_ratio": vowel_ratio,
        "consonant_ratio": consonant_ratio,
        "hyphen_count": float(hyphens),
        "max_char_run": float(max_run),
        "unique_char_ratio": unique_ratio,
        # Entropy
        "entropy_leftmost": entropy_leftmost,
        "entropy_full": entropy_full,
    }


def feature_vector(normalized_domain: str) -> List[float]:
    """
    Return features as an ordered list (for use with numpy/sklearn models).

    The column order is stable and matches the feature names returned by
    ``extract_domain_features``, sorted alphabetically.
    """
    feats = extract_domain_features(normalized_domain)
    return [feats[k] for k in sorted(feats.keys())]


# Ordered feature names (stable column index for any trained model).
FEATURE_NAMES: List[str] = sorted(extract_domain_features("example.com").keys())
