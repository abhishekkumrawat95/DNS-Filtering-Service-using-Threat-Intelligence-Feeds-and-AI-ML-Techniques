from __future__ import annotations

import math
import string
from typing import Dict, List


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_domain_features(normalized_domain: str) -> Dict[str, float]:
    if not isinstance(normalized_domain, str) or not normalized_domain:
        raise ValueError("normalized_domain must be a non-empty string")

    labels: List[str] = normalized_domain.split(".")
    leftmost: str = labels[0]
    sld_and_below: str = ".".join(labels[:-1]) if len(labels) > 1 else labels[0]

    total_len = len(normalized_domain)
    leftmost_len = len(leftmost)
    num_labels = len(labels)
    tld = labels[-1] if labels else ""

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

    max_run = 1
    run = 1
    for i in range(1, len(leftmost)):
        if leftmost[i] == leftmost[i - 1]:
            run += 1
            max_run = max(max_run, run)
        else:
            run = 1

    unique_ratio = len(set(leftmost)) / leftmost_len if leftmost_len else 0.0

    return {
        "total_length": float(total_len),
        "num_labels": float(num_labels),
        "leftmost_length": float(leftmost_len),
        "tld_length": float(len(tld)),
        "digit_ratio": digit_ratio,
        "vowel_ratio": vowel_ratio,
        "consonant_ratio": consonant_ratio,
        "hyphen_count": float(hyphens),
        "max_char_run": float(max_run),
        "unique_char_ratio": unique_ratio,
        "entropy_leftmost": entropy_leftmost,
        "entropy_full": entropy_full,
    }


def feature_vector(normalized_domain: str) -> List[float]:
    feats = extract_domain_features(normalized_domain)
    return [feats[k] for k in sorted(feats.keys())]


FEATURE_NAMES: List[str] = sorted(extract_domain_features("example.com").keys())
