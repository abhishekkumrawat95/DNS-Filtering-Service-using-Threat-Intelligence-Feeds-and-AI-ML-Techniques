from __future__ import annotations

import csv
import io
import json
import re
from typing import Iterator, List, Optional, Tuple

from common.domain import normalize_domain

_STIX_DOMAIN_PATTERN = re.compile(
    r"domain-name:value\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_STIX_URL_PATTERN = re.compile(
    r"url:value\s*=\s*['\"]https?://([^/'\":\s]+)[^'\"]*['\"]",
    re.IGNORECASE,
)


def _is_ipv4(val: str) -> bool:
    parts = val.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def parse_domain_list(content: str) -> Iterator[str]:
    for line in content.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts:
            raw = parts[0].strip()
            try:
                yield normalize_domain(raw, allow_underscore=False)
            except ValueError:
                continue


def parse_hosts_file(content: str) -> Iterator[str]:
    for line in content.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            ip = parts[0].strip()
            for host in parts[1:]:
                host = host.strip()
                if not host or host in ("localhost", "localhost.localdomain", "local"):
                    continue
                try:
                    yield normalize_domain(host, allow_underscore=False)
                except ValueError:
                    continue


def parse_csv_feed(content: str) -> Iterator[Tuple[str, str, float]]:
    reader = csv.reader(io.StringIO(content))
    header_checked = False
    for row in reader:
        if not row:
            continue
        if not header_checked:
            header_checked = True
            if any(col.strip().lower() in ("domain", "indicator", "url", "host") for col in row):
                continue

        raw_domain = row[0].strip() if len(row) > 0 else ""
        threat_type = row[1].strip() if len(row) > 1 and row[1].strip() else "unknown"
        confidence = 0.5
        if len(row) > 2:
            try:
                c = float(row[2].strip())
                if 0.0 <= c <= 1.0:
                    confidence = c
            except ValueError:
                pass

        try:
            norm = normalize_domain(raw_domain, allow_underscore=False)
            yield (norm, threat_type, confidence)
        except ValueError:
            continue


def parse_stix_bundle(content: str) -> Iterator[Tuple[str, str, float, Optional[str]]]:
    try:
        data = json.loads(content)
    except Exception:
        return

    if not isinstance(data, dict):
        return

    objects = data.get("objects", []) if data.get("type") == "bundle" else (data if isinstance(data, list) else [])
    if not isinstance(objects, list):
        return

    seen_domains: set[str] = set()

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "indicator":
            continue

        pattern = obj.get("pattern", "")
        if not isinstance(pattern, str) or not pattern.strip():
            continue

        matched_domains: List[str] = []
        for m in _STIX_DOMAIN_PATTERN.finditer(pattern):
            matched_domains.append(m.group(1))

        for m in _STIX_URL_PATTERN.finditer(pattern):
            matched_domains.append(m.group(1))

        if not matched_domains:
            continue

        stix_id = obj.get("id")
        if stix_id is not None and not isinstance(stix_id, str):
            stix_id = str(stix_id)

        raw_conf = obj.get("confidence")
        confidence = 0.8
        if raw_conf is not None:
            try:
                c_val = float(raw_conf)
                if c_val > 1.0:
                    confidence = round(min(1.0, max(0.0, c_val / 100.0)), 2)
                elif 0.0 <= c_val <= 1.0:
                    confidence = round(c_val, 2)
            except (ValueError, TypeError):
                confidence = 0.8

        threat_type = "unknown"
        ind_types = obj.get("indicator_types")
        if isinstance(ind_types, list) and ind_types:
            type_str = str(ind_types[0]).strip().lower()
            if "phish" in type_str:
                threat_type = "phishing"
            elif any(x in type_str for x in ("c2", "command", "malware", "trojan", "ransomware")):
                threat_type = "c2_malware"
            elif "botnet" in type_str:
                threat_type = "botnet"
            elif any(x in type_str for x in ("anonym", "tor", "vpn", "proxy")):
                threat_type = "anonymizer"
            else:
                threat_type = type_str.replace(" ", "_").replace("-", "_")

        for raw_d in matched_domains:
            if _is_ipv4(raw_d):
                continue
            try:
                norm_d = normalize_domain(raw_d, allow_underscore=False)
            except (ValueError, TypeError):
                continue
            if norm_d in seen_domains:
                continue
            seen_domains.add(norm_d)
            yield (norm_d, threat_type, confidence, stix_id)
