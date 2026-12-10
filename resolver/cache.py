from __future__ import annotations

import threading
import time
from typing import Dict, Optional, Tuple

import dns.message


class DNSCache:

    def __init__(self, max_entries: int = 10000, default_ttl_s: int = 300) -> None:
        self.max_entries = max_entries
        self.default_ttl_s = default_ttl_s
        self._cache: Dict[Tuple[str, int], Tuple[float, dns.message.Message]] = {}
        self._lock = threading.Lock()

    def _cache_key(self, qname: str, qtype: int) -> Tuple[str, int]:
        return (qname.strip().rstrip(".").lower(), qtype)

    def get(self, qname: str, qtype: int) -> Optional[dns.message.Message]:
        key = self._cache_key(qname, qtype)
        now = time.time()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expiry, response = entry
            if now > expiry:
                del self._cache[key]
                return None
            return response

    def put(self, qname: str, qtype: int, response: dns.message.Message, min_ttl: int = 5) -> None:
        key = self._cache_key(qname, qtype)
        now = time.time()

        effective_ttl = self.default_ttl_s
        for rrset in response.answer:
            if rrset.ttl > 0:
                effective_ttl = min(effective_ttl, rrset.ttl)

        effective_ttl = max(effective_ttl, min_ttl)
        expiry = now + effective_ttl

        with self._lock:
            if len(self._cache) >= self.max_entries:
                to_delete = [k for k, (exp, _) in self._cache.items() if now > exp]
                if not to_delete and self._cache:
                    to_delete = [next(iter(self._cache.keys()))]
                for k in to_delete:
                    self._cache.pop(k, None)

            self._cache[key] = (expiry, response)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)
