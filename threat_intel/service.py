from __future__ import annotations

import email.utils
import json
import logging
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from common.domain import normalize_domain
from common.models import (
    ThreatLookupAction,
    ThreatLookupReasonCode,
    ThreatLookupResult,
)
from storage.db import DatabaseManager, get_db
from threat_intel.feed_parser import (
    parse_csv_feed,
    parse_domain_list,
    parse_hosts_file,
    parse_stix_bundle,
)

logger = logging.getLogger(__name__)


class FeedSyncError(Exception):
    pass


class FeedSyncInProgressError(RuntimeError):
    pass


def _is_retryable_error(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429 or 500 <= exc.code <= 599
    if isinstance(exc, (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError)):
        return True
    return False


def _calculate_retry_delay(
    exc: Exception,
    attempt: int,
    base_delay_s: float,
    backoff_factor: float,
    max_delay_s: float,
) -> float:
    if isinstance(exc, urllib.error.HTTPError) and exc.headers:
        retry_after = exc.headers.get("Retry-After")
        if retry_after:
            try:
                seconds = float(retry_after.strip())
                return max(0.0, min(seconds, max_delay_s))
            except ValueError:
                try:
                    dt = email.utils.parsedate_to_datetime(retry_after)
                    now_utc = datetime.now(timezone.utc)
                    seconds = (dt - now_utc).total_seconds()
                    return max(0.0, min(seconds, max_delay_s))
                except Exception:
                    pass
    delay = base_delay_s * (backoff_factor ** attempt)
    return min(delay, max_delay_s)


class ThreatIntelService:

    def __init__(self, db: Optional[DatabaseManager] = None) -> None:
        self.db = db if db is not None else get_db()
        self._sync_lock = threading.Lock()
        self._active_syncs: Set[int] = set()

    def lookup(self, raw_domain: str) -> ThreatLookupResult:
        try:
            norm_domain = normalize_domain(raw_domain, allow_underscore=True)
        except (ValueError, TypeError) as exc:
            logger.warning(f"Domain normalization failed for {raw_domain!r}: {exc}")
            return ThreatLookupResult(
                action=ThreatLookupAction.ALLOWED,
                reason_code=ThreatLookupReasonCode.ERROR.value,
            )

        try:
            allow_entry = self.db.check_allowlist(norm_domain)
            if allow_entry:
                return ThreatLookupResult.allow(
                    reason_code=ThreatLookupReasonCode.ALLOWLIST.value,
                    matched_pattern=allow_entry["pattern"],
                    source_name="allowlist",
                )

            ind = self.db.check_indicator(norm_domain)
            if ind:
                return ThreatLookupResult.block(
                    reason_code=ThreatLookupReasonCode.FEED_MATCH.value,
                    threat_type=ind.get("threat_type") or "unknown",
                    confidence=float(ind.get("confidence", 1.0)),
                    indicator_id=ind.get("id"),
                    source_name=ind.get("source_name") or "feed",
                    matched_pattern=ind.get("domain"),
                )

            return ThreatLookupResult.allow(
                reason_code=ThreatLookupReasonCode.CLEAN.value,
            )

        except Exception as exc:
            logger.error(f"Error during threat intel lookup for {norm_domain}: {exc}", exc_info=True)
            return ThreatLookupResult(
                action=ThreatLookupAction.ALLOWED,
                reason_code=ThreatLookupReasonCode.ERROR.value,
            )


    def ingest_content(
        self,
        source_id: int,
        kind: str,
        content: str,
        default_threat_type: str = "malware",
        default_confidence: float = 0.8,
    ) -> Tuple[int, int]:
        kind_norm = (kind or "").strip().lower()

        indicators_to_add: List[Tuple[str, str, float, Optional[str]]] = []

        if kind_norm in ("stix_taxii", "stix", "stix2", "stix_bundle"):
            try:
                raw_json = json.loads(content)
                if not isinstance(raw_json, (dict, list)):
                    raise ValueError(f"STIX content must be a JSON object or array, got {type(raw_json).__name__}")
            except (json.JSONDecodeError, UnicodeDecodeError) as err:
                raise ValueError(f"Malformed STIX 2.1 JSON: {err}") from err

            for domain, threat_type, confidence, stix_id in parse_stix_bundle(content):
                indicators_to_add.append((domain, threat_type or default_threat_type, confidence or default_confidence, stix_id))

        elif kind_norm == "domain_list":
            for domain in parse_domain_list(content):
                indicators_to_add.append((domain, default_threat_type, default_confidence, None))

        elif kind_norm == "hosts":
            for domain in parse_hosts_file(content):
                indicators_to_add.append((domain, default_threat_type, default_confidence, None))

        elif kind_norm == "csv":
            for domain, threat_type, confidence in parse_csv_feed(content):
                indicators_to_add.append((
                    domain,
                    threat_type or default_threat_type,
                    confidence if confidence > 0 else default_confidence,
                    None,
                ))

        else:
            raise ValueError(f"Unsupported feed kind: {kind!r}")

        fetched = len(indicators_to_add)
        added = 0
        dropped = 0

        with self.db._lock:
            for domain, threat_type, confidence, stix_id in indicators_to_add:
                try:
                    self.db.add_indicator(
                        domain=domain,
                        source_id=source_id,
                        threat_type=threat_type,
                        confidence=confidence,
                        stix_id=stix_id,
                    )
                    added += 1
                except Exception as exc:
                    dropped += 1
                    logger.debug(f"Failed to add indicator '{domain}': {exc}")

        self.db.record_feed_sync(
            source_id=source_id,
            status="success",
            fetched=fetched,
            added=added,
            dropped=dropped,
        )
        return fetched, added

    def sync_feed_url(
        self,
        source_id: int,
        timeout_s: float = 10.0,
        max_retries: int = 3,
        base_delay_s: float = 1.0,
        max_delay_s: float = 30.0,
        backoff_factor: float = 2.0,
        stop_event: Optional[threading.Event] = None,
        raise_on_concurrent: bool = True,
    ) -> Tuple[int, int]:
        with self._sync_lock:
            if source_id in self._active_syncs:
                msg = f"Feed sync already in progress for source ID {source_id}"
                logger.warning(msg)
                if raise_on_concurrent:
                    raise FeedSyncInProgressError(msg)
                return 0, 0
            self._active_syncs.add(source_id)

        try:
            conn = self.db._get_connection()
            cursor = conn.execute("SELECT * FROM feed_source WHERE id = ?", (source_id,))
            source = cursor.fetchone()
            if not source:
                raise ValueError(f"Feed source ID {source_id} not found")

            url = source["url"]
            kind = source["kind"]
            if not url:
                raise ValueError(f"Feed source '{source['name']}' has no URL configured")

            for attempt in range(max_retries + 1):
                if stop_event is not None and stop_event.is_set():
                    raise InterruptedError("Feed sync aborted by stop event")

                try:
                    req = urllib.request.Request(
                        url,
                        headers={"User-Agent": "DNS-Filtering-ThreatIntel/1.0"},
                    )
                    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                        content = resp.read().decode("utf-8", errors="replace")

                    return self.ingest_content(source_id=source_id, kind=kind, content=content)

                except Exception as exc:
                    is_last_attempt = (attempt >= max_retries)
                    retryable = _is_retryable_error(exc)

                    if not retryable or is_last_attempt:
                        logger.error(
                            f"Feed sync failed for {source['name']} from {url} "
                            f"(attempt {attempt + 1}/{max_retries + 1}, retryable={retryable}): {exc}"
                        )
                        self.db.record_feed_sync(
                            source_id=source_id,
                            status="failed",
                            fetched=0,
                            added=0,
                            dropped=0,
                            error_msg=str(exc),
                        )
                        raise

                    delay = _calculate_retry_delay(
                        exc=exc,
                        attempt=attempt,
                        base_delay_s=base_delay_s,
                        backoff_factor=backoff_factor,
                        max_delay_s=max_delay_s,
                    )
                    logger.warning(
                        f"Transient failure syncing feed {source['name']} ({exc}). "
                        f"Retrying in {delay:.2f}s (attempt {attempt + 1}/{max_retries})..."
                    )

                    if stop_event is not None:
                        if stop_event.wait(delay) or stop_event.is_set():
                            raise InterruptedError("Feed sync aborted during backoff")
                    else:
                        time.sleep(delay)

            return 0, 0

        finally:
            with self._sync_lock:
                self._active_syncs.discard(source_id)


class FeedRefreshScheduler:

    def __init__(
        self,
        service: ThreatIntelService,
        check_interval_s: float = 60.0,
    ) -> None:
        self.service = service
        self.check_interval_s = check_interval_s
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("FeedRefreshScheduler is already running")
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="FeedRefreshScheduler",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_s: float = 5.0) -> None:
        with self._lock:
            self._stop_event.set()
            if self._thread is not None:
                self._thread.join(timeout=timeout_s)
                self._thread = None

    def _run_loop(self) -> None:
        logger.info("FeedRefreshScheduler background worker started.")
        while not self._stop_event.is_set():
            try:
                self.sync_due_feeds()
            except Exception as exc:
                logger.error(f"Error in FeedRefreshScheduler: {exc}", exc_info=True)

            if self._stop_event.wait(self.check_interval_s):
                break
        logger.info("FeedRefreshScheduler background worker stopped.")

    def sync_due_feeds(self) -> Dict[str, Tuple[int, int]]:
        results: Dict[str, Tuple[int, int]] = {}
        conn = self.service.db._get_connection()
        cursor = conn.execute(
            "SELECT id, name, refresh_interval_s, last_sync_at FROM feed_source WHERE enabled = 1 AND url IS NOT NULL"
        )
        sources = cursor.fetchall()
        for src in sources:
            if self._stop_event.is_set():
                break
            src_id = src["id"]
            src_name = src["name"]
            try:
                res = self.service.sync_feed_url(
                    source_id=src_id,
                    stop_event=self._stop_event,
                    raise_on_concurrent=False,
                )
                results[src_name] = res
            except Exception as exc:
                logger.warning(f"Scheduler failed to sync feed '{src_name}': {exc}")
        return results
