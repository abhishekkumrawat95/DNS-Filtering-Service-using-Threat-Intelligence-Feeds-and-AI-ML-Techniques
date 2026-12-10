from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from windows.dns_manager import WindowsDNSManager

logger = logging.getLogger("windows.watchdog")


class DNSWatchdog:

    def __init__(
        self,
        dns_manager: WindowsDNSManager,
        resolver_ip: str = "127.0.0.1",
        resolver_port: int = 53,
        check_interval_s: float = 3.0,
        max_consecutive_failures: int = 8,
        on_failure_callback: Optional[Callable[[str], None]] = None,
        restart_resolver_fn: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.dns_manager = dns_manager
        self.resolver_ip = resolver_ip
        self.resolver_port = resolver_port
        self.check_interval_s = check_interval_s
        self.max_consecutive_failures = max_consecutive_failures
        self.on_failure_callback = on_failure_callback
        self.restart_resolver_fn = restart_resolver_fn

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._consecutive_failures = 0
        self._is_active = False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._consecutive_failures = 0
        self._is_active = True
        self._thread = threading.Thread(target=self._watchdog_loop, name="DNSWatchdogThread", daemon=True)
        self._thread.start()
        logger.info(f"Started DNS Watchdog (interval={self.check_interval_s}s, max_failures={self.max_consecutive_failures})")

    def stop(self) -> None:
        self._is_active = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        logger.info("Stopped DNS Watchdog")

    @property
    def is_healthy(self) -> bool:
        return self._consecutive_failures == 0

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(self.check_interval_s):
            state = self.dns_manager._read_state()
            if not state or not state.get("active"):
                self._consecutive_failures = 0
                continue

            healthy = self.dns_manager.probe_resolver_healthy(self.resolver_ip, self.resolver_port)
            if healthy:
                if self._consecutive_failures > 0:
                    logger.info(f"Resolver recovered after {self._consecutive_failures} failure(s)")
                self._consecutive_failures = 0
            else:
                self._consecutive_failures += 1
                logger.warning(
                    f"DNS Watchdog health probe failed ({self._consecutive_failures}/{self.max_consecutive_failures})"
                )

                if self.restart_resolver_fn and self._consecutive_failures < self.max_consecutive_failures:
                    logger.info("Attempting automatic resolver restart...")
                    try:
                        if self.restart_resolver_fn():
                            logger.info("Resolver restart triggered successfully")
                    except Exception as exc:
                        logger.error(f"Resolver restart failed: {exc}")

                if self._consecutive_failures >= self.max_consecutive_failures:
                    logger.critical(
                        f"Resolver unreachable after {self._consecutive_failures} checks! Triggering emergency fail-safe DNS restoration."
                    )
                    try:
                        rest_res = self.dns_manager.restore_protection()
                        if rest_res.success:
                            logger.info(f"Emergency fail-safe DNS restoration succeeded for '{rest_res.adapter_name}'")
                        else:
                            logger.critical(f"Emergency fail-safe restoration failed: {rest_res.error_message}")
                    except Exception as exc:
                        logger.critical(f"Exception during emergency restoration: {exc}")

                    try:
                        import subprocess
                        import sys
                        if sys.platform == "win32":
                            subprocess.run(["taskkill", "/F", "/IM", "dns_filter_service.exe"], capture_output=True, check=False)
                    except Exception:
                        pass

                    if self.on_failure_callback:
                        try:
                            self.on_failure_callback(
                                f"Resolver failed after {self._consecutive_failures} checks. Original DNS restored."
                            )
                        except Exception:
                            pass

                    break
