from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Optional

from windows.dns_manager import WindowsDNSManager
from windows.watchdog import DNSWatchdog

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [watchdog_process] %(message)s",
)
logger = logging.getLogger("windows.watchdog_process")


def run_watchdog_process(
    adapter_name: Optional[str] = None,
    resolver_ip: str = "127.0.0.1",
    resolver_port: int = 53,
    interval_s: float = 3.0,
    max_failures: int = 8,
    config_dir: Optional[Path] = None,
) -> int:
    manager = WindowsDNSManager(config_dir=config_dir)
    logger.info(
        f"Starting standalone watchdog process [PID: {os.getpid()}] "
        f"(target_adapter={adapter_name or 'auto'}, resolver={resolver_ip}:{resolver_port}, "
        f"interval={interval_s}s, max_failures={max_failures})"
    )

    stop_requested = False

    def handle_signal(signum, frame):
        nonlocal stop_requested
        logger.info(f"Received termination signal ({signum}). Exiting watchdog process gracefully.")
        stop_requested = True

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    watchdog = DNSWatchdog(
        dns_manager=manager,
        resolver_ip=resolver_ip,
        resolver_port=resolver_port,
        check_interval_s=interval_s,
        max_consecutive_failures=max_failures,
        on_failure_callback=lambda msg: logger.critical(f"FAIL-SAFE RESTORATION TRIGGERED: {msg}"),
    )

    watchdog.start()

    try:
        while not stop_requested:
            time.sleep(0.5)
            if not watchdog._is_active and watchdog.consecutive_failures >= max_failures:
                logger.critical("Emergency fail-safe restoration completed. Terminating watchdog process.")
                return 2
    finally:
        watchdog.stop()

    logger.info("Watchdog process exited cleanly.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Standalone Windows DNS Filtering Watchdog Process")
    parser.add_argument("--adapter", default=None, help="Target adapter name (default: auto from state file)")
    parser.add_argument("--resolver-ip", default="127.0.0.1", help="Resolver IP to monitor")
    parser.add_argument("--resolver-port", type=int, default=53, help="Resolver UDP port")
    parser.add_argument("--interval", type=float, default=3.0, help="Probe interval in seconds")
    parser.add_argument("--max-failures", type=int, default=8, help="Consecutive failures before restoration")
    parser.add_argument("--config-dir", default=None, help="Custom configuration directory")
    args = parser.parse_args()

    cfg_dir = Path(args.config_dir) if args.config_dir else None
    rc = run_watchdog_process(
        adapter_name=args.adapter,
        resolver_ip=args.resolver_ip,
        resolver_port=args.resolver_port,
        interval_s=args.interval,
        max_failures=args.max_failures,
        config_dir=cfg_dir,
    )
    sys.exit(rc)


if __name__ == "__main__":
    main()
