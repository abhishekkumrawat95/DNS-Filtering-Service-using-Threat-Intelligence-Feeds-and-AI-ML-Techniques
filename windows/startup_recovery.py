from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Callable, Optional

from windows.dns_manager import WindowsDNSManager
from windows.models import RestorationResult

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [startup_recovery] %(message)s",
)
logger = logging.getLogger("windows.startup_recovery")


def execute_startup_recovery(
    config_dir: Optional[Path] = None,
    force: bool = False,
    probe_resolver: bool = True,
    executor: Optional[WindowsCommandExecutor] = None,
    probe_resolver_fn: Optional[Callable[[str, int], bool]] = None,
) -> int:
    manager = WindowsDNSManager(
        executor=executor,
        config_dir=config_dir,
        probe_resolver=probe_resolver_fn,
    )

    dirty_backup = manager.detect_dirty_shutdown()
    if not dirty_backup:
        logger.info("System clean: No active or interrupted DNS protection sessions found.")
        return 0

    adapter_name = dirty_backup.adapter_name
    logger.warning(
        f"Interrupted session detected for adapter '{adapter_name}'! "
        f"Session was left active from a prior reboot, crash, or dirty shutdown."
    )

    if probe_resolver and not force:
        is_alive = False
        for attempt in range(3):
            if manager.probe_resolver_healthy("127.0.0.1", 53):
                is_alive = True
                break
            if attempt < 2:
                import time
                time.sleep(1.0)

        if is_alive:
            logger.info("Local DNS resolver is active and responding on 127.0.0.1:53. Protection continues.")
            return 0

    logger.info(f"Initiating verified DNS recovery for '{adapter_name}'...")

    if not manager.executor.is_admin():
        logger.critical(
            "CRITICAL: Administrator privileges required to restore Windows DNS settings. "
            "Please run this recovery utility as Administrator."
        )
        return 2

    res: RestorationResult = manager.restore_protection(adapter_name)
    if res.success:
        logger.info(f"SUCCESS: Original DNS configuration successfully restored for '{adapter_name}'.")
        if res.restored_ipv4_dhcp:
            logger.info("  IPv4: Restored to automatic DHCP.")
        elif res.restored_servers.get("ipv4"):
            logger.info(f"  IPv4: Restored static servers: {res.restored_servers['ipv4']}")

        if res.restored_ipv6_dhcp:
            logger.info("  IPv6: Restored to automatic DHCP.")
        elif res.restored_servers.get("ipv6"):
            logger.info(f"  IPv6: Restored static servers: {res.restored_servers['ipv6']}")
        return 1
    else:
        logger.critical(f"FAILED: DNS recovery failed for '{adapter_name}': {res.error_message}")
        return 2


def main() -> None:
    parser = argparse.ArgumentParser(description="Windows DNS Filtering Startup & Crash Recovery Helper")
    parser.add_argument("--config-dir", default=None, help="Custom configuration directory path")
    parser.add_argument("--force", action="store_true", help="Force restoration even if resolver is responding")
    parser.add_argument("--no-probe", action="store_true", help="Skip resolver health probe")
    args = parser.parse_args()

    cfg_dir = Path(args.config_dir) if args.config_dir else None
    rc = execute_startup_recovery(
        config_dir=cfg_dir,
        force=args.force,
        probe_resolver=not args.no_probe,
    )
    sys.exit(rc)


if __name__ == "__main__":
    main()
