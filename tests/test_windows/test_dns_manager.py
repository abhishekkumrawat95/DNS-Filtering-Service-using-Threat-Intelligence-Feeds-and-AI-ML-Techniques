import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from windows.dns_manager import WindowsDNSManager
from windows.executor import WindowsCommandExecutor
from windows.models import (
    AdapterInfo,
    AdapterType,
    BackupRecord,
    DNSFamilyConfig,
)
from windows.watchdog import DNSWatchdog


class MockCommandExecutor(WindowsCommandExecutor):

    def __init__(self, is_admin: bool = True) -> None:
        self._is_admin = is_admin
        self.executed_commands: List[List[str]] = []
        self.fail_patterns: Dict[str, Tuple[int, str, str]] = {}

        self.net_adapters_json = json.dumps([
            {
                "Name": "Wi-Fi",
                "InterfaceIndex": 12,
                "InterfaceDescription": "Intel(R) Wi-Fi 6 AX201 160MHz",
                "Status": "Up",
                "MacAddress": "00-11-22-33-44-55",
                "Virtual": False,
                "InterfaceGuid": "{11111111-2222-3333-4444-555555555555}",
            },
            {
                "Name": "Ethernet",
                "InterfaceIndex": 7,
                "InterfaceDescription": "Realtek PCIe GbE Family Controller",
                "Status": "Disconnected",
                "MacAddress": "AA-BB-CC-DD-EE-FF",
                "Virtual": False,
                "InterfaceGuid": "{66666666-7777-8888-9999-000000000000}",
            },
            {
                "Name": "Tailscale",
                "InterfaceIndex": 24,
                "InterfaceDescription": "Tailscale Tunnel",
                "Status": "Up",
                "MacAddress": "",
                "Virtual": True,
                "InterfaceGuid": "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            },
            {
                "Name": "vEthernet (WSL)",
                "InterfaceIndex": 40,
                "InterfaceDescription": "Hyper-V Virtual Ethernet Adapter",
                "Status": "Up",
                "MacAddress": "00-15-5D-11-22-33",
                "Virtual": True,
                "InterfaceGuid": "{FFFFFFFF-EEEE-DDDD-CCCC-BBBBBBBBBBBB}",
            },
        ])

        self.dns_client_json = json.dumps([
            {"InterfaceIndex": 12, "AddressFamily": 2, "ServerAddresses": ["192.168.1.1"]},
            {"InterfaceIndex": 12, "AddressFamily": 23, "ServerAddresses": ["2001:4860:4860::8888"]},
            {"InterfaceIndex": 7, "AddressFamily": 2, "ServerAddresses": []},
            {"InterfaceIndex": 7, "AddressFamily": 23, "ServerAddresses": []},
            {"InterfaceIndex": 24, "AddressFamily": 2, "ServerAddresses": ["100.100.100.100"]},
            {"InterfaceIndex": 40, "AddressFamily": 2, "ServerAddresses": ["172.20.0.1"]},
        ])

    def is_admin(self) -> bool:
        return self._is_admin

    def set_admin(self, admin: bool) -> None:
        self._is_admin = admin

    def inject_failure(self, pattern: str, returncode: int = 1, stderr: str = "Access Denied") -> None:
        self.fail_patterns[pattern] = (returncode, "", stderr)

    def clear_failures(self) -> None:
        self.fail_patterns.clear()

    def execute(self, cmd: List[str], timeout: float = 15.0) -> Tuple[int, str, str]:
        cmd_str = " ".join(cmd)
        self.executed_commands.append(cmd)

        for pattern, (rc, out, err) in self.fail_patterns.items():
            if pattern in cmd_str:
                return rc, out, err

        if "Get-NetAdapter" in cmd_str:
            return 0, self.net_adapters_json, ""

        if "Get-DnsClientServerAddress" in cmd_str:
            return 0, self.dns_client_json, ""

        if cmd[0] == "netsh":
            return 0, "Configuration applied successfully.", ""

        return 0, "", ""


class TestWindowsDNSManager(unittest.TestCase):

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="dns_test_config_"))
        self.executor = MockCommandExecutor(is_admin=True)
        self.probe_healthy = True
        self.manager = WindowsDNSManager(
            executor=self.executor,
            config_dir=self.temp_dir,
            probe_resolver=lambda h, p: self.probe_healthy,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)


    def test_adapter_discovery_and_classification(self) -> None:
        adapters = self.manager.discover_adapters()
        self.assertEqual(len(adapters), 4)

        wifi = next(a for a in adapters if a.name == "Wi-Fi")
        self.assertEqual(wifi.adapter_type, AdapterType.WIFI)
        self.assertTrue(wifi.is_connected)
        self.assertFalse(wifi.is_virtual)
        self.assertEqual(wifi.ipv4_config.servers, ["192.168.1.1"])

        eth = next(a for a in adapters if a.name == "Ethernet")
        self.assertEqual(eth.adapter_type, AdapterType.ETHERNET)
        self.assertFalse(eth.is_connected)

        vpn = next(a for a in adapters if a.name == "Tailscale")
        self.assertEqual(vpn.adapter_type, AdapterType.VPN)

        v_wsl = next(a for a in adapters if a.name == "vEthernet (WSL)")
        self.assertEqual(v_wsl.adapter_type, AdapterType.VIRTUAL)
        self.assertTrue(v_wsl.is_virtual)

    def test_dhcp_versus_static_configurations(self) -> None:
        adapters = self.manager.discover_adapters()
        wifi = next(a for a in adapters if a.name == "Wi-Fi")
        self.assertFalse(wifi.ipv4_config.is_dhcp)
        self.assertEqual(wifi.ipv4_config.servers, ["192.168.1.1"])
        self.assertFalse(wifi.ipv6_config.is_dhcp)
        self.assertEqual(wifi.ipv6_config.servers, ["2001:4860:4860::8888"])

        eth = next(a for a in adapters if a.name == "Ethernet")
        self.assertTrue(eth.ipv4_config.is_dhcp)
        self.assertEqual(eth.ipv4_config.servers, [])
        self.assertTrue(eth.ipv6_config.is_dhcp)


    def test_atomic_backup_creation_and_checksum_verification(self) -> None:
        adapters = self.manager.discover_adapters()
        wifi = next(a for a in adapters if a.name == "Wi-Fi")

        backup_path = self.manager.create_backup(wifi)
        self.assertTrue(backup_path.exists())

        rec = self.manager.load_backup(wifi.name)
        self.assertIsNotNone(rec)
        self.assertTrue(rec.is_valid())
        self.assertEqual(rec.adapter_name, "Wi-Fi")
        self.assertEqual(rec.ipv4_config.servers, ["192.168.1.1"])
        self.assertEqual(rec.ipv6_config.servers, ["2001:4860:4860::8888"])

    def test_corrupted_backup_rejected(self) -> None:
        adapters = self.manager.discover_adapters()
        wifi = next(a for a in adapters if a.name == "Wi-Fi")
        backup_path = self.manager.create_backup(wifi)

        with open(backup_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["ipv4_config"]["servers"] = ["8.8.8.8"]
        with open(backup_path, "w", encoding="utf-8") as f:
            json.dump(data, f)

        with self.assertRaises(ValueError) as ctx:
            self.manager.load_backup(wifi.name)
        self.assertIn("checksum mismatch", str(ctx.exception))

    def test_missing_backup_returns_none(self) -> None:
        res = self.manager.load_backup("NonExistentAdapter")
        self.assertIsNone(res)


    def test_check_port_53_available_when_free(self) -> None:
        avail, conflict = self.manager.check_port_53_availability("127.0.0.1")
        self.assertIsInstance(avail, bool)
        if not avail:
            self.assertIsNotNone(conflict)


    def test_activation_requires_explicit_confirmation(self) -> None:
        res = self.manager.activate_protection("Wi-Fi", confirm=False)
        self.assertFalse(res.success)
        self.assertIn("confirmation required", res.error_message.lower())

    def test_activation_enforces_administrator_privilege(self) -> None:
        self.executor.set_admin(False)
        res = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertFalse(res.success)
        self.assertIn("administrator", res.error_message.lower())

    def test_activation_aborts_if_resolver_unresponsive(self) -> None:
        self.probe_healthy = False
        res = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertFalse(res.success)
        self.assertIn("not responding", res.error_message.lower())
        self.assertFalse(any("netsh" in " ".join(c) for c in self.executor.executed_commands))

    def test_successful_activation_and_state_persistence(self) -> None:
        res = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertTrue(res.success)
        self.assertTrue(res.ipv4_activated)
        self.assertTrue(res.probe_passed)
        self.assertTrue(self.manager.state_file.exists())

        v4_calls = [
            c for c in self.executor.executed_commands
            if "netsh" in c and "ip" in c and "set" in c and "127.0.0.1" in c
        ]
        self.assertEqual(len(v4_calls), 1)

    def test_mid_activation_failure_triggers_automatic_rollback(self) -> None:
        self.executor.inject_failure("netsh interface ip set dns name=Wi-Fi static", returncode=1, stderr="RPC Failed")

        res = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertFalse(res.success)
        self.assertIn("automatically rolled back", res.error_message.lower())

        rollback_calls = [
            c for c in self.executor.executed_commands
            if "netsh" in c and ("source=dhcp" in " ".join(c) or "192.168.1.1" in " ".join(c))
        ]
        self.assertGreaterEqual(len(rollback_calls), 1)


    def test_exact_static_restoration_preserves_order(self) -> None:
        act = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertTrue(act.success)

        self.executor.executed_commands.clear()

        rest = self.manager.restore_protection("Wi-Fi")
        self.assertTrue(rest.success)
        self.assertTrue(rest.ipv4_restored)
        self.assertEqual(rest.restored_servers["ipv4"], ["192.168.1.1"])
        self.assertEqual(rest.restored_servers["ipv6"], ["2001:4860:4860::8888"])

        set_calls = [
            c for c in self.executor.executed_commands
            if "netsh" in c and "static" in c and "192.168.1.1" in c
        ]
        self.assertEqual(len(set_calls), 1)

    def test_dhcp_restoration(self) -> None:
        adapters = self.manager.discover_adapters()
        eth = next(a for a in adapters if a.name == "Ethernet")
        self.manager.create_backup(eth)

        self.executor.executed_commands.clear()
        rest = self.manager.restore_protection("Ethernet")
        self.assertTrue(rest.success)
        self.assertTrue(rest.restored_ipv4_dhcp)

        dhcp_calls = [
            c for c in self.executor.executed_commands
            if "netsh" in c and "source=dhcp" in " ".join(c)
        ]
        self.assertGreaterEqual(len(dhcp_calls), 1)


    def test_detect_dirty_shutdown_after_crash(self) -> None:
        backup_path = self.temp_dir / "dns_backup_Wi-Fi.json"
        rec = BackupRecord(
            version=1,
            backup_id="test-crash",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", True, []),
            ipv6_config=DNSFamilyConfig("ipv6", True, []),
        )
        rec.checksum = rec.calculate_checksum()
        with open(backup_path, "w", encoding="utf-8") as f:
            json.dump(rec.to_dict(), f)

        state_file = self.temp_dir / "dns_state.json"
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump({
                "active": True,
                "adapter_name": "Wi-Fi",
                "resolver_ip": "127.0.0.1",
                "backup_file": str(backup_path),
            }, f)

        dirty_backup = self.manager.detect_dirty_shutdown()
        self.assertIsNotNone(dirty_backup)
        self.assertEqual(dirty_backup.adapter_name, "Wi-Fi")

        rest = self.manager.restore_protection()
        self.assertTrue(rest.success)
        self.assertFalse(state_file.exists())


    def test_watchdog_detects_failure_and_triggers_fail_safe_restoration(self) -> None:
        act = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertTrue(act.success)

        failure_messages: List[str] = []
        watchdog = DNSWatchdog(
            dns_manager=self.manager,
            resolver_ip="127.0.0.1",
            resolver_port=53,
            check_interval_s=0.05,
            max_consecutive_failures=2,
            on_failure_callback=lambda msg: failure_messages.append(msg),
        )

        watchdog.start()
        import time
        time.sleep(0.1)
        self.assertTrue(watchdog.is_healthy)

        self.probe_healthy = False
        time.sleep(0.2)

        watchdog.stop()
        self.assertGreaterEqual(watchdog.consecutive_failures, 2)
        self.assertGreaterEqual(len(failure_messages), 1)

        self.assertFalse(self.manager.state_file.exists())
