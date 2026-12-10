from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import List

from windows.dns_manager import WindowsDNSManager
from windows.models import AdapterInfo, AdapterType, BackupRecord, DNSFamilyConfig
from windows.startup_recovery import execute_startup_recovery
from windows.watchdog import DNSWatchdog
from windows.watchdog_process import run_watchdog_process
from tests.test_windows.test_dns_manager import MockCommandExecutor


class TestPhase4Subsystems(unittest.TestCase):

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="phase4_test_"))
        self.executor = MockCommandExecutor(is_admin=True)
        self.manager = WindowsDNSManager(
            executor=self.executor,
            config_dir=self.temp_dir,
            probe_resolver=lambda h, p: True,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)


    def test_startup_recovery_clean_state(self) -> None:
        rc = execute_startup_recovery(config_dir=self.temp_dir, probe_resolver=False)
        self.assertEqual(rc, 0)

    def test_startup_recovery_restores_interrupted_session(self) -> None:
        backup_path = self.temp_dir / "dns_backup_Wi-Fi.json"
        rec = BackupRecord(
            version=1,
            backup_id="rec-1",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", False, ["1.1.1.1"]),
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

        rc = execute_startup_recovery(
            config_dir=self.temp_dir,
            force=True,
            probe_resolver=False,
            executor=self.executor,
        )
        self.assertEqual(rc, 1)

        self.assertFalse(state_file.exists())

    def test_startup_recovery_enforces_admin_privilege(self) -> None:
        backup_path = self.temp_dir / "dns_backup_Wi-Fi.json"
        rec = BackupRecord(
            version=1,
            backup_id="rec-nonadmin",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", False, ["1.1.1.1"]),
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

        non_admin_exec = MockCommandExecutor(is_admin=False)
        rc = execute_startup_recovery(
            config_dir=self.temp_dir,
            force=True,
            probe_resolver=False,
            executor=non_admin_exec,
        )
        self.assertEqual(rc, 2)
        self.assertTrue(state_file.exists())

    def test_startup_recovery_rejects_corrupted_backup(self) -> None:
        backup_path = self.temp_dir / "dns_backup_Wi-Fi.json"
        rec = BackupRecord(
            version=1,
            backup_id="rec-bad",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", False, ["1.1.1.1"]),
            ipv6_config=DNSFamilyConfig("ipv6", True, []),
            checksum="bad_hash_value",
        )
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

        rc = execute_startup_recovery(config_dir=self.temp_dir, force=True, probe_resolver=False)
        self.assertEqual(rc, 0)
        self.assertTrue(state_file.exists())


    def test_independent_watchdog_termination_and_recovery(self) -> None:
        act = self.manager.activate_protection("Wi-Fi", confirm=True)
        self.assertTrue(act.success)
        self.assertTrue(self.manager.state_file.exists())

        consecutive_failures = 0

        def failing_probe(h, p):
            nonlocal consecutive_failures
            consecutive_failures += 1
            return False

        failing_manager = WindowsDNSManager(
            executor=self.executor,
            config_dir=self.temp_dir,
            probe_resolver=failing_probe,
        )

        watchdog = DNSWatchdog(
            dns_manager=failing_manager,
            resolver_ip="127.0.0.1",
            resolver_port=53,
            check_interval_s=0.05,
            max_consecutive_failures=2,
        )

        watchdog.start()
        import time
        time.sleep(0.2)
        watchdog.stop()

        self.assertFalse(self.manager.state_file.exists())


    def test_gui_initialization_and_adapter_binding(self) -> None:
        import os
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance()
        if app is None:
            app = QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        self.assertEqual("DNS Filtering Service", window.windowTitle())
        self.assertGreaterEqual(window.adapter_combo.count(), 1)
        self.assertIn("Start DNS Protection", window.btn_toggle.text())
        window.poll_timer.stop()
        window.close()

    def test_desktop_palette_consistency_with_presentation_ii_slide_06(self) -> None:
        import os
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance()
        if app is None:
            app = QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        ss = window.styleSheet()

        self.assertIn("#F8F6F0", ss)
        self.assertIn("#1E2A3A", ss)
        self.assertIn("#2D3E53", ss)
        self.assertIn("#0FA3A3", ss)
        self.assertIn("#F0523D", ss)
        self.assertIn("#3D7BEA", ss)

        window.poll_timer.stop()
        window.close()


    def test_task_scheduler_boot_registration_with_spaces_and_privileges(self) -> None:
        from windows.task_scheduler import build_schtasks_create_command, TASK_NAME

        exe_path_with_spaces = r"C:\Program Files\DNS Filtering Service\dns_filter_recovery.exe"
        cmd = build_schtasks_create_command(exe_path_with_spaces)

        self.assertEqual(cmd[0], "schtasks.exe")
        self.assertEqual(cmd[1], "/Create")
        self.assertEqual(cmd[2], "/TN")
        self.assertEqual(cmd[3], TASK_NAME)
        self.assertEqual(cmd[4], "/TR")
        self.assertEqual(cmd[5], f'"{exe_path_with_spaces}" --no-probe')
        self.assertEqual(cmd[6], "/SC")
        self.assertEqual(cmd[7], "ONSTART")
        self.assertEqual(cmd[8], "/RU")
        self.assertEqual(cmd[9], r"NT AUTHORITY\SYSTEM")
        self.assertEqual(cmd[10], "/RL")
        self.assertEqual(cmd[11], "HIGHEST")
        self.assertIn("/F", cmd)

        cmd_force = build_schtasks_create_command(exe_path_with_spaces, arguments="--force")
        self.assertEqual(cmd_force[5], f'"{exe_path_with_spaces}" --force')

    def test_task_scheduler_delete_command(self) -> None:
        from windows.task_scheduler import build_schtasks_delete_command, TASK_NAME

        cmd = build_schtasks_delete_command()
        self.assertEqual(cmd, ["schtasks.exe", "/Delete", "/TN", TASK_NAME, "/F"])

    def test_task_scheduler_xml_generation(self) -> None:
        from windows.task_scheduler import generate_task_xml

        xml = generate_task_xml(r"C:\Program Files\DNS Filtering Service\dns_filter_recovery.exe")
        self.assertIn("<BootTrigger>", xml)
        self.assertIn("<UserId>S-1-5-18</UserId>", xml)
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", xml)
        self.assertIn("<ExecutionTimeLimit>PT2M</ExecutionTimeLimit>", xml)
        self.assertIn("<Arguments>--no-probe</Arguments>", xml)


    def test_uninstaller_abort_logic_and_exit_code_interpretation(self) -> None:
        def simulate_initialize_uninstall(exec_success: bool, exit_code: int, exe_exists: bool = True) -> bool:
            if not exe_exists:
                return False
            if not exec_success:
                return False
            if exit_code in (0, 1):
                return True
            return False

        self.assertFalse(simulate_initialize_uninstall(exec_success=True, exit_code=0, exe_exists=False))

        self.assertFalse(simulate_initialize_uninstall(exec_success=False, exit_code=0))

        self.assertTrue(simulate_initialize_uninstall(exec_success=True, exit_code=0))

        self.assertTrue(simulate_initialize_uninstall(exec_success=True, exit_code=1))

        self.assertFalse(simulate_initialize_uninstall(exec_success=True, exit_code=2))

        self.assertFalse(simulate_initialize_uninstall(exec_success=True, exit_code=3))
        self.assertFalse(simulate_initialize_uninstall(exec_success=True, exit_code=255))
        self.assertFalse(simulate_initialize_uninstall(exec_success=True, exit_code=-1))

    def test_boot_with_protection_inactive_exits_cleanly(self) -> None:
        rc = execute_startup_recovery(config_dir=self.temp_dir, force=False, probe_resolver=False)
        self.assertEqual(rc, 0)
        set_calls = [c for c in self.executor.executed_commands if "netsh" in c and "set" in c]
        self.assertEqual(len(set_calls), 0)

    def test_interrupted_boot_restores_dns_without_starting_service(self) -> None:
        backup_path = self.temp_dir / "dns_backup_Wi-Fi.json"
        rec = BackupRecord(
            version=1,
            backup_id="rec-interrupted",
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

        rc = execute_startup_recovery(
            config_dir=self.temp_dir,
            force=False,
            probe_resolver=False,
            executor=self.executor,
        )
        self.assertEqual(rc, 1)
        self.assertFalse(state_file.exists())
        set_calls = [c for c in self.executor.executed_commands if "netsh" in c and "source=dhcp" in c]
        self.assertGreaterEqual(len(set_calls), 1)

    def test_manual_start_and_stop_protection_lifecycle(self) -> None:
        from unittest.mock import MagicMock, patch
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance()
        if app is None:
            app = QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            self.assertIn("Inactive", window.status_pill.text())
            self.assertIn("Start DNS Protection", window.btn_toggle.text())

            from PySide6.QtWidgets import QMessageBox
            with patch.object(window, "_start_background_processes", return_value=True) as mock_start, \
                 patch.object(window, "_stop_background_processes") as mock_stop, \
                 patch.object(self.manager, "activate_protection") as mock_act, \
                 patch.object(self.manager, "restore_protection") as mock_res, \
                 patch("PySide6.QtWidgets.QMessageBox.question", return_value=QMessageBox.Yes), \
                 patch("PySide6.QtWidgets.QMessageBox.information"):

                mock_act.return_value = MagicMock(success=True, backup_file="backup.json")
                mock_res.return_value = MagicMock(success=True, adapter_name="Wi-Fi")

                window._toggle_protection()
                mock_start.assert_called_once()
                mock_act.assert_called_once()
                self.assertIn("Active", window.status_pill.text())
                self.assertIn("Stop DNS Protection", window.btn_toggle.text())

                window._toggle_protection()
                mock_res.assert_called_once()
                mock_stop.assert_called_once()
                self.assertIn("Inactive", window.status_pill.text())
                self.assertIn("Start DNS Protection", window.btn_toggle.text())
        finally:
            window.poll_timer.stop()
            window.close()

    def test_stop_protection_failure_keeps_processes_running_and_preserves_state(self) -> None:
        from unittest.mock import MagicMock, patch
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp
        from windows.models import RestorationResult

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            window._set_protection_ui_state(True, "Wi-Fi")
            self.assertIn("Active", window.status_pill.text())

            failed_res = RestorationResult(
                success=False,
                adapter_name="Wi-Fi",
                error_message="netsh: Access is denied",
            )

            with patch.object(self.manager, "restore_protection", return_value=failed_res) as mock_restore, \
                 patch.object(window, "_stop_background_processes") as mock_stop_bg, \
                 patch("PySide6.QtWidgets.QMessageBox.critical") as mock_crit:

                window._toggle_protection()

                mock_restore.assert_called_once()
                mock_stop_bg.assert_not_called()
                self.assertIn("Active", window.status_pill.text())
                self.assertIn("Stop DNS Protection", window.btn_toggle.text())
                mock_crit.assert_called_once()
                self.assertIn("Restoration Failed", mock_crit.call_args[0][1])
        finally:
            window.poll_timer.stop()
            window.close()

    def test_watchdog_does_not_trigger_recovery_before_protection_is_active(self) -> None:
        import time

        recovery_triggered = False

        def on_fail(msg: str) -> None:
            nonlocal recovery_triggered
            recovery_triggered = True

        failing_manager = WindowsDNSManager(
            executor=self.executor,
            config_dir=self.temp_dir,
            probe_resolver=lambda h, p: False,
        )

        self.assertFalse(failing_manager.state_file.exists())

        watchdog = DNSWatchdog(
            dns_manager=failing_manager,
            resolver_ip="127.0.0.1",
            resolver_port=53,
            check_interval_s=0.1,
            max_consecutive_failures=2,
            on_failure_callback=on_fail,
        )

        watchdog.start()
        try:
            time.sleep(0.35)
            self.assertEqual(watchdog.consecutive_failures, 0)
            self.assertFalse(recovery_triggered)
        finally:
            watchdog.stop()

    def test_missing_backup_rejection_and_file_preservation(self) -> None:
        state_file = self.temp_dir / "dns_state.json"
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump({
                "active": True,
                "adapter_name": "NonExistentAdapter",
                "resolver_ip": "127.0.0.1",
                "backup_file": str(self.temp_dir / "dns_backup_NonExistentAdapter.json"),
            }, f)

        dirty = self.manager.detect_dirty_shutdown()
        self.assertIsNone(dirty)
        self.executor.executed_commands.clear()
        res = self.manager.restore_protection("NonExistentAdapter")
        self.assertFalse(res.success)
        self.assertIn("No backup record found", res.error_message)
        set_calls = [c for c in self.executor.executed_commands if "netsh" in c and "set" in c]
        self.assertEqual(len(set_calls), 0)

    def test_non_admin_protection_activation_rejection(self) -> None:
        non_admin_executor = MockCommandExecutor(is_admin=False)
        manager = WindowsDNSManager(
            executor=non_admin_executor,
            config_dir=self.temp_dir,
            probe_resolver=lambda h, p: True,
        )
        res = manager.activate_protection("Wi-Fi", confirm=True)
        self.assertFalse(res.success)
        self.assertIn("Administrator privileges required", res.error_message)
        self.assertFalse(manager.state_file.exists())
        self.assertEqual(len(non_admin_executor.executed_commands), 0)

    def test_port_53_conflict_aborts_service_startup(self) -> None:
        from unittest.mock import MagicMock, patch
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            with patch.object(self.manager, "probe_resolver_healthy", return_value=False), \
                 patch.object(self.manager, "check_port_53_availability", return_value=(False, "Port 53 occupied by Acrylic")):
                result = window._start_background_processes("Wi-Fi")
                self.assertFalse(result)
                self.assertIsNone(window.service_proc)
        finally:
            window.poll_timer.stop()
            window.close()

    def test_gui_restart_reconnects_without_duplicate_processes(self) -> None:
        from unittest.mock import patch
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        backup_path = self.temp_dir / "dns_backup_Wi-Fi.json"
        rec = BackupRecord(
            version=1,
            backup_id="rec-active",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", True, []),
            ipv6_config=DNSFamilyConfig("ipv6", True, []),
        )
        rec.checksum = rec.calculate_checksum()
        with open(backup_path, "w", encoding="utf-8") as f:
            json.dump(rec.to_dict(), f)

        self.manager._save_state("Wi-Fi", "127.0.0.1", str(backup_path), service_pid=9999, watchdog_pid=9998)

        with patch.object(DNSDesktopApp, "_start_background_processes") as mock_start:
            window = DNSDesktopApp(dns_manager=self.manager)
            try:
                self.assertIn("Active", window.status_pill.text())
                self.assertIn("Stop DNS Protection", window.btn_toggle.text())
                mock_start.assert_not_called()
            finally:
                window.poll_timer.stop()
                window.close()

    def test_gui_close_event_minimizes_to_tray_preserving_protection(self) -> None:
        from unittest.mock import MagicMock, patch
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp
        from PySide6.QtGui import QCloseEvent

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            window.tray_icon.setVisible(True)
            close_evt = QCloseEvent()
            window.closeEvent(close_evt)
            self.assertFalse(close_evt.isAccepted())
        finally:
            window.poll_timer.stop()
            window.close()

    def test_activation_requires_explicit_confirmation(self) -> None:
        self.executor.executed_commands.clear()
        res = self.manager.activate_protection("Wi-Fi", confirm=False)
        self.assertFalse(res.success)
        self.assertIn("Explicit user confirmation required", res.error_message)
        self.assertFalse(self.manager.state_file.exists())
        set_dns_cmds = [c for c in self.executor.executed_commands if "netsh" in c and "set" in c and "dns" in c]
        self.assertEqual(len(set_dns_cmds), 0)

    def test_gui_cancelled_consent_aborts_without_processes_or_changes(self) -> None:
        from unittest.mock import patch
        from PySide6.QtWidgets import QApplication, QMessageBox
        from windows.gui import DNSDesktopApp

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            window.cb_adapters.clear()
            window.cb_adapters.addItem("Wi-Fi (Connected)", "Wi-Fi")

            with patch.object(QMessageBox, "question", return_value=QMessageBox.No) as mock_msg, \
                 patch.object(window, "_start_background_processes") as mock_start, \
                 patch.object(self.manager, "activate_protection") as mock_activate:

                window._toggle_protection()

                mock_msg.assert_called_once()
                mock_start.assert_not_called()
                mock_activate.assert_not_called()
                self.assertIn("Inactive", window.status_pill.text())
        finally:
            window.poll_timer.stop()
            window.close()

    def test_gui_accepted_consent_initiates_activation_with_confirm_true(self) -> None:
        from unittest.mock import patch, MagicMock
        from PySide6.QtWidgets import QApplication, QMessageBox
        from windows.gui import DNSDesktopApp
        from windows.models import ActivationResult

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            window.cb_adapters.clear()
            window.cb_adapters.addItem("Wi-Fi (Connected)", "Wi-Fi")

            mock_res = ActivationResult(
                success=True,
                adapter_name="Wi-Fi",
                resolver_ip="127.0.0.1",
                ipv4_activated=True,
                ipv6_coverage="covered",
                probe_passed=True,
                backup_file=str(self.temp_dir / "dns_backup_Wi-Fi.json"),
            )

            with patch.object(QMessageBox, "question", return_value=QMessageBox.Yes), \
                 patch.object(self.executor, "is_admin", return_value=True), \
                 patch.object(window, "_start_background_processes", return_value=True) as mock_start, \
                 patch.object(self.manager, "activate_protection", return_value=mock_res) as mock_activate:

                window._toggle_protection()

                mock_start.assert_called_once_with("Wi-Fi")
                mock_activate.assert_called_once()
                _, kwargs = mock_activate.call_args
                self.assertTrue(kwargs.get("confirm"))
                self.assertEqual(kwargs.get("adapter_name"), "Wi-Fi")
                self.assertIn("Active", window.status_pill.text())
        finally:
            window.poll_timer.stop()
            window.close()

    def test_recovery_task_registration_failure_aborts_activation(self) -> None:
        from unittest.mock import patch

        mock_adapter = AdapterInfo(
            name="Wi-Fi",
            interface_index=12,
            guid="{TEST-GUID}",
            description="Intel Wi-Fi 6",
            adapter_type=AdapterType.WIFI,
            is_connected=True,
            is_virtual=False,
            ipv4_config=DNSFamilyConfig("ipv4", False, ["1.1.1.1"]),
            ipv6_config=DNSFamilyConfig("ipv6", True, []),
        )

        with patch.object(self.manager, "discover_adapters", return_value=[mock_adapter]), \
             patch.object(self.manager, "probe_resolver_healthy", return_value=True), \
             patch.object(self.manager, "_find_recovery_binary", return_value="dns_filter_startup_recovery.exe"), \
             patch.object(self.manager, "_ensure_recovery_task", return_value=(False, "Access Denied by Group Policy")):

            self.executor.executed_commands.clear()
            res = self.manager.activate_protection("Wi-Fi", confirm=True)

            self.assertFalse(res.success)
            self.assertIn("Failed to register boot recovery safeguard task", res.error_message)
            self.assertFalse(self.manager.state_file.exists())
            set_loopback = [c for c in self.executor.executed_commands if "127.0.0.1" in c]
            self.assertEqual(len(set_loopback), 0)

    def test_static_dns_restoration_fidelity_no_dhcp_fallback(self) -> None:
        rec = BackupRecord(
            version=1,
            backup_id="rec-static-fidelity",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", False, ["1.1.1.1", "8.8.4.4"]),
            ipv6_config=DNSFamilyConfig("ipv6", True, []),
        )

        self.executor.executed_commands.clear()
        res = self.manager._apply_restoration(rec)

        self.assertTrue(res.success)
        self.assertTrue(res.ipv4_restored)
        self.assertEqual(res.restored_servers["ipv4"], ["1.1.1.1", "8.8.4.4"])

        cmds = self.executor.executed_commands
        self.assertTrue(any("static" in c and "1.1.1.1" in c for c in cmds))
        self.assertTrue(any("add" in c and "8.8.4.4" in c for c in cmds))
        ipv4_dhcp_cmds = [c for c in cmds if "interface ip set dns" in " ".join(c) and "source=dhcp" in " ".join(c)]
        self.assertEqual(len(ipv4_dhcp_cmds), 0)

    def test_dhcp_dns_restoration_fidelity(self) -> None:
        rec = BackupRecord(
            version=1,
            backup_id="rec-dhcp-fidelity",
            created_at="2026-10-31T01:00:00Z",
            adapter_name="Wi-Fi",
            interface_index=12,
            ipv4_config=DNSFamilyConfig("ipv4", True, []),
            ipv6_config=DNSFamilyConfig("ipv6", True, []),
        )

        self.executor.executed_commands.clear()
        res = self.manager._apply_restoration(rec)

        self.assertTrue(res.success)
        self.assertTrue(res.ipv4_restored)

        cmds = self.executor.executed_commands
        self.assertTrue(any("interface ip set dns" in " ".join(c) and "source=dhcp" in " ".join(c) for c in cmds))
        static_cmds = [c for c in cmds if "static" in c]
        self.assertEqual(len(static_cmds), 0)

    def test_stop_protection_preserves_processes_if_restoration_fails(self) -> None:
        from unittest.mock import patch
        from PySide6.QtWidgets import QApplication
        from windows.gui import DNSDesktopApp
        from windows.models import RestorationResult

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        app = QApplication.instance() or QApplication([])

        window = DNSDesktopApp(dns_manager=self.manager)
        try:
            window.cb_adapters.clear()
            window.cb_adapters.addItem("Wi-Fi (Connected)", "Wi-Fi")
            window._set_protection_ui_state(True, "Wi-Fi")

            failed_restoration = RestorationResult(
                success=False,
                adapter_name="Wi-Fi",
                error_message="Access denied modifying network interface",
            )

            with patch.object(self.manager, "restore_protection", return_value=failed_restoration), \
                 patch.object(window, "_stop_background_processes") as mock_stop_procs, \
                 patch("PySide6.QtWidgets.QMessageBox.critical") as mock_crit:

                window._toggle_protection()

                mock_crit.assert_called_once()
                mock_stop_procs.assert_not_called()
                self.assertIn("Active", window.status_pill.text())
        finally:
            window.poll_timer.stop()
            window.close()


if __name__ == "__main__":
    unittest.main()
