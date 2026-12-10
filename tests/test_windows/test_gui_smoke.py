import os
import sys
import unittest
from unittest.mock import MagicMock, patch
from PySide6 import QtWidgets, QtCore

from windows.gui import DNSDesktopApp
from windows.dns_manager import WindowsDNSManager
from detection.dga import DGADetector, ModelRegistry
from tests.test_windows.test_dns_manager import MockCommandExecutor


class TestGUISmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        cls.app = QtWidgets.QApplication.instance()
        if cls.app is None:
            cls.app = QtWidgets.QApplication(sys.argv)

    def test_ml_model_loading_and_inference(self):
        registry = ModelRegistry()
        detector = DGADetector(registry=registry, load_artifact=True, timeout_ms=500.0)
        self.assertEqual(detector.model_name, "dga_baseline_rf")
        self.assertEqual(detector.model_version, "1.0.0")

        res_benign = detector.predict("google.com")
        self.assertEqual(res_benign.model_name, "dga_baseline_rf")
        self.assertEqual(res_benign.status.value, "success")
        self.assertFalse(res_benign.is_threat)
        self.assertGreaterEqual(res_benign.score, 0.0)
        self.assertLessEqual(res_benign.score, 1.0)
        self.assertGreaterEqual(res_benign.latency_ms, 0.0)

        res_dga = detector.predict("xkpqwzrt9876543210abcedfg.biz")
        self.assertEqual(res_dga.status.value, "success")
        self.assertGreaterEqual(res_dga.score, 0.0)
        self.assertLessEqual(res_dga.score, 1.0)

    def test_network_adapter_discovery_read_only(self):
        manager = WindowsDNSManager()
        adapters = manager.discover_adapters()
        self.assertIsInstance(adapters, list)
        for a in adapters:
            self.assertTrue(hasattr(a, "name"))
            self.assertTrue(hasattr(a, "interface_index"))
            self.assertTrue(hasattr(a, "is_connected"))
            self.assertTrue(hasattr(a, "adapter_type"))

    def test_gui_startup_shutdown_and_status_display(self):
        executor = MockCommandExecutor(is_admin=True)
        manager = WindowsDNSManager(executor=executor)
        window = DNSDesktopApp(dns_manager=manager)

        try:
            self.assertEqual("DNS Filtering Service", window.windowTitle())

            self.assertIn("Inactive", window.status_pill.text())
            self.assertIn("Start DNS Protection", window.btn_toggle.text())
            self.assertIn("Original", window.lbl_ipv4_status.text())
            self.assertIn("Original", window.lbl_ipv6_status.text())

            self.assertGreaterEqual(window.adapter_combo.count(), 1)

            self.assertIsNotNone(window.tray_icon)
            self.assertEqual(window.tray_icon.toolTip(), "DNS Filtering Service")
            menu = window.tray_icon.contextMenu()
            self.assertIsNotNone(menu)
            actions = [act.text() for act in menu.actions() if act.text()]
            self.assertIn("Open Control Window", actions)
            self.assertIn("Open Web Dashboard", actions)
            self.assertIn("Start Protection", actions)
            self.assertIn("Restore Original DNS", actions)
            self.assertIn("Exit Application", actions)

            with patch("webbrowser.open") as mock_open:
                window._open_dashboard()
                mock_open.assert_called_once()
                self.assertIn("http://127.0.0.1:", mock_open.call_args[0][0])

            window.close()
            self.assertFalse(window.isVisible())
        finally:
            window.poll_timer.stop()
