from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional

from PySide6 import QtCore, QtGui, QtWidgets
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from storage.db import DatabaseManager, get_db
from windows.dns_manager import WindowsDNSManager
from windows.models import AdapterInfo, AdapterType
from windows.screens.indicator_store import IndicatorStoreScreen
from windows.screens.overview import OverviewScreen
from windows.screens.passive_analysis import PassiveAnalysisScreen
from windows.screens.query_log import QueryLogScreen
from windows.screens.source_attribution import SourceAttributionScreen
from windows.screens.threat_feeds import ThreatFeedsScreen
from windows.styles import (
    APPLICATION_STYLESHEET,
    COLOR_BORDER,
    COLOR_CARD_BG,
    COLOR_SUCCESS_GREEN,
    COLOR_TEAL_PRIMARY,
    COLOR_TEXT_DIM,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    COLOR_TOPBAR_BG,
    COLOR_WARNING_AMBER,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)

logger = logging.getLogger("windows.gui")


def get_asset_path(filename: str) -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base_dir = Path(sys._MEIPASS)
    else:
        base_dir = Path(__file__).resolve().parent.parent
    return str(base_dir / "assets" / filename)


def create_status_icon(color_hex: str) -> QIcon:
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setBrush(QColor(color_hex))
    painter.setPen(Qt.NoPen)
    painter.drawEllipse(2, 2, 20, 20)
    painter.end()
    return QIcon(pixmap)


def _find_default_db_path() -> Optional[str]:
    if "DNS_DB_PATH" in os.environ and os.path.exists(os.environ["DNS_DB_PATH"]):
        return os.environ["DNS_DB_PATH"]
    app_dir = Path(sys.executable).parent
    candidates = [
        app_dir / "dns_filtering.db",
        app_dir / "_internal" / "dns_filtering.db",
        Path.cwd() / "dist_py312" / "DNSFilteringService" / "_internal" / "dns_filtering.db",
        Path.cwd() / "dist_py312" / "DNSFilteringService" / "dns_filtering.db",
        Path.cwd() / "dns_filtering.db",
    ]
    for c in candidates:
        if c.is_file():
            return str(c.resolve())
    return None


class DNSDesktopApp(QMainWindow):

    status_updated = Signal(str, str)

    def __init__(
        self,
        dns_manager: Optional[WindowsDNSManager] = None,
        db: Optional[DatabaseManager] = None,
        dashboard_url: str = "",
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.dns_manager = dns_manager if dns_manager is not None else WindowsDNSManager()
        try:
            if db is not None:
                self.db = db
            else:
                db_cand = _find_default_db_path()
                self.db = get_db(db_cand) if db_cand else get_db()
        except Exception as exc:
            logger.warning(f"Failed to initialize database: {exc}")
            self.db = None

        self.service_proc: Optional[subprocess.Popen] = None
        self.watchdog_proc: Optional[subprocess.Popen] = None
        self._last_launch_error: str = ""
        self.dashboard_url = dashboard_url or "http://127.0.0.1:8080"

        self.setWindowTitle("DNS Filtering Service")
        icon_path = get_asset_path("app_icon.ico")
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))
        self.setMinimumSize(1100, 700)
        self.resize(1440, 900)

        self.setStyleSheet(APPLICATION_STYLESHEET)

        central_widget = QWidget(self)
        central_widget.setObjectName("central_widget")
        self.setCentralWidget(central_widget)

        main_vbox = QVBoxLayout(central_widget)
        main_vbox.setContentsMargins(0, 0, 0, 0)
        main_vbox.setSpacing(0)

        self.topbar = self._create_topbar()
        main_vbox.addWidget(self.topbar)

        self.stack = QStackedWidget()

        self.screen_overview = OverviewScreen(db=self.db)
        self.screen_query_log = QueryLogScreen(db=self.db)
        self.screen_source_attr = SourceAttributionScreen(db=self.db)
        self.screen_indicators = IndicatorStoreScreen(db=self.db)
        self.screen_feeds = ThreatFeedsScreen(db=self.db)
        self.screen_passive = PassiveAnalysisScreen(db=self.db)

        self.stack.addWidget(self.screen_overview)
        self.stack.addWidget(self.screen_query_log)
        self.stack.addWidget(self.screen_source_attr)
        self.stack.addWidget(self.screen_indicators)
        self.stack.addWidget(self.screen_feeds)
        self.stack.addWidget(self.screen_passive)

        self.screen_overview.navigate_to_query_log.connect(lambda: self.switch_screen(1))
        self.screen_overview.navigate_to_source_ip.connect(self._drill_down_source_ip)
        self.screen_query_log.navigate_to_source_ip.connect(self._drill_down_source_ip)
        self.screen_source_attr.navigate_back.connect(lambda: self.switch_screen(1))

        main_vbox.addWidget(self.stack, stretch=1)

        self.lbl_wireframe_tag = QLabel(self)
        self.lbl_wireframe_tag.setVisible(False)

        self.lbl_resolver = QLabel(self)
        self.lbl_resolver.setVisible(False)
        self.lbl_active_adapter = QLabel(self)
        self.lbl_active_adapter.setVisible(False)
        self.lbl_ipv4_status = QLabel("IPv4 DNS: Restored to Original", self)
        self.lbl_ipv4_status.setVisible(False)
        self.lbl_ipv6_status = QLabel("IPv6 DNS: Restored to Original", self)
        self.lbl_ipv6_status.setVisible(False)

        self._init_tray_icon()

        self.poll_timer = QTimer(self)
        self.poll_timer.timeout.connect(self._poll_status)
        self.poll_timer.start(1000)

        self._populate_adapters()
        self._check_existing_protection_state()

    def _create_topbar(self) -> QFrame:
        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar.setStyleSheet(f"""
            QFrame#topbar {{
                background-color: {COLOR_TOPBAR_BG};
                border-bottom: 1px solid {COLOR_BORDER};
            }}
        """)
        topbar_layout = QHBoxLayout(topbar)
        topbar_layout.setContentsMargins(24, 0, 24, 0)
        topbar_layout.setSpacing(18)

        logo_box = QHBoxLayout()
        logo_box.setSpacing(10)

        lbl_logo = QLabel()
        logo_img_path = get_asset_path("app_logo.png")
        if os.path.exists(logo_img_path):
            pix = QPixmap(logo_img_path).scaled(24, 24, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            lbl_logo.setPixmap(pix)
        else:
            lbl_logo.setText("●")
            lbl_logo.setAlignment(Qt.AlignCenter)
            lbl_logo.setStyleSheet(f"color: {COLOR_TEAL_PRIMARY}; font-size: 16px;")

        lbl_brand_name = QLabel("DNS Filtering Service")
        lbl_brand_name.setStyleSheet(f"font-size: 15px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")

        logo_box.addWidget(lbl_logo)
        logo_box.addWidget(lbl_brand_name)
        topbar_layout.addLayout(logo_box)

        topbar_layout.addSpacing(16)

        self.tab_group = QButtonGroup(self)
        self.tab_group.setExclusive(True)

        self.btn_nav_overview = QPushButton("Overview")
        self.btn_nav_overview.setCheckable(True)
        self.btn_nav_overview.setChecked(True)
        self.btn_nav_overview.setProperty("class", "nav_tab")

        self.btn_nav_queries = QPushButton("Query Log")
        self.btn_nav_queries.setCheckable(True)
        self.btn_nav_queries.setProperty("class", "nav_tab")

        self.btn_nav_indicators = QPushButton("Indicators")
        self.btn_nav_indicators.setCheckable(True)
        self.btn_nav_indicators.setProperty("class", "nav_tab")

        self.btn_nav_feeds = QPushButton("Feeds")
        self.btn_nav_feeds.setCheckable(True)
        self.btn_nav_feeds.setProperty("class", "nav_tab")

        self.btn_nav_passive = QPushButton("Passive Analysis")
        self.btn_nav_passive.setCheckable(True)
        self.btn_nav_passive.setProperty("class", "nav_tab")

        self.tab_group.addButton(self.btn_nav_overview, 0)
        self.tab_group.addButton(self.btn_nav_queries, 1)
        self.tab_group.addButton(self.btn_nav_indicators, 3)
        self.tab_group.addButton(self.btn_nav_feeds, 4)
        self.tab_group.addButton(self.btn_nav_passive, 5)

        self.tab_group.idClicked.connect(self.switch_screen)

        topbar_layout.addWidget(self.btn_nav_overview)
        topbar_layout.addWidget(self.btn_nav_queries)
        topbar_layout.addWidget(self.btn_nav_indicators)
        topbar_layout.addWidget(self.btn_nav_feeds)
        topbar_layout.addWidget(self.btn_nav_passive)

        topbar_layout.addStretch()

        prot_box = QHBoxLayout()
        prot_box.setSpacing(10)

        self.cb_adapters = QComboBox()
        self.cb_adapters.setFixedWidth(150)
        self.cb_adapters.setToolTip("Select active network adapter for DNS protection")
        self.adapter_combo = self.cb_adapters
        prot_box.addWidget(self.cb_adapters)

        self.status_pill = QLabel("○ Inactive")
        self.status_pill.setAlignment(Qt.AlignCenter)
        self.status_pill.setFixedHeight(26)
        self.status_pill.setStyleSheet(f"""
            background-color: #E2E8F0;
            color: {COLOR_TEXT_MUTED};
            border-radius: 4px;
            padding: 3px 8px;
            font-size: 11px;
            font-weight: 600;
        """)
        prot_box.addWidget(self.status_pill)

        self.btn_toggle = QPushButton("Start DNS Protection")
        self.btn_toggle.setProperty("class", "btn_primary")
        self.btn_toggle.clicked.connect(self._toggle_protection)
        prot_box.addWidget(self.btn_toggle)

        topbar_layout.addLayout(prot_box)

        return topbar

    def switch_screen(self, index: int) -> None:
        self.stack.setCurrentIndex(index)

        btn = self.tab_group.button(index)
        if btn:
            btn.setChecked(True)

        titles = {
            0: "Wireframe W-01 — Overview / landing page",
            1: "Wireframe W-02 — Query log with filters and export",
            2: "Wireframe W-03 — Source-IP attribution / drill-down",
            3: "Wireframe W-04 — Indicator store, provenance and allowlist",
            4: "Wireframe W-05 — Feed health and synchronisation audit",
            5: "Wireframe W-06 — Passive PCAP / Zeek analysis",
        }
        self.lbl_wireframe_tag.setText(titles.get(index, ""))

    def _drill_down_source_ip(self, ip: str) -> None:
        self.screen_source_attr.set_ip(ip)
        self.switch_screen(2)

    def _populate_adapters(self) -> None:
        if hasattr(self.dns_manager, "discover_adapters"):
            adapters = self.dns_manager.discover_adapters()
        elif hasattr(self.dns_manager, "get_network_adapters"):
            adapters = self.dns_manager.get_network_adapters()
        elif hasattr(self.dns_manager, "get_adapters"):
            adapters = self.dns_manager.get_adapters()
        else:
            adapters = []
        self.cb_adapters.clear()
        if not adapters:
            self.cb_adapters.addItem("No Adapters Found")
            self.cb_adapters.setEnabled(False)
            return

        default_idx = 0
        for i, a in enumerate(adapters):
            icon_str = "📶" if a.adapter_type == AdapterType.WIFI else ("🔌" if a.adapter_type == AdapterType.ETHERNET else "🔒")
            self.cb_adapters.addItem(f"{icon_str} {a.name}", a.name)
            if a.is_connected and default_idx == 0:
                default_idx = i

        self.cb_adapters.setCurrentIndex(default_idx)
        self.cb_adapters.setEnabled(True)

    def _check_existing_protection_state(self) -> None:
        state = self.dns_manager._read_state()
        if state and state.get("active"):
            if self.dns_manager.probe_resolver_healthy("127.0.0.1", 53, timeout=0.8):
                adapter_name = state.get("adapter_name", "Unknown")
                self._set_protection_ui_state(True, adapter_name)
                return
            else:
                logger.info("Interrupted session found with inactive resolver. Restoring network DNS...")
                self.dns_manager.restore_protection()
                self._set_protection_ui_state(False)
                return

        dirty = self.dns_manager.detect_dirty_shutdown()
        if dirty:
            logger.info("Dirty shutdown detected on startup. Restoring original DNS settings...")
            self.dns_manager.restore_protection()
            self._set_protection_ui_state(False)
        else:
            self._set_protection_ui_state(False)

    def _prompt_dirty_shutdown_recovery(self) -> None:
        res = QMessageBox.warning(
            self,
            "Interrupted Protection Detected",
            "An interrupted protection session was detected from a previous unclean shutdown or reboot.\n\n"
            "Would you like to restore your original network DNS settings now?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if res == QMessageBox.Yes:
            self.dns_manager.restore_protection()
            self._set_protection_ui_state(False)

    def _find_binary(self, name: str) -> Optional[str]:
        app_dir = Path(sys.executable).parent
        script_aliases = {
            "dns_filter_service": ["service.py"],
            "dns_filter_watchdog": ["windows/watchdog_process.py", "watchdog_process.py"],
            "dns_filter_recovery": ["windows/startup_recovery.py", "startup_recovery.py"],
            "dns_filter_startup_recovery": ["windows/startup_recovery.py", "startup_recovery.py"],
        }
        exe_aliases = {
            "dns_filter_recovery": ["dns_filter_recovery.exe", "dns_filter_startup_recovery.exe"],
            "dns_filter_startup_recovery": ["dns_filter_recovery.exe", "dns_filter_startup_recovery.exe"],
        }

        target_exes = exe_aliases.get(name, [f"{name}.exe"])
        candidates = []
        for exe_name in target_exes:
            candidates.extend([
                app_dir / exe_name,
                app_dir / "_internal" / exe_name,
                Path.cwd() / "dist_py312" / "DNSFilteringService" / exe_name,
                Path.cwd() / "dist" / "DNSFilteringService" / exe_name,
            ])

        for script_name in script_aliases.get(name, [f"{name}.py"]):
            candidates.extend([
                Path.cwd() / script_name,
                Path.cwd() / "windows" / Path(script_name).name,
            ])
        candidates.extend([
            Path.cwd() / "windows" / f"{name}.py",
            Path.cwd() / f"{name}.py",
        ])

        for candidate in candidates:
            if candidate.is_file():
                return str(candidate.resolve())
        return None

    def _start_background_processes(self, adapter_name: str) -> bool:
        self._last_launch_error = ""
        flags = 0
        if sys.platform == "win32":
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        app_dir = Path(sys.executable).parent

        if not self.dns_manager.probe_resolver_healthy("127.0.0.1", 53):
            avail, conflict = self.dns_manager.check_port_53_availability("127.0.0.1")
            if not avail:
                if sys.platform == "win32":
                    logger.warning(f"Port 53 occupied ({conflict}). Terminating lingering dns_filter_service processes...")
                    subprocess.run(["taskkill", "/F", "/IM", "dns_filter_service.exe"], capture_output=True, check=False)
                    time.sleep(0.5)
                    avail, conflict = self.dns_manager.check_port_53_availability("127.0.0.1")

                if not avail:
                    self._last_launch_error = f"Port 53 is already occupied:\n{conflict}"
                    logger.error(f"Cannot start DNS service: {conflict}")
                    return False

            service_target = self._find_binary("dns_filter_service")
            if not service_target:
                self._last_launch_error = "Could not locate dns_filter_service executable or script."
                logger.error("Could not locate DNS service binary/script.")
                return False

            db_cand = _find_default_db_path()
            db_args = ["--db", db_cand] if db_cand else []

            service_args = [
                "--mode", "all",
                "--dns-host", "127.0.0.1",
                "--dns-port", "53",
                "--web-host", "127.0.0.1",
                "--web-port", "8080",
            ] + db_args

            if service_target.endswith(".py"):
                cmd = [sys.executable, service_target] + service_args
            else:
                cmd = [service_target] + service_args

            proc_cwd = str(app_dir) if (app_dir / "dns_filter_service.exe").is_file() else str(Path.cwd())

            try:
                self.service_proc = subprocess.Popen(cmd, cwd=proc_cwd, creationflags=flags)
                logger.info(f"Spawned DNS service process [PID: {self.service_proc.pid}] cmd={cmd}")
            except Exception as exc:
                self._last_launch_error = f"Failed to spawn DNS service process:\n{exc}"
                logger.error(f"Failed to spawn DNS service process: {exc}")
                return False

            start_t = time.time()
            alive = False
            while time.time() - start_t < 25.0:
                if self.dns_manager.probe_resolver_healthy("127.0.0.1", 53):
                    alive = True
                    break
                if self.service_proc and self.service_proc.poll() is not None:
                    code = self.service_proc.returncode
                    self._last_launch_error = f"The DNS filtering service terminated prematurely with exit code {code}."
                    logger.error(self._last_launch_error)
                    return False
                time.sleep(0.4)

            if not alive:
                if self.service_proc:
                    try:
                        self.service_proc.terminate()
                    except Exception:
                        pass
                self._last_launch_error = (
                    "Timed out waiting for DNS service to respond on 127.0.0.1:53 (25s).\n"
                    "Please verify that port 53 is free or check antivirus/firewall restrictions."
                )
                logger.error("Timed out waiting for DNS service on 127.0.0.1:53")
                return False

        watchdog_target = self._find_binary("dns_filter_watchdog")
        if watchdog_target:
            if watchdog_target.endswith(".py"):
                w_cmd = [sys.executable, watchdog_target, "--adapter", adapter_name]
            else:
                w_cmd = [watchdog_target, "--adapter", adapter_name]

            proc_cwd = str(app_dir) if (app_dir / "dns_filter_watchdog.exe").is_file() else str(Path.cwd())
            try:
                self.watchdog_proc = subprocess.Popen(w_cmd, cwd=proc_cwd, creationflags=flags)
                logger.info(f"Spawned independent watchdog [PID: {self.watchdog_proc.pid}] cmd={w_cmd}")
                time.sleep(0.3)
                if self.watchdog_proc.poll() is not None:
                    code = self.watchdog_proc.returncode
                    self._last_launch_error = f"Watchdog process terminated immediately with exit code {code}."
                    logger.error(self._last_launch_error)
                    return False
            except Exception as exc:
                self._last_launch_error = f"Could not spawn watchdog process:\n{exc}"
                logger.error(f"Could not spawn watchdog process: {exc}")
                return False
        else:
            self._last_launch_error = "Could not locate dns_filter_watchdog binary or script."
            logger.error("Could not locate independent watchdog binary/script.")
            return False

        return True

    def _stop_background_processes(self) -> None:
        if self.watchdog_proc and self.watchdog_proc.poll() is None:
            try:
                self.watchdog_proc.terminate()
                self.watchdog_proc.wait(timeout=2.0)
            except Exception:
                pass
            self.watchdog_proc = None

        if self.service_proc and self.service_proc.poll() is None:
            try:
                self.service_proc.terminate()
                self.service_proc.wait(timeout=2.0)
            except Exception:
                pass
            self.service_proc = None

        if sys.platform == "win32":
            try:
                subprocess.run(["taskkill", "/F", "/IM", "dns_filter_watchdog.exe"], capture_output=True, check=False)
                subprocess.run(["taskkill", "/F", "/IM", "dns_filter_service.exe"], capture_output=True, check=False)
            except Exception:
                pass

        state = self.dns_manager._read_state()
        if state:
            for pid_key in ("watchdog_pid", "service_pid"):
                pid = state.get(pid_key)
                if pid and isinstance(pid, int):
                    try:
                        if sys.platform == "win32":
                            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, check=False)
                        else:
                            os.kill(pid, 15)
                    except Exception:
                        pass

    def _poll_status(self) -> None:
        is_healthy = self.dns_manager.probe_resolver_healthy("127.0.0.1", 53)
        if is_healthy:
            self._probe_failures = 0
            self.lbl_resolver.setText("Local Resolver: 127.0.0.1:53 ● Healthy (Listening)")
            self.lbl_resolver.setStyleSheet(f"color: {COLOR_SUCCESS_GREEN}; font-size: 13px; font-weight: 600;")
        else:
            self._probe_failures = getattr(self, "_probe_failures", 0) + 1
            self.lbl_resolver.setText("Local Resolver: 127.0.0.1:53 ○ Not Responding")
            self.lbl_resolver.setStyleSheet(f"color: {COLOR_THREAT_RED}; font-size: 13px; font-weight: 600;")
            if "Active" in self.status_pill.text() and self._probe_failures >= 3:
                state = self.dns_manager._read_state()
                if not state or not state.get("active"):
                    self._set_protection_ui_state(False)

    def _set_protection_ui_state(self, is_active: bool, adapter_name: Optional[str] = None) -> None:
        if is_active:
            self.status_pill.setText("● Active (Protected)")
            self.status_pill.setFixedHeight(26)
            self.status_pill.setStyleSheet(f"""
                background-color: #DEF0E7;
                color: {COLOR_SUCCESS_GREEN};
                border-radius: 4px;
                padding: 3px 8px;
                font-size: 11px;
                font-weight: 600;
                border: 1px solid {COLOR_SUCCESS_GREEN};
            """)
            self.btn_toggle.setText("Stop DNS Protection")
            self.btn_toggle.setProperty("class", "btn_danger_outline")
            self.btn_toggle.setStyleSheet(f"background-color: #FFFFFF; color: {COLOR_THREAT_RED}; border: 1px solid {COLOR_THREAT_RED};")
            self.act_tray_toggle.setText("Stop DNS Protection")
            self.tray_icon.setIcon(create_status_icon(COLOR_SUCCESS_GREEN))
            self.lbl_active_adapter.setText(f"Active Adapter: {adapter_name or 'Unknown'}")
            self.lbl_ipv4_status.setText("IPv4 DNS: Configured to 127.0.0.1 (Filtered)")
            self.lbl_ipv4_status.setStyleSheet(f"color: {COLOR_SUCCESS_GREEN}; font-size: 13px; font-weight: 600;")
            self.lbl_ipv6_status.setText("IPv6 DNS: Configured to Safe Loopback (Filtered)")
            self.lbl_ipv6_status.setStyleSheet(f"color: {COLOR_SUCCESS_GREEN}; font-size: 13px; font-weight: 600;")
        else:
            self.status_pill.setText("○ Inactive")
            self.status_pill.setFixedHeight(26)
            self.status_pill.setStyleSheet(f"""
                background-color: #E2E8F0;
                color: {COLOR_TEXT_MUTED};
                border-radius: 4px;
                padding: 3px 8px;
                font-size: 11px;
                font-weight: 600;
            """)
            self.btn_toggle.setText("Start DNS Protection")
            self.btn_toggle.setProperty("class", "btn_primary")
            self.btn_toggle.setStyleSheet(f"background-color: {COLOR_TEAL_PRIMARY}; color: #FFFFFF;")
            self.act_tray_toggle.setText("Start Protection")
            self.tray_icon.setIcon(create_status_icon(COLOR_TEAL_PRIMARY))
            self.lbl_active_adapter.setText("Active Adapter: None")
            self.lbl_ipv4_status.setText("IPv4 DNS: Restored to Original")
            self.lbl_ipv4_status.setStyleSheet(f"color: {COLOR_TEXT_MUTED}; font-size: 13px;")
            self.lbl_ipv6_status.setText("IPv6 DNS: Restored to Original")
            self.lbl_ipv6_status.setStyleSheet(f"color: {COLOR_TEXT_MUTED}; font-size: 13px;")

    def _toggle_protection(self) -> None:
        is_currently_active = "Active" in self.status_pill.text()
        if not is_currently_active:
            adapter_name = self.cb_adapters.currentData()
            if not adapter_name:
                QMessageBox.warning(self, "No Adapter Selected", "Please select an active network adapter first.")
                return

            confirm_box = QMessageBox.question(
                self,
                "Confirm DNS Protection Activation",
                f"Enable Local DNS Threat Filtering on '{adapter_name}'?\n\n"
                "Activating protection will perform the following safe operations:\n"
                "1. Create an integrity-verified backup of your current DNS settings.\n"
                "2. Start the local threat filtering resolver on 127.0.0.1:53.\n"
                "3. Verify and register a boot-time emergency recovery safeguard.\n"
                "4. Configure this network adapter's IPv4 DNS to 127.0.0.1.\n\n"
                "You can restore your original DNS configuration at any time by clicking "
                "'Stop DNS Protection' or exiting the application.\n\n"
                "Do you want to proceed?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes,
            )
            if confirm_box != QMessageBox.Yes:
                logger.info("User declined DNS protection activation confirmation.")
                return

            if not self.dns_manager.executor.is_admin():
                QMessageBox.critical(
                    self,
                    "Administrator Privileges Required",
                    "Modifying Windows DNS settings requires elevated administrator privileges.\n\n"
                    "Please relaunch the DNS Filtering Service application as Administrator.",
                )
                return

            if not self._start_background_processes(adapter_name):
                err_detail = getattr(self, "_last_launch_error", "") or "Please verify that port 53 is free and try again."
                QMessageBox.critical(
                    self,
                    "Process Launch Failure",
                    f"Could not launch the DNS filtering service or watchdog.\n\n{err_detail}",
                )
                return

            svc_pid = self.service_proc.pid if self.service_proc else None
            wd_pid = self.watchdog_proc.pid if self.watchdog_proc else None
            res = self.dns_manager.activate_protection(
                adapter_name=adapter_name,
                confirm=True,
                service_pid=svc_pid,
                watchdog_pid=wd_pid,
            )
            if res.success:
                self._set_protection_ui_state(True, adapter_name)
            else:
                self._stop_background_processes()
                err_msg = getattr(res, "error_message", None) or getattr(res, "message", "Unknown error")
                QMessageBox.critical(self, "Protection Activation Failed", f"Could not activate DNS protection:\n{err_msg}")
        else:
            adapter_name = self.cb_adapters.currentData()
            res = self.dns_manager.restore_protection(adapter_name)
            if res.success:
                self._stop_background_processes()
                self._set_protection_ui_state(False)
            else:
                self._set_protection_ui_state(True, adapter_name)
                err_msg = getattr(res, "error_message", None) or getattr(res, "message", "Unknown error")
                QMessageBox.critical(
                    self,
                    "DNS Restoration Failed",
                    f"Failed to restore original DNS configuration:\n\n{err_msg}\n\n"
                    "The background DNS service and watchdog will remain active to prevent loss of internet connectivity. "
                    "Please check your network permissions and try again.",
                )

    def _init_tray_icon(self) -> None:
        icon_path = get_asset_path("app_icon.ico")
        if os.path.exists(icon_path):
            self.tray_icon = QSystemTrayIcon(QIcon(icon_path), self)
        else:
            self.tray_icon = QSystemTrayIcon(create_status_icon(COLOR_TEAL_PRIMARY), self)
        self.tray_icon.setToolTip("DNS Filtering Service")

        tray_menu = QtWidgets.QMenu(self)
        act_show = QAction("Open Control Window", self)
        act_show.triggered.connect(self.showNormal)
        tray_menu.addAction(act_show)

        act_web = QAction("Open Web Dashboard", self)
        act_web.triggered.connect(self._open_dashboard)
        tray_menu.addAction(act_web)

        self.act_tray_toggle = QAction("Start Protection", self)
        self.act_tray_toggle.triggered.connect(self._toggle_protection)
        tray_menu.addAction(self.act_tray_toggle)

        act_restore = QAction("Restore Original DNS", self)
        act_restore.triggered.connect(lambda: self.dns_manager.restore_protection())
        tray_menu.addAction(act_restore)

        tray_menu.addSeparator()
        act_quit = QAction("Exit Application", self)
        act_quit.triggered.connect(self._safe_exit)
        tray_menu.addAction(act_quit)

        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.show()

    def _open_dashboard(self) -> None:
        import webbrowser
        webbrowser.open(self.dashboard_url)

    def _safe_exit(self) -> None:
        if "Active" in self.status_pill.text():
            res = QMessageBox.question(
                self,
                "Confirm Exit",
                "DNS Protection is currently active.\n\n"
                "Would you like to restore original DNS settings before exiting?\n\n"
                "- Click 'Yes' to restore original DNS and exit cleanly.\n"
                "- Click 'No' to keep protection running in the background.",
                QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel,
                QMessageBox.Yes,
            )
            if res == QMessageBox.Cancel:
                return
            if res == QMessageBox.Yes:
                rest_res = self.dns_manager.restore_protection()
                if rest_res.success:
                    self._stop_background_processes()
                else:
                    err_msg = getattr(rest_res, "error_message", None) or getattr(rest_res, "message", "Unknown error")
                    QMessageBox.critical(
                        self,
                        "Exit Aborted",
                        f"Failed to restore original DNS configuration:\n\n{err_msg}\n\n"
                        "Background service cannot be shut down safely while DNS is still pointed to localhost.",
                    )
                    return
        self.poll_timer.stop()
        self.tray_icon.hide()
        QApplication.quit()

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        if self.tray_icon.isVisible() or "Active" in self.status_pill.text():
            self.hide()
            self.tray_icon.showMessage(
                "DNS Filtering Active",
                "Protection remains active in the background. Use system tray to open or exit.",
                QSystemTrayIcon.Information,
                3000,
            )
            event.ignore()
        else:
            self.poll_timer.stop()
            self.tray_icon.hide()
            event.accept()


SINGLE_INSTANCE_SERVER_NAME = "DNSFilteringService_SingleInstance_IPC"


def main() -> None:
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("DNSFilteringService.GUI.1.0")
        except Exception:
            pass

    app = QApplication(sys.argv)

    client_socket = QLocalSocket()
    client_socket.connectToServer(SINGLE_INSTANCE_SERVER_NAME)
    if client_socket.waitForConnected(500):
        try:
            client_socket.write(b"ACTIVATE\n")
            client_socket.waitForBytesWritten(1000)
            client_socket.disconnectFromServer()
        except Exception:
            pass
        sys.exit(0)

    QLocalServer.removeServer(SINGLE_INSTANCE_SERVER_NAME)
    ipc_server = QLocalServer()
    ipc_server.listen(SINGLE_INSTANCE_SERVER_NAME)

    icon_path = get_asset_path("app_icon.ico")
    if os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))

    window = DNSDesktopApp()

    def handle_ipc_activation() -> None:
        sock = ipc_server.nextPendingConnection()
        if sock:
            sock.waitForReadyRead(500)
            sock.close()
            window.setWindowState(window.windowState() & ~Qt.WindowMinimized | Qt.WindowActive)
            window.showNormal()
            window.raise_()
            window.activateWindow()

    ipc_server.newConnection.connect(handle_ipc_activation)

    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
