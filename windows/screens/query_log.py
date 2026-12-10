from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from typing import Any, Dict, List, Optional
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from storage.db import DatabaseManager
from common.time_utils import format_ist_datetime_12h, format_ist_time_12h
from windows.styles import (
    COLOR_BORDER,
    COLOR_BORDER_LIGHT,
    COLOR_CARD_BG,
    COLOR_DGA_BLUE,
    COLOR_SUCCESS_GREEN,
    COLOR_TEAL_PRIMARY,
    COLOR_TEXT_DIM,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)


class QueryLogScreen(QWidget):

    navigate_to_source_ip = Signal(str)

    def __init__(self, db: Optional[DatabaseManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db
        self.page = 1
        self.page_size = 14

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 12, 24, 12)
        root_layout.setSpacing(10)

        header_text_box = QVBoxLayout()
        header_text_box.setSpacing(2)
        lbl_title = QLabel("Query Log")
        lbl_title.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")
        lbl_sub = QLabel("Every resolver decision, with the source IP that asked and the reason it was blocked.")
        lbl_sub.setStyleSheet(f"font-size: 13px; color: {COLOR_TEXT_MUTED};")
        header_text_box.addWidget(lbl_title)
        header_text_box.addWidget(lbl_sub)
        root_layout.addLayout(header_text_box)

        card_filters = QFrame()
        card_filters.setObjectName("card_filters")
        card_filters.setStyleSheet(f"""
            #card_filters {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        filter_layout = QVBoxLayout(card_filters)
        filter_layout.setContentsMargins(14, 10, 14, 12)
        filter_layout.setSpacing(8)

        lbl_filter_hdr = QLabel("FILTERS")
        lbl_filter_hdr.setStyleSheet(f"font-size: 11px; font-weight: 700; color: {COLOR_TEXT_MUTED}; letter-spacing: 0.5px; border: none; background: transparent;")
        filter_layout.addWidget(lbl_filter_hdr)

        controls_row = QHBoxLayout()
        controls_row.setSpacing(8)

        self.cb_time = QComboBox()
        self.cb_time.addItems(["Last 24 hours", "Last 12 hours", "Last 1 hour", "Today"])
        self.cb_time.setFixedWidth(135)
        self.cb_time.setFixedHeight(30)

        self.cb_action = QComboBox()
        self.cb_action.addItems(["Action: All", "Action: Blocked", "Action: Allowed"])
        self.cb_action.setFixedWidth(120)
        self.cb_action.setFixedHeight(30)

        self.cb_reason = QComboBox()
        self.cb_reason.addItems(["Reason: All", "Reason: DGA", "Reason: Feed", "Reason: Tunnel", "Reason: Policy", "Reason: Allowlist", "Reason: Upstream"])
        self.cb_reason.setFixedWidth(125)
        self.cb_reason.setFixedHeight(30)

        self.txt_ip = QLineEdit()
        self.txt_ip.setPlaceholderText("Source IP")
        self.txt_ip.setFixedWidth(110)
        self.txt_ip.setFixedHeight(30)

        self.txt_domain = QLineEdit()
        self.txt_domain.setPlaceholderText("Domain contains...")
        self.txt_domain.setFixedHeight(30)

        self.btn_apply = QPushButton("Apply")
        self.btn_apply.setProperty("class", "btn_primary")
        self.btn_apply.setFixedSize(75, 30)
        self.btn_apply.clicked.connect(self.refresh_data)

        self.btn_reset = QPushButton("Reset")
        self.btn_reset.setProperty("class", "btn_neutral")
        self.btn_reset.setFixedSize(75, 30)
        self.btn_reset.clicked.connect(self._reset_filters)

        self.btn_export = QPushButton("Export CSV")
        self.btn_export.setProperty("class", "btn_outline")
        self.btn_export.setFixedSize(95, 30)
        self.btn_export.clicked.connect(self._export_csv)

        controls_row.addWidget(self.cb_time)
        controls_row.addWidget(self.cb_action)
        controls_row.addWidget(self.cb_reason)
        controls_row.addWidget(self.txt_ip)
        controls_row.addWidget(self.txt_domain)
        controls_row.addWidget(self.btn_apply)
        controls_row.addWidget(self.btn_reset)
        controls_row.addWidget(self.btn_export)

        filter_layout.addLayout(controls_row)
        root_layout.addWidget(card_filters)

        card_table = QFrame()
        card_table.setObjectName("card_table")
        card_table.setStyleSheet(f"""
            #card_table {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        table_layout = QVBoxLayout(card_table)
        table_layout.setContentsMargins(14, 12, 14, 12)
        table_layout.setSpacing(8)

        self.lbl_stats = QLabel("3,412 blocked of 128,430 queries")
        self.lbl_stats.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_auto = QLabel("Matching the current filter · newest first · auto-refresh every 10 s")
        lbl_auto.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        table_layout.addWidget(self.lbl_stats)
        table_layout.addWidget(lbl_auto)

        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels([
            "TIMESTAMP", "SOURCE IP", "DOMAIN", "QTYPE", "TRANSPORT", "ACTION", "REASON", "SCORE", "MS"
        ])
        self.table.horizontalHeader().setFixedHeight(28)
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.setColumnWidth(0, 125)
        self.table.setColumnWidth(1, 115)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setColumnWidth(3, 65)
        self.table.setColumnWidth(4, 85)
        self.table.setColumnWidth(5, 100)
        self.table.setColumnWidth(6, 160)
        self.table.setColumnWidth(7, 75)
        self.table.setColumnWidth(8, 60)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.cellDoubleClicked.connect(self._on_cell_double_clicked)
        self.table.setMinimumHeight(240)
        table_layout.addWidget(self.table)

        pagination_row = QHBoxLayout()
        self.lbl_pagination = QLabel("Showing 1–14 of 3,412 blocked events")
        self.lbl_pagination.setStyleSheet(f"font-size: 12px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        pagination_row.addWidget(self.lbl_pagination)
        pagination_row.addStretch()

        self.btn_prev = QPushButton("<")
        self.btn_prev.setFixedSize(30, 28)
        self.btn_prev.setStyleSheet(f"background-color: #FFFFFF; color: {COLOR_TEXT_PRIMARY}; border: 1px solid {COLOR_BORDER}; font-weight: bold; border-radius: 4px; padding: 0px;")
        self.btn_prev.clicked.connect(self._prev_page)

        self.btn_page1 = QPushButton("1")
        self.btn_page1.setFixedSize(30, 28)
        self.btn_page1.setStyleSheet(f"background-color: {COLOR_TEAL_PRIMARY}; color: #FFFFFF; font-weight: bold; border-radius: 4px; padding: 0px;")

        self.btn_page2 = QPushButton("2")
        self.btn_page2.setFixedSize(30, 28)
        self.btn_page2.setStyleSheet(f"background-color: #FFFFFF; color: {COLOR_TEXT_PRIMARY}; border: 1px solid {COLOR_BORDER}; font-weight: bold; border-radius: 4px; padding: 0px;")
        self.btn_page2.clicked.connect(lambda: self._set_page(2))

        self.btn_page3 = QPushButton("3")
        self.btn_page3.setFixedSize(30, 28)
        self.btn_page3.setStyleSheet(f"background-color: #FFFFFF; color: {COLOR_TEXT_PRIMARY}; border: 1px solid {COLOR_BORDER}; font-weight: bold; border-radius: 4px; padding: 0px;")
        self.btn_page3.clicked.connect(lambda: self._set_page(3))

        self.btn_next = QPushButton(">")
        self.btn_next.setFixedSize(30, 28)
        self.btn_next.setStyleSheet(f"background-color: #FFFFFF; color: {COLOR_TEXT_PRIMARY}; border: 1px solid {COLOR_BORDER}; font-weight: bold; border-radius: 4px; padding: 0px;")
        self.btn_next.clicked.connect(self._next_page)

        pagination_row.addWidget(self.btn_prev)
        pagination_row.addWidget(self.btn_page1)
        pagination_row.addWidget(self.btn_page2)
        pagination_row.addWidget(self.btn_page3)
        pagination_row.addWidget(self.btn_next)
        table_layout.addLayout(pagination_row)

        root_layout.addWidget(card_table, stretch=1)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_data)
        self.timer.start(10000)

        self.refresh_data()

    def _reset_filters(self) -> None:
        self.cb_time.setCurrentIndex(0)
        self.cb_action.setCurrentIndex(0)
        self.cb_reason.setCurrentIndex(0)
        self.txt_ip.clear()
        self.txt_domain.clear()
        self.page = 1
        self.refresh_data()

    def _prev_page(self) -> None:
        if self.page > 1:
            self.page -= 1
            self.refresh_data()

    def _next_page(self) -> None:
        self.page += 1
        self.refresh_data()

    def _set_page(self, p: int) -> None:
        self.page = p
        self.refresh_data()

    def _on_cell_double_clicked(self, row: int, col: int) -> None:
        item = self.table.item(row, 1)
        if item:
            ip = item.text().strip()
            self.navigate_to_source_ip.emit(ip)

    def refresh_data(self) -> None:
        if not self.db:
            self._load_wireframe_fixtures()
            return

        try:
            act = self.cb_action.currentText().replace("Action: ", "").strip()
            action_filter = act.lower() if act != "All" else None

            rsn = self.cb_reason.currentText().replace("Reason: ", "").strip()
            reason_filter = rsn.lower() if rsn != "All" else None

            ip_filter = self.txt_ip.text().strip() or None
            dom_filter = self.txt_domain.text().strip() or None

            offset = (self.page - 1) * self.page_size
            logs = self.db.get_recent_query_logs(
                limit=self.page_size,
                offset=offset,
                action=action_filter,
                reason_code=reason_filter,
                client_ip=ip_filter,
                domain_contains=dom_filter,
            )
            total = self.db.get_query_log_count(
                action=action_filter,
                reason_code=reason_filter,
                client_ip=ip_filter,
                domain_contains=dom_filter,
            )

            if logs:
                total_pages = max(1, (total + self.page_size - 1) // self.page_size)
                self.lbl_stats.setText(f"{total:,} queries matching current filter")
                start_idx = offset + 1
                end_idx = min(total, offset + len(logs))
                self.lbl_pagination.setText(f"Showing {start_idx}–{end_idx} of {total:,} queries (Page {self.page} of {total_pages})")
                self.btn_prev.setEnabled(self.page > 1)
                self.btn_next.setEnabled(self.page < total_pages)
                self.btn_page1.setText(str(self.page))
                if self.page + 1 <= total_pages:
                    self.btn_page2.setText(str(self.page + 1))
                    self.btn_page2.setVisible(True)
                else:
                    self.btn_page2.setVisible(False)
                if self.page + 2 <= total_pages:
                    self.btn_page3.setText(str(self.page + 2))
                    self.btn_page3.setVisible(True)
                else:
                    self.btn_page3.setVisible(False)
                self._populate_table(logs)
            else:
                self.table.setRowCount(0)
                self.lbl_stats.setText("0 queries matching current filter")
                self.lbl_pagination.setText("Showing 0–0 of 0 queries")
                self.btn_prev.setEnabled(False)
                self.btn_next.setEnabled(False)
        except Exception as exc:
            logger.warning(f"Failed to query query logs: {exc}")

    def _load_wireframe_fixtures(self) -> None:
        fixtures = [
            {"ts": "02:22:41 PM", "ip": "10.20.4.37", "domain": "7f3kqmzxlp.example", "qtype": "A", "transport": "UDP", "action": "BLOCKED", "reason": "DGA classifier", "score": "0.98", "ms": "4"},
            {"ts": "02:22:40 PM", "ip": "10.20.4.112", "domain": "login-secure-update.example", "qtype": "A", "transport": "DoH", "action": "BLOCKED", "reason": "Feed · phishing-feed", "score": "—", "ms": "2"},
            {"ts": "02:22:40 PM", "ip": "192.168.30.8", "domain": "api.vendor-telemetry.example", "qtype": "A", "transport": "UDP", "action": "ALLOWED", "reason": "Cache hit", "score": "—", "ms": "0"},
            {"ts": "02:22:39 PM", "ip": "10.20.4.37", "domain": "cdn-node-47.test", "qtype": "TXT", "transport": "UDP", "action": "BLOCKED", "reason": "Tunnelling detector", "score": "0.91", "ms": "6"},
            {"ts": "02:22:39 PM", "ip": "10.20.5.61", "domain": "docs.internal-wiki.example", "qtype": "A", "transport": "DoT", "action": "ALLOWED", "reason": "Allowlist", "score": "—", "ms": "1"},
            {"ts": "02:22:38 PM", "ip": "192.168.30.21", "domain": "updates.printer-vendor.example", "qtype": "A", "transport": "UDP", "action": "ALLOWED", "reason": "Upstream resolved", "score": "—", "ms": "27"},
            {"ts": "02:22:37 PM", "ip": "10.20.4.112", "domain": "a8d2f91c4b.test", "qtype": "A", "transport": "UDP", "action": "BLOCKED", "reason": "DGA classifier", "score": "0.95", "ms": "4"},
            {"ts": "02:22:36 PM", "ip": "10.20.6.44", "domain": "ads-tracker-9.example", "qtype": "A", "transport": "UDP", "action": "BLOCKED", "reason": "Local policy · advertising", "score": "—", "ms": "1"},
            {"ts": "02:22:36 PM", "ip": "10.20.4.9", "domain": "mail.partner-domain.example", "qtype": "MX", "transport": "UDP", "action": "ALLOWED", "reason": "Upstream resolved", "score": "—", "ms": "31"},
            {"ts": "02:22:35 PM", "ip": "10.20.4.37", "domain": "mx-relay-backup.example", "qtype": "A", "transport": "UDP", "action": "BLOCKED", "reason": "Feed · taxii-collection", "score": "—", "ms": "2"},
            {"ts": "02:22:34 PM", "ip": "192.168.30.8", "domain": "ntp.pool-provider.example", "qtype": "A", "transport": "UDP", "action": "ALLOWED", "reason": "Cache hit", "score": "—", "ms": "0"},
            {"ts": "02:22:33 PM", "ip": "10.20.5.61", "domain": "p0rtal-signin.invalid", "qtype": "A", "transport": "DoH", "action": "BLOCKED", "reason": "Feed · phishing-feed", "score": "—", "ms": "3"},
            {"ts": "02:22:33 PM", "ip": "10.20.4.112", "domain": "cdn-node-48.test", "qtype": "TXT", "transport": "UDP", "action": "BLOCKED", "reason": "Tunnelling detector", "score": "0.88", "ms": "6"},
            {"ts": "02:22:32 PM", "ip": "10.20.4.9", "domain": "telemetry.os-vendor.example", "qtype": "AAAA", "transport": "UDP", "action": "ALLOWED", "reason": "Upstream resolved", "score": "—", "ms": "22"},
        ]
        self.lbl_stats.setText("3,412 blocked of 128,430 queries")
        self.lbl_pagination.setText("Showing 1–14 of 3,412 blocked events")
        self._populate_table(fixtures)

    def _populate_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)
        font_main = QFont(FONT_FAMILY, 9)

        for i, r in enumerate(rows):
            raw_ts = str(r.get("ts", r.get("timestamp", "")))
            formatted_ts = format_ist_time_12h(raw_ts)
            item_ts = QTableWidgetItem(formatted_ts)
            item_ts.setFont(font_mono)
            item_ts.setToolTip(f"IST: {format_ist_datetime_12h(raw_ts)}")
            self.table.setItem(i, 0, item_ts)

            ip = r.get("ip", r.get("client_ip", ""))
            item_ip = QTableWidgetItem(ip)
            item_ip.setFont(font_mono)
            self.table.setItem(i, 1, item_ip)

            dom = r.get("domain", r.get("qname", ""))
            item_dom = QTableWidgetItem(dom)
            item_dom.setFont(font_mono)
            self.table.setItem(i, 2, item_dom)

            qt = r.get("qtype", "A")
            item_qt = QTableWidgetItem(qt)
            item_qt.setFont(font_mono)
            self.table.setItem(i, 3, item_qt)

            tr = r.get("transport", "UDP")
            item_tr = QTableWidgetItem(tr)
            item_tr.setFont(font_main)
            self.table.setItem(i, 4, item_tr)

            act = str(r.get("action", "")).upper()
            item_act = QTableWidgetItem(act)
            item_act.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if act == "BLOCKED":
                item_act.setForeground(QColor(COLOR_THREAT_RED))
            else:
                item_act.setForeground(QColor(COLOR_SUCCESS_GREEN))
            self.table.setItem(i, 5, item_act)

            rsn = r.get("reason", r.get("reason_code", ""))
            item_rsn = QTableWidgetItem(rsn)
            item_rsn.setFont(font_main)
            self.table.setItem(i, 6, item_rsn)

            sc = str(r.get("score", r.get("model_score", "—")))
            item_sc = QTableWidgetItem(sc)
            item_sc.setFont(font_mono)
            if sc != "—":
                item_sc.setForeground(QColor(COLOR_DGA_BLUE))
            else:
                item_sc.setForeground(QColor(COLOR_TEXT_DIM))
            self.table.setItem(i, 7, item_sc)

            ms = str(r.get("ms", int(r.get("latency_ms", 0))))
            item_ms = QTableWidgetItem(ms)
            item_ms.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            item_ms.setFont(font_main)
            self.table.setItem(i, 8, item_ms)

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Query Log", "dns_query_log.csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                headers = [self.table.horizontalHeaderItem(c).text() for c in range(self.table.columnCount())]
                writer.writerow(headers)
                for r in range(self.table.rowCount()):
                    row = [self.table.item(r, c).text() if self.table.item(r, c) else "" for c in range(self.table.columnCount())]
                    writer.writerow(row)
            QMessageBox.information(self, "Export Successful", f"Query log exported successfully to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", f"Could not write CSV:\n{e}")
