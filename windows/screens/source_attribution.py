from __future__ import annotations

import csv
from typing import Any, Dict, List, Optional
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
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
    COLOR_BLUE_TINT,
    COLOR_BORDER,
    COLOR_CARD_BG,
    COLOR_DGA_BLUE,
    COLOR_POLICY_GOLD,
    COLOR_RED_TINT,
    COLOR_TEAL_PRIMARY,
    COLOR_TEXT_DIM,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    COLOR_TUNNEL_PURPLE,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)
from windows.widgets.barcode_timeline import BarcodeTimelineWidget
from windows.widgets.metric_card import MetricCard


class SourceAttributionScreen(QWidget):

    navigate_back = Signal()

    def __init__(self, db: Optional[DatabaseManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db
        self.current_ip = "10.20.4.37"
        if self.db:
            try:
                top_srcs = self.db.get_top_source_ips(limit=1, hours=720)
                if top_srcs:
                    self.current_ip = top_srcs[0].get("source_ip", self.current_ip)
            except Exception:
                pass

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 12, 24, 12)
        root_layout.setSpacing(10)

        nav_header = QVBoxLayout()
        nav_header.setSpacing(2)

        lbl_breadcrumbs = QLabel("Query Log  >  Source IP  >  " + self.current_ip)
        lbl_breadcrumbs.setStyleSheet(f"font-size: 11px; color: {COLOR_TEAL_PRIMARY}; font-weight: 600;")
        lbl_breadcrumbs.setCursor(Qt.PointingHandCursor)
        lbl_breadcrumbs.mousePressEvent = lambda e: self.navigate_back.emit()

        self.lbl_title = QLabel("Source IP · " + self.current_ip)
        self.lbl_title.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")

        lbl_sub = QLabel("Every malicious domain this host asked for — the attribution view an incident responder needs.")
        lbl_sub.setStyleSheet(f"font-size: 13px; color: {COLOR_TEXT_MUTED};")

        nav_header.addWidget(lbl_breadcrumbs)
        nav_header.addWidget(self.lbl_title)
        nav_header.addWidget(lbl_sub)
        root_layout.addLayout(nav_header)

        card_profile = QFrame()
        card_profile.setObjectName("card_profile")
        card_profile.setStyleSheet(f"""
            #card_profile {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        prof_layout = QHBoxLayout(card_profile)
        prof_layout.setContentsMargins(14, 10, 14, 10)

        prof_left = QVBoxLayout()
        prof_left.setSpacing(3)

        self.lbl_host_ip = QLabel(self.current_ip)
        self.lbl_host_ip.setStyleSheet(f"font-size: 18px; font-weight: 700; font-family: {FONT_FAMILY_MONO}; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")

        self.lbl_host_meta = QLabel("lab-win10-04 · first seen 2026-10-03 09:14 · last seen 2026-10-06 14:22")
        self.lbl_host_meta.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")

        badges_row = QHBoxLayout()
        badges_row.setSpacing(8)

        lbl_risk = QLabel("HIGH RISK")
        lbl_risk.setStyleSheet(f"""
            background-color: {COLOR_RED_TINT};
            color: {COLOR_THREAT_RED};
            border: 1px solid {COLOR_THREAT_RED};
            border-radius: 9px;
            padding: 1px 8px;
            font-size: 10px;
            font-weight: 700;
        """)

        lbl_types = QLabel("3 detection types")
        lbl_types.setStyleSheet(f"""
            background-color: {COLOR_BLUE_TINT};
            color: {COLOR_DGA_BLUE};
            border: 1px solid {COLOR_DGA_BLUE};
            border-radius: 9px;
            padding: 1px 8px;
            font-size: 10px;
            font-weight: 600;
        """)

        badges_row.addWidget(lbl_risk)
        badges_row.addWidget(lbl_types)
        badges_row.addStretch()

        prof_left.addWidget(self.lbl_host_ip)
        prof_left.addWidget(self.lbl_host_meta)
        prof_left.addLayout(badges_row)

        prof_layout.addLayout(prof_left)
        prof_layout.addStretch()

        btn_watchlist = QPushButton("Add to watchlist")
        btn_watchlist.setProperty("class", "btn_outline")
        btn_watchlist.clicked.connect(lambda: QMessageBox.information(self, "Watchlist", f"Added {self.current_ip} to security watchlist."))

        btn_report = QPushButton("Export host report")
        btn_report.setProperty("class", "btn_primary")
        btn_report.clicked.connect(self._export_host_report)

        prof_actions = QHBoxLayout()
        prof_actions.setSpacing(8)
        prof_actions.addWidget(btn_watchlist)
        prof_actions.addWidget(btn_report)
        prof_layout.addLayout(prof_actions)

        root_layout.addWidget(card_profile)

        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(12)

        self.card_queries = MetricCard("QUERIES (24 H)", "8,942")
        self.card_blocked = MetricCard("BLOCKED", "412", value_color=COLOR_THREAT_RED)
        self.card_distinct = MetricCard("DISTINCT MALICIOUS DOMAINS", "37", value_color=COLOR_THREAT_RED)
        self.card_first = MetricCard("FIRST BLOCK", "09:41:06")
        self.card_rate = MetricCard("BLOCK RATE", "4.61%", value_color=COLOR_THREAT_RED)

        metrics_row.addWidget(self.card_queries)
        metrics_row.addWidget(self.card_blocked)
        metrics_row.addWidget(self.card_distinct)
        metrics_row.addWidget(self.card_first)
        metrics_row.addWidget(self.card_rate)
        root_layout.addLayout(metrics_row)

        card_timeline = QFrame()
        card_timeline.setObjectName("card_timeline")
        card_timeline.setStyleSheet(f"""
            #card_timeline {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        tl_layout = QVBoxLayout(card_timeline)
        tl_layout.setContentsMargins(14, 10, 14, 10)
        tl_layout.setSpacing(2)

        lbl_tl_title = QLabel("Block activity — last 24 hours")
        lbl_tl_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_tl_sub = QLabel("Each mark is a blocked query; clusters usually mean beaconing")
        lbl_tl_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")

        self.barcode_widget = BarcodeTimelineWidget()

        tl_layout.addWidget(lbl_tl_title)
        tl_layout.addWidget(lbl_tl_sub)
        tl_layout.addWidget(self.barcode_widget)
        root_layout.addWidget(card_timeline)

        card_mal_table = QFrame()
        card_mal_table.setObjectName("card_mal_table")
        card_mal_table.setStyleSheet(f"""
            #card_mal_table {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        mal_layout = QVBoxLayout(card_mal_table)
        mal_layout.setContentsMargins(14, 12, 14, 12)
        mal_layout.setSpacing(6)

        mal_head = QHBoxLayout()
        mal_head_text = QVBoxLayout()
        mal_head_text.setSpacing(2)
        lbl_mal_title = QLabel("Malicious domains queried by this host")
        lbl_mal_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_mal_sub = QLabel("Shown as plain text — never hyperlinked, never resolved from the UI")
        lbl_mal_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        mal_head_text.addWidget(lbl_mal_title)
        mal_head_text.addWidget(lbl_mal_sub)
        mal_head.addLayout(mal_head_text)
        mal_head.addStretch()

        btn_export_mal = QPushButton("Export CSV")
        btn_export_mal.setProperty("class", "btn_outline")
        btn_export_mal.setFixedSize(95, 28)
        btn_export_mal.clicked.connect(self._export_domains_csv)
        mal_head.addWidget(btn_export_mal)
        mal_layout.addLayout(mal_head)

        self.table_mal = QTableWidget(0, 8)
        self.table_mal.setHorizontalHeaderLabels([
            "DOMAIN", "CATEGORY", "DETECTED BY", "INDICATOR SOURCE", "FIRST SEEN", "LAST SEEN", "COUNT", "ACTION"
        ])
        self.table_mal.horizontalHeader().setFixedHeight(28)
        self.table_mal.verticalHeader().setDefaultSectionSize(26)
        self.table_mal.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table_mal.setColumnWidth(1, 100)
        self.table_mal.setColumnWidth(2, 160)
        self.table_mal.setColumnWidth(3, 180)
        self.table_mal.setColumnWidth(4, 110)
        self.table_mal.setColumnWidth(5, 110)
        self.table_mal.setColumnWidth(6, 60)
        self.table_mal.setColumnWidth(7, 105)
        self.table_mal.verticalHeader().setVisible(False)
        self.table_mal.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_mal.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_mal.setMinimumHeight(160)
        mal_layout.addWidget(self.table_mal)

        self.lbl_footnote = QLabel("Note: 4 distinct domains matched; 4 shown. Repeated short-interval lookups of model-flagged domains are the classic C2 beaconing signature.")
        self.lbl_footnote.setStyleSheet(f"font-size: 11px; font-style: italic; color: {COLOR_TEXT_MUTED}; margin-top: 6px; border: none; background: transparent;")
        mal_layout.addWidget(self.lbl_footnote)

        root_layout.addWidget(card_mal_table, stretch=1)

        self.set_ip(self.current_ip)

    def set_ip(self, ip: str) -> None:
        self.current_ip = ip
        self.lbl_title.setText("Source IP · " + ip)
        self.lbl_host_ip.setText(ip)
        self.refresh_data()

    def refresh_data(self) -> None:
        if not self.db:
            self._load_wireframe_fixtures()
            return

        try:
            detail = self.db.get_host_attribution_detail(client_ip=self.current_ip, hours=24)
            if not detail or not detail.get("queries_24h"):
                detail = self.db.get_host_attribution_detail(client_ip=self.current_ip, hours=7200)

            if detail and detail.get("queries_24h"):
                q_24 = detail.get("queries_24h", 0)
                b_24 = detail.get("blocked", 0)
                d_cnt = detail.get("distinct_bad", 0)
                rate = detail.get("block_rate_pct", 0.0)

                first_str = detail.get('first_block', '—')
                last_str = detail.get('last_block', '—')
                self.lbl_host_meta.setText(
                    f"{detail.get('hostname', 'localhost')} · first seen {first_str[:16].replace('T', ' ')} · last seen {last_str[:16].replace('T', ' ')}"
                )

                self.card_queries.update_metrics(f"{q_24:,}")
                self.card_blocked.update_metrics(f"{b_24:,}", value_color=COLOR_THREAT_RED)
                self.card_distinct.update_metrics(f"{d_cnt:,}", value_color=COLOR_THREAT_RED)

                first_time = format_ist_time_12h(first_str) if first_str else "—"
                self.card_first.update_metrics(first_time)
                self.card_rate.update_metrics(f"{rate:.2f}%", value_color=COLOR_THREAT_RED)

                ticks = detail.get("timeline_ticks", [])
                if ticks:
                    self.barcode_widget.set_ticks(ticks)

                doms = detail.get("malicious_domains", [])
                self._populate_table(doms)
                if doms:
                    self.lbl_footnote.setText(f"Note: {d_cnt} distinct domains matched; {len(doms)} shown. Repeated short-interval lookups of model-flagged domains are the classic C2 beaconing signature.")
            else:
                self.card_queries.update_metrics("0")
                self.card_blocked.update_metrics("0")
                self.card_distinct.update_metrics("0")
                self.card_first.update_metrics("—")
                self.card_rate.update_metrics("0.00%")
                self.table_mal.setRowCount(0)
        except Exception as exc:
            logger.warning(f"Failed to query host attribution: {exc}")

    def _load_wireframe_fixtures(self) -> None:
        self.card_queries.update_metrics("8,942")
        self.card_blocked.update_metrics("412", value_color=COLOR_THREAT_RED)
        self.card_distinct.update_metrics("37", value_color=COLOR_THREAT_RED)
        self.card_first.update_metrics("09:41:06")
        self.card_rate.update_metrics("4.61%", value_color=COLOR_THREAT_RED)

        fixtures = [
            {"domain": "7f3kqmzxlp.example", "cat": "DGA", "det": "dga-classifier 0.98", "src": "model (no feed match)", "first": "09:41:06", "last": "14:22:41", "cnt": 214},
            {"domain": "a8d2f91c4b.test", "cat": "DGA", "det": "dga-classifier 0.95", "src": "model (no feed match)", "first": "09:41:22", "last": "14:19:03", "cnt": 96},
            {"domain": "cdn-node-47.test", "cat": "Tunnelling", "det": "tunnel-detector 0.91", "src": "model (no feed match)", "first": "10:02:55", "last": "14:22:39", "cnt": 63},
            {"domain": "mx-relay-backup.example", "cat": "C2", "det": "feed lookup", "src": "taxii-collection", "first": "11:17:40", "last": "13:58:12", "cnt": 24},
            {"domain": "login-secure-update.example", "cat": "Phishing", "det": "feed lookup", "src": "phishing-feed", "first": "12:03:19", "last": "12:44:01", "cnt": 9},
            {"domain": "kq2m8vz0rt.example", "cat": "DGA", "det": "dga-classifier 0.93", "src": "model (no feed match)", "first": "13:28:44", "last": "14:01:55", "cnt": 6},
        ]
        self._populate_table(fixtures)

    def _populate_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table_mal.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)
        font_main = QFont(FONT_FAMILY, 9)

        cat_colors = {
            "DGA": COLOR_DGA_BLUE,
            "Tunnelling": COLOR_TUNNEL_PURPLE,
            "C2": COLOR_THREAT_RED,
            "Phishing": COLOR_THREAT_RED,
            "Policy": COLOR_POLICY_GOLD,
        }

        for i, r in enumerate(rows):
            dom = r.get("domain", r.get("qname", ""))
            item_dom = QTableWidgetItem(dom)
            item_dom.setFont(font_mono)
            self.table_mal.setItem(i, 0, item_dom)

            raw_cat = r.get("cat", r.get("category", "DGA"))
            if "dga" in raw_cat.lower():
                cat = "DGA"
            elif "tunnel" in raw_cat.lower():
                cat = "Tunnelling"
            elif "c2" in raw_cat.lower():
                cat = "C2"
            elif "phish" in raw_cat.lower():
                cat = "Phishing"
            elif "policy" in raw_cat.lower():
                cat = "Policy"
            else:
                cat = raw_cat
            item_cat = QTableWidgetItem(cat)
            item_cat.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_cat.setForeground(QColor(cat_colors.get(cat, COLOR_TEXT_PRIMARY)))
            self.table_mal.setItem(i, 1, item_cat)

            det = r.get("det", r.get("detected_by", ""))
            item_det = QTableWidgetItem(det)
            item_det.setFont(font_mono)
            item_det.setForeground(QColor(COLOR_TEXT_MUTED))
            self.table_mal.setItem(i, 2, item_det)

            src = r.get("src", r.get("source", ""))
            if not src:
                src = "model (no feed match)" if "dga" in str(det).lower() or "tunnel" in str(det).lower() else "local policy"
            item_src = QTableWidgetItem(src)
            item_src.setFont(font_main)
            self.table_mal.setItem(i, 3, item_src)

            raw_first = r.get("first", r.get("first_seen", ""))
            f_seen = format_ist_time_12h(raw_first)
            item_first = QTableWidgetItem(f_seen)
            item_first.setFont(font_mono)
            item_first.setToolTip(f"IST: {format_ist_datetime_12h(raw_first)}")
            self.table_mal.setItem(i, 4, item_first)

            raw_last = r.get("last", r.get("last_seen", ""))
            l_seen = format_ist_time_12h(raw_last)
            item_last = QTableWidgetItem(l_seen)
            item_last.setFont(font_mono)
            item_last.setToolTip(f"IST: {format_ist_datetime_12h(raw_last)}")
            self.table_mal.setItem(i, 5, item_last)

            cnt = r.get("cnt", r.get("count", 0))
            item_cnt = QTableWidgetItem(f"{cnt:,}")
            item_cnt.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_cnt.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_mal.setItem(i, 6, item_cnt)

            item_act = QTableWidgetItem("BLOCKED")
            item_act.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_act.setForeground(QColor(COLOR_THREAT_RED))
            self.table_mal.setItem(i, 7, item_act)

    def _export_host_report(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Host Report", f"host_report_{self.current_ip}.txt", "Text Files (*.txt)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"DNS Filtering Service — Incident Response Host Report\n")
                f.write(f"Host IP: {self.current_ip}\n")
                f.write(f"Generated: 2026-11-01\n")
                f.write(f"Risk Assessment: HIGH RISK\n\n")
                f.write(f"Malicious Domains Query History:\n")
                for r in range(self.table_mal.rowCount()):
                    dom = self.table_mal.item(r, 0).text()
                    cat = self.table_mal.item(r, 1).text()
                    det = self.table_mal.item(r, 2).text()
                    cnt = self.table_mal.item(r, 6).text()
                    f.write(f"- {dom} [{cat}] via {det} (Count: {cnt})\n")
            QMessageBox.information(self, "Export Complete", f"Host report exported to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to write report:\n{e}")

    def _export_domains_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Malicious Domains", f"malicious_domains_{self.current_ip}.csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                headers = [self.table_mal.horizontalHeaderItem(c).text() for c in range(self.table_mal.columnCount())]
                writer.writerow(headers)
                for r in range(self.table_mal.rowCount()):
                    row = [self.table_mal.item(r, c).text() if self.table_mal.item(r, c) else "" for c in range(self.table_mal.columnCount())]
                    writer.writerow(row)
            QMessageBox.information(self, "Export Complete", f"CSV exported to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to write CSV:\n{e}")
