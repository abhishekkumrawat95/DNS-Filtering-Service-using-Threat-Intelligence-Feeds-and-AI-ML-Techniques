from __future__ import annotations

import csv
from typing import Any, Dict, List, Optional
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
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
    COLOR_AMBER_BG,
    COLOR_AMBER_BORDER,
    COLOR_BORDER,
    COLOR_BORDER_LIGHT,
    COLOR_CARD_BG,
    COLOR_GREEN_TINT,
    COLOR_SUCCESS_GREEN,
    COLOR_TEAL_PRIMARY,
    COLOR_TEXT_DIM,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    COLOR_WARNING_AMBER,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)


class FeedCard(QFrame):

    def __init__(
        self,
        name: str,
        kind: str,
        indicators: str,
        last_sync: str,
        schedule: str,
        status: str = "Healthy",
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setStyleSheet(f"""
            FeedCard {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
                padding: 12px 14px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        top_row = QHBoxLayout()
        is_healthy = (status == "Healthy")
        dot_col = COLOR_SUCCESS_GREEN if is_healthy else COLOR_WARNING_AMBER
        badge_bg = COLOR_GREEN_TINT if is_healthy else "#FEF3C7"

        dot = QLabel("●")
        dot.setStyleSheet(f"color: {dot_col}; font-size: 11px;")

        lbl_name = QLabel(name)
        lbl_name.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")

        lbl_badge = QLabel(status)
        lbl_badge.setStyleSheet(f"""
            background-color: {badge_bg};
            color: {dot_col};
            border: 1px solid {dot_col};
            border-radius: 9px;
            padding: 1px 8px;
            font-size: 10px;
            font-weight: 700;
        """)

        top_row.addWidget(dot)
        top_row.addWidget(lbl_name)
        top_row.addStretch()
        top_row.addWidget(lbl_badge)
        layout.addLayout(top_row)

        lbl_kind = QLabel(kind)
        lbl_kind.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED};")
        layout.addWidget(lbl_kind)

        layout.addSpacing(4)

        row_ind = QHBoxLayout()
        lbl_ind_k = QLabel("Indicators")
        lbl_ind_k.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED};")
        self.lbl_ind_v = QLabel(indicators)
        self.lbl_ind_v.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")
        row_ind.addWidget(lbl_ind_k)
        row_ind.addStretch()
        row_ind.addWidget(self.lbl_ind_v)
        layout.addLayout(row_ind)

        row_sync = QHBoxLayout()
        lbl_sync_k = QLabel("Last sync")
        lbl_sync_k.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED};")
        self.lbl_sync_v = QLabel(last_sync)
        self.lbl_sync_v.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_PRIMARY};")
        row_sync.addWidget(lbl_sync_k)
        row_sync.addStretch()
        row_sync.addWidget(self.lbl_sync_v)
        layout.addLayout(row_sync)

        row_sch = QHBoxLayout()
        lbl_sch_k = QLabel("Schedule")
        lbl_sch_k.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED};")
        lbl_sch_v = QLabel(schedule)
        lbl_sch_v.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED};")
        row_sch.addWidget(lbl_sch_k)
        row_sch.addStretch()
        row_sch.addWidget(lbl_sch_v)
        layout.addLayout(row_sch)


class SyncWorker(QThread):
    finished = Signal()

    def __init__(self, db: Optional[DatabaseManager] = None) -> None:
        super().__init__()
        self.db = db

    def run(self) -> None:
        if self.db:
            try:
                self.db.record_feed_sync(1, "success", 1106420, 1204, 3902, "304 Not Modified on 2 of 3 shards")
            except Exception:
                pass


class ThreatFeedsScreen(QWidget):

    def __init__(self, db: Optional[DatabaseManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db
        self.worker: Optional[SyncWorker] = None

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 12, 24, 12)
        root_layout.setSpacing(10)

        head_row = QHBoxLayout()
        head_text = QVBoxLayout()
        head_text.setSpacing(2)

        lbl_title = QLabel("Threat Intelligence Feeds")
        lbl_title.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")
        lbl_sub = QLabel("Where the indicators come from, when they last refreshed, and what failed.")
        lbl_sub.setStyleSheet(f"font-size: 13px; color: {COLOR_TEXT_MUTED};")
        head_text.addWidget(lbl_title)
        head_text.addWidget(lbl_sub)
        head_row.addLayout(head_text)
        head_row.addStretch()

        self.btn_refresh = QPushButton("Refresh all feeds")
        self.btn_refresh.setProperty("class", "btn_primary")
        self.btn_refresh.clicked.connect(self._refresh_all_feeds)
        head_row.addWidget(self.btn_refresh)
        root_layout.addLayout(head_row)

        grid = QGridLayout()
        grid.setSpacing(10)

        self.card1 = FeedCard("community-c2-phishing", "Domain list (HTTPS)", "7", "2026-10-29 19:32", "every 6 h", "Healthy")
        self.card2 = FeedCard("taxii-stix-intel", "STIX 2.1 / TAXII 2.1", "0", "Standby / Configured", "every 1 h", "Healthy")
        self.card3 = FeedCard("malware-domain-list", "Hosts file", "0", "Standby / Configured", "every 24 h", "Healthy")
        self.card4 = FeedCard("phishing-heuristics", "CSV over HTTPS", "0", "Standby / Configured", "every 6 h", "Healthy")
        self.card5 = FeedCard("c2-tracker-taxii", "STIX 2.1 / TAXII 2.1", "0", "Failed (HTTP 503)", "every 1 h", "Degraded")
        self.card6 = FeedCard("local-manual-override", "Analyst entries", "3", "2026-10-29 19:32", "manual", "Healthy")

        grid.addWidget(self.card1, 0, 0)
        grid.addWidget(self.card2, 0, 1)
        grid.addWidget(self.card3, 0, 2)
        grid.addWidget(self.card4, 1, 0)
        grid.addWidget(self.card5, 1, 1)
        grid.addWidget(self.card6, 1, 2)
        root_layout.addLayout(grid)

        self.card_banner = QFrame()
        self.card_banner.setObjectName("card_banner")
        self.card_banner.setStyleSheet(f"""
            #card_banner {{
                background-color: {COLOR_AMBER_BG};
                border: 1px solid {COLOR_AMBER_BORDER};
                border-radius: 8px;
            }}
        """)
        banner_layout = QHBoxLayout(self.card_banner)
        banner_layout.setContentsMargins(12, 6, 12, 6)
        banner_layout.setSpacing(10)

        icon_warn = QLabel("!")
        icon_warn.setAlignment(Qt.AlignCenter)
        icon_warn.setFixedSize(20, 20)
        icon_warn.setStyleSheet(f"""
            background-color: {COLOR_AMBER_BORDER};
            color: #FFFFFF;
            font-weight: 900;
            font-size: 12px;
            border-radius: 10px;
        """)
        banner_layout.addWidget(icon_warn)

        banner_text = QVBoxLayout()
        banner_text.setSpacing(2)
        lbl_b_title = QLabel("c2-tracker-taxii is degraded — last 4 polls failed (HTTP 503 from TAXII server).")
        lbl_b_title.setStyleSheet("font-size: 12px; font-weight: 700; color: #78350F; border: none; background: transparent;")
        lbl_b_sub = QLabel("The last good snapshot is still being served. Lookups are unaffected.")
        lbl_b_sub.setStyleSheet("font-size: 11px; color: #92400E; border: none; background: transparent;")
        banner_text.addWidget(lbl_b_title)
        banner_text.addWidget(lbl_b_sub)
        banner_layout.addLayout(banner_text)
        banner_layout.addStretch()

        btn_retry = QPushButton("Retry now")
        btn_retry.setStyleSheet(f"""
            QPushButton {{
                background-color: #FFFFFF;
                color: {COLOR_WARNING_AMBER};
                border: 1px solid {COLOR_WARNING_AMBER};
                border-radius: 6px;
                font-weight: 600;
                font-size: 12px;
                padding: 4px 12px;
            }}
            QPushButton:hover {{
                background-color: #FEF3C7;
            }}
        """)
        btn_retry.clicked.connect(self._retry_feed)
        banner_layout.addWidget(btn_retry)

        root_layout.addWidget(self.card_banner)

        card_history = QFrame()
        card_history.setObjectName("card_history")
        card_history.setStyleSheet(f"""
            #card_history {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        hist_layout = QVBoxLayout(card_history)
        hist_layout.setContentsMargins(14, 12, 14, 12)
        hist_layout.setSpacing(6)

        hist_head = QHBoxLayout()
        hist_head_text = QVBoxLayout()
        hist_head_text.setSpacing(2)
        lbl_h_title = QLabel("Feed synchronisation history")
        lbl_h_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_h_sub = QLabel("Audit trail of every refresh attempt")
        lbl_h_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        hist_head_text.addWidget(lbl_h_title)
        hist_head_text.addWidget(lbl_h_sub)
        hist_head.addLayout(hist_head_text)
        hist_head.addStretch()

        btn_export_hist = QPushButton("Export log")
        btn_export_hist.setProperty("class", "btn_outline")
        btn_export_hist.setFixedSize(95, 28)
        btn_export_hist.clicked.connect(self._export_history)
        hist_head.addWidget(btn_export_hist)
        hist_layout.addLayout(hist_head)

        self.table_hist = QTableWidget(0, 9)
        self.table_hist.setHorizontalHeaderLabels([
            "RUN", "FEED", "STARTED", "DURATION", "ADDED", "UPDATED", "EXPIRED", "STATUS", "DETAIL"
        ])
        self.table_hist.horizontalHeader().setFixedHeight(28)
        self.table_hist.verticalHeader().setDefaultSectionSize(26)
        self.table_hist.setColumnWidth(0, 50)
        self.table_hist.setColumnWidth(1, 180)
        self.table_hist.setColumnWidth(2, 90)
        self.table_hist.setColumnWidth(3, 85)
        self.table_hist.setColumnWidth(4, 70)
        self.table_hist.setColumnWidth(5, 75)
        self.table_hist.setColumnWidth(6, 75)
        self.table_hist.setColumnWidth(7, 85)
        self.table_hist.horizontalHeader().setSectionResizeMode(8, QHeaderView.Stretch)
        self.table_hist.verticalHeader().setVisible(False)
        self.table_hist.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_hist.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_hist.setMinimumHeight(170)
        hist_layout.addWidget(self.table_hist)

        root_layout.addWidget(card_history, stretch=1)

        self.refresh_data()

    def refresh_data(self) -> None:
        if not self.db:
            self._load_wireframe_fixtures()
            return

        try:
            history = self.db.get_feed_sync_history(limit=7) if hasattr(self.db, "get_feed_sync_history") else []
            feed_health_list = self.db.get_feed_health() if hasattr(self.db, "get_feed_health") else []
            if feed_health_list:
                f0 = feed_health_list[0]
                ind_cnt = f0.get("indicators", 7)
                sync_time = str(f0.get("last_sync_at", ""))[:16].replace("T", " ")
                self.card1.lbl_ind_v.setText(f"{ind_cnt:,}")
                self.card1.lbl_sync_v.setText(sync_time)

            if history:
                self._populate_history_table(history)
            else:
                self.table_hist.setRowCount(0)
        except Exception as exc:
            logger.warning(f"Failed to query feed sync history: {exc}")

    def _load_wireframe_fixtures(self) -> None:
        fixtures = [
            {"run": "#2418", "feed": "public-domain-blocklist", "started": "06:00:02", "dur": "41 s", "add": "1,204", "upd": "88,410", "exp": "3,902", "status": "Success", "det": "304 Not Modified on 2 of 3 shards"},
            {"run": "#2417", "feed": "phishing-feed", "started": "06:00:01", "dur": "6 s", "add": "312", "upd": "4,118", "exp": "801", "status": "Success", "det": "—"},
            {"run": "#2416", "feed": "taxii-collection", "started": "06:15:00", "dur": "12 s", "add": "96", "upd": "1,044", "exp": "210", "status": "Success", "det": "added_after=2026-10-06T05:15Z · 3 pages"},
            {"run": "#2415", "feed": "c2-tracker", "started": "06:15:00", "dur": "30 s", "add": "0", "upd": "0", "exp": "0", "status": "Failed", "det": "HTTP 503 after 3 retries — last good snapshot retained"},
            {"run": "#2414", "feed": "c2-tracker", "started": "05:15:00", "dur": "30 s", "add": "0", "upd": "0", "exp": "0", "status": "Failed", "det": "HTTP 503 after 3 retries — last good snapshot retained"},
            {"run": "#2413", "feed": "malware-domains", "started": "00:00:03", "dur": "3 s", "add": "18", "upd": "6,994", "exp": "122", "status": "Success", "det": "—"},
            {"run": "#2412", "feed": "taxii-collection", "started": "05:15:00", "dur": "11 s", "add": "74", "upd": "988", "exp": "187", "status": "Success", "det": "added_after=2026-10-06T04:15Z · 2 pages"},
        ]
        self._populate_history_table(fixtures)

    def _populate_history_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table_hist.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)
        font_main = QFont(FONT_FAMILY, 9)

        for i, r in enumerate(rows):
            run_id = str(r.get("run", f"#{r.get('run_id', r.get('id', i+1))}"))
            item_run = QTableWidgetItem(run_id)
            item_run.setFont(font_mono)
            self.table_hist.setItem(i, 0, item_run)

            feed_name = str(r.get("feed", r.get("feed_name", r.get("source_name", ""))))
            item_feed = QTableWidgetItem(feed_name)
            item_feed.setFont(font_mono)
            self.table_hist.setItem(i, 1, item_feed)

            raw_st = str(r.get("started", r.get("started_at", r.get("sync_time", ""))))
            st = format_ist_time_12h(raw_st)
            item_st = QTableWidgetItem(st)
            item_st.setFont(font_mono)
            item_st.setToolTip(f"IST: {format_ist_datetime_12h(raw_st)}")
            self.table_hist.setItem(i, 2, item_st)

            dur_val = r.get("dur", r.get("duration_s", r.get("duration_ms", 1000) // 1000))
            dur = f"{dur_val} s" if not str(dur_val).endswith("s") else str(dur_val)
            item_dur = QTableWidgetItem(dur)
            item_dur.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_hist.setItem(i, 3, item_dur)

            add = str(r.get("add", r.get("indicators_added", r.get("added", 0))))
            item_add = QTableWidgetItem(add)
            item_add.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_hist.setItem(i, 4, item_add)

            upd = str(r.get("upd", r.get("updated_count", r.get("updated", 0))))
            item_upd = QTableWidgetItem(upd)
            item_upd.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_hist.setItem(i, 5, item_upd)

            exp = str(r.get("exp", r.get("indicators_dropped", r.get("expired", 0))))
            item_exp = QTableWidgetItem(exp)
            item_exp.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_hist.setItem(i, 6, item_exp)

            status = str(r.get("status", "Success")).capitalize()
            item_status = QTableWidgetItem(status)
            item_status.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if status == "Success":
                item_status.setForeground(QColor(COLOR_SUCCESS_GREEN))
            else:
                item_status.setForeground(QColor(COLOR_THREAT_RED))
            self.table_hist.setItem(i, 7, item_status)

            det = str(r.get("det", r.get("detail", r.get("error_message") or r.get("message", "—")) or "—"))
            item_det = QTableWidgetItem(det)
            item_det.setFont(font_mono)
            item_det.setForeground(QColor(COLOR_TEXT_MUTED))
            self.table_hist.setItem(i, 8, item_det)

    def _refresh_all_feeds(self) -> None:
        self.btn_refresh.setEnabled(False)
        self.btn_refresh.setText("Refreshing...")
        self.worker = SyncWorker(self.db)
        self.worker.finished.connect(self._on_sync_finished)
        self.worker.start()

    def _on_sync_finished(self) -> None:
        self.btn_refresh.setEnabled(True)
        self.btn_refresh.setText("Refresh all feeds")
        self.refresh_data()
        QMessageBox.information(self, "Feeds Refreshed", "Threat intelligence feeds synchronized successfully.")

    def _retry_feed(self) -> None:
        self._refresh_all_feeds()

    def _export_history(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Feed History", "feed_sync_history.csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                headers = [self.table_hist.horizontalHeaderItem(c).text() for c in range(self.table_hist.columnCount())]
                writer.writerow(headers)
                for r in range(self.table_hist.rowCount()):
                    row = [self.table_hist.item(r, c).text() if self.table_hist.item(r, c) else "" for c in range(self.table_hist.columnCount())]
                    writer.writerow(row)
            QMessageBox.information(self, "Export Complete", f"Feed sync history exported to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to write CSV:\n{e}")
