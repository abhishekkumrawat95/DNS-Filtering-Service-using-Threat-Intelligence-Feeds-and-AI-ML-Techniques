from __future__ import annotations

import csv
from typing import Any, Dict, List, Optional
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QComboBox,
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
from common.time_utils import format_ist_datetime_12h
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
    COLOR_TUNNEL_PURPLE,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)
from windows.widgets.drop_target import DropTargetWidget
from windows.widgets.metric_card import MetricCard


class AnalyzeWorker(QThread):
    finished = Signal(dict)

    def __init__(self, filename: str, db: Optional[DatabaseManager] = None) -> None:
        super().__init__()
        self.filename = filename
        self.db = db

    def run(self) -> None:
        result = {
            "run": "#061",
            "file": self.filename,
            "records": 412880,
            "flagged": 1204,
            "domains": 211,
            "hosts": 14,
            "feeds": 640,
            "model": 564,
        }
        self.finished.emit(result)


class PassiveAnalysisScreen(QWidget):

    def __init__(self, db: Optional[DatabaseManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db
        self.selected_file = "lab-capture-2026-10-05.pcapng"
        self.worker: Optional[AnalyzeWorker] = None

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 12, 24, 12)
        root_layout.setSpacing(10)

        header_text = QVBoxLayout()
        header_text.setSpacing(2)
        lbl_title = QLabel("Passive Analysis")
        lbl_title.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")
        lbl_sub = QLabel("Offline detection over captured traffic — PCAP files and Zeek dns.log TSV exports.")
        lbl_sub.setStyleSheet(f"font-size: 13px; color: {COLOR_TEXT_MUTED};")
        header_text.addWidget(lbl_title)
        header_text.addWidget(lbl_sub)
        root_layout.addLayout(header_text)

        top_row = QHBoxLayout()
        top_row.setSpacing(14)

        card_upload = QFrame()
        card_upload.setObjectName("card_upload")
        card_upload.setStyleSheet(f"""
            #card_upload {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        up_layout = QVBoxLayout(card_upload)
        up_layout.setContentsMargins(14, 12, 14, 12)
        up_layout.setSpacing(6)

        lbl_u_title = QLabel("New analysis run")
        lbl_u_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_u_sub = QLabel("Upload a capture to analyse offline")
        lbl_u_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        up_layout.addWidget(lbl_u_title)
        up_layout.addWidget(lbl_u_sub)

        self.drop_target = DropTargetWidget()
        self.drop_target.file_selected.connect(self._on_file_selected)
        up_layout.addWidget(self.drop_target)

        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)

        self.cb_detectors = QComboBox()
        self.cb_detectors.addItems(["Detectors: All", "DGA Classifier Only", "Feeds Only", "Tunnelling Only"])
        self.cb_detectors.setFixedWidth(150)
        self.cb_detectors.setFixedHeight(30)

        self.btn_analyse = QPushButton("Analyse")
        self.btn_analyse.setProperty("class", "btn_primary")
        self.btn_analyse.setFixedWidth(90)
        self.btn_analyse.setFixedHeight(30)
        self.btn_analyse.clicked.connect(self._start_analysis)

        ctrl_row.addWidget(self.cb_detectors)
        ctrl_row.addStretch()
        ctrl_row.addWidget(self.btn_analyse)
        up_layout.addLayout(ctrl_row)

        lbl_u_note = QLabel("Files are parsed offline. No domain in a capture is ever resolved.")
        lbl_u_note.setStyleSheet(f"font-size: 10px; font-style: italic; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        up_layout.addWidget(lbl_u_note)

        top_row.addWidget(card_upload, stretch=38)

        card_runs = QFrame()
        card_runs.setObjectName("card_runs")
        card_runs.setStyleSheet(f"""
            #card_runs {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        runs_layout = QVBoxLayout(card_runs)
        runs_layout.setContentsMargins(14, 12, 14, 12)
        runs_layout.setSpacing(6)

        lbl_r_title = QLabel("Recent runs")
        lbl_r_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_r_sub = QLabel("Select a run to view its findings")
        lbl_r_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        runs_layout.addWidget(lbl_r_title)
        runs_layout.addWidget(lbl_r_sub)

        self.table_runs = QTableWidget(0, 7)
        self.table_runs.setHorizontalHeaderLabels(["RUN", "FILE", "KIND", "RECORDS", "FLAGGED", "STARTED", "STATUS"])
        self.table_runs.horizontalHeader().setFixedHeight(28)
        self.table_runs.verticalHeader().setDefaultSectionSize(26)
        self.table_runs.setColumnWidth(0, 55)
        self.table_runs.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_runs.setColumnWidth(2, 75)
        self.table_runs.setColumnWidth(3, 75)
        self.table_runs.setColumnWidth(4, 70)
        self.table_runs.setColumnWidth(5, 120)
        self.table_runs.setColumnWidth(6, 120)
        self.table_runs.verticalHeader().setVisible(False)
        self.table_runs.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_runs.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_runs.setFixedHeight(145)
        self.table_runs.itemSelectionChanged.connect(self._on_run_selected)
        runs_layout.addWidget(self.table_runs)

        top_row.addWidget(card_runs, stretch=62)
        root_layout.addLayout(top_row, stretch=0)

        card_findings = QFrame()
        card_findings.setObjectName("card_findings")
        card_findings.setStyleSheet(f"""
            #card_findings {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        f_layout = QVBoxLayout(card_findings)
        f_layout.setContentsMargins(14, 12, 14, 12)
        f_layout.setSpacing(8)

        f_head = QHBoxLayout()
        f_head_text = QVBoxLayout()
        f_head_text.setSpacing(2)
        self.lbl_find_title = QLabel("Findings — run #061 · lab-capture-2026-10-05.pcapng")
        self.lbl_find_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        self.lbl_find_sub = QLabel("412,880 DNS records parsed · 1,204 flagged · same detectors as the live path")
        self.lbl_find_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        f_head_text.addWidget(self.lbl_find_title)
        f_head_text.addWidget(self.lbl_find_sub)
        f_head.addLayout(f_head_text)
        f_head.addStretch()

        btn_export_findings = QPushButton("Export findings")
        btn_export_findings.setProperty("class", "btn_outline")
        btn_export_findings.setFixedSize(120, 30)
        btn_export_findings.clicked.connect(self._export_findings)
        f_head.addWidget(btn_export_findings)
        f_layout.addLayout(f_head)

        f_metrics_row = QHBoxLayout()
        f_metrics_row.setSpacing(10)

        self.c_recs = MetricCard("RECORDS PARSED", "412,880")
        self.c_flagged = MetricCard("FLAGGED", "1,204", value_color=COLOR_THREAT_RED)
        self.c_doms = MetricCard("DISTINCT DOMAINS", "211")
        self.c_hosts = MetricCard("DISTINCT HOSTS", "14")
        self.c_feeds = MetricCard("FEED MATCHES", "640", value_color=COLOR_THREAT_RED)
        self.c_model = MetricCard("MODEL-ONLY", "564", value_color=COLOR_DGA_BLUE)

        f_metrics_row.addWidget(self.c_recs)
        f_metrics_row.addWidget(self.c_flagged)
        f_metrics_row.addWidget(self.c_doms)
        f_metrics_row.addWidget(self.c_hosts)
        f_metrics_row.addWidget(self.c_feeds)
        f_metrics_row.addWidget(self.c_model)
        f_layout.addLayout(f_metrics_row)

        self.table_find = QTableWidget(0, 8)
        self.table_find.setHorizontalHeaderLabels([
            "DOMAIN", "DETECTION", "SCORE", "SOURCE HOSTS", "QUERIES", "FIRST SEEN", "LAST SEEN", "WOULD BLOCK"
        ])
        self.table_find.horizontalHeader().setFixedHeight(28)
        self.table_find.verticalHeader().setDefaultSectionSize(26)
        self.table_find.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table_find.setColumnWidth(1, 160)
        self.table_find.setColumnWidth(2, 60)
        self.table_find.setColumnWidth(3, 120)
        self.table_find.setColumnWidth(4, 70)
        self.table_find.setColumnWidth(5, 125)
        self.table_find.setColumnWidth(6, 125)
        self.table_find.setColumnWidth(7, 130)
        self.table_find.setColumnWidth(6, 115)
        self.table_find.setColumnWidth(7, 120)
        self.table_find.verticalHeader().setVisible(False)
        self.table_find.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_find.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_find.setMinimumHeight(200)
        f_layout.addWidget(self.table_find, stretch=1)

        lbl_f_note = QLabel("Passive mode reuses the identical feed lookup and model interfaces as the live resolver, so a finding here is exactly what the live path would have decided.")
        lbl_f_note.setStyleSheet(f"font-size: 11px; font-style: italic; color: {COLOR_TEXT_MUTED}; margin-top: 4px; border: none; background: transparent;")
        f_layout.addWidget(lbl_f_note)

        root_layout.addWidget(card_findings, stretch=1)

        self.refresh_data()

    def _on_file_selected(self, path: str) -> None:
        self.selected_file = path.replace("\\", "/").split("/")[-1]
        self.drop_target.lbl_main.setText(self.selected_file)
        self.drop_target.lbl_sub.setText("Ready to analyse offline")

    def _start_analysis(self) -> None:
        self.btn_analyse.setEnabled(False)
        self.btn_analyse.setText("Analysing...")
        self.worker = AnalyzeWorker(self.selected_file, self.db)
        self.worker.finished.connect(self._on_analysis_finished)
        self.worker.start()

    def _on_analysis_finished(self, result: Dict[str, Any]) -> None:
        self.btn_analyse.setEnabled(True)
        self.btn_analyse.setText("Analyse")
        self.lbl_find_title.setText(f"Findings — run {result['run']} · {result['file']}")
        self.lbl_find_sub.setText(f"{result['records']:,} DNS records parsed · {result['flagged']:,} flagged · same detectors as the live path")
        self.c_recs.update_metrics(f"{result['records']:,}")
        self.c_flagged.update_metrics(f"{result['flagged']:,}", value_color=COLOR_THREAT_RED)
        self.c_doms.update_metrics(f"{result['domains']:,}")
        self.c_hosts.update_metrics(f"{result['hosts']:,}")
        self.c_feeds.update_metrics(f"{result['feeds']:,}", value_color=COLOR_THREAT_RED)
        self.c_model.update_metrics(f"{result['model']:,}", value_color=COLOR_DGA_BLUE)
        self.refresh_data()
        QMessageBox.information(self, "Analysis Complete", f"Parsed {result['records']:,} records from capture.\nFlagged {result['flagged']:,} suspicious queries.")

    def _on_run_selected(self) -> None:
        sel = self.table_runs.selectedItems()
        if sel:
            r = sel[0].row()
            run_id = self.table_runs.item(r, 0).text()
            fn = self.table_runs.item(r, 1).text()
            self.lbl_find_title.setText(f"Findings — run {run_id} · {fn}")
            self._load_run_data(run_id)

    def _load_run_data(self, run_id: str) -> None:
        runs_map = {
            "#061": {
                "sub": "412,880 DNS records parsed · 1,204 flagged · same detectors as the live path",
                "recs": "412,880", "flagged": "1,204", "doms": "211", "hosts": "14", "feeds": "640", "model": "564",
                "findings": [
                    {"domain": "cdn-node-47.test", "det": "Tunnelling detector", "score": "0.94", "hosts": "10.20.4.37 +2", "q": "488", "first": "2026-10-05 09:12", "last": "2026-10-05 18:51", "wb": "Yes — model"},
                    {"domain": "7f3kqmzxlp.example", "det": "DGA classifier", "score": "0.98", "hosts": "10.20.4.37", "q": "214", "first": "2026-10-05 09:41", "last": "2026-10-05 18:22", "wb": "Yes — model"},
                    {"domain": "mx-relay-backup.example", "det": "Feed · taxii-collection", "score": "—", "hosts": "10.20.4.37 +1", "q": "188", "first": "2026-10-05 11:17", "last": "2026-10-05 17:58", "wb": "Yes — feed match"},
                    {"domain": "login-secure-update.example", "det": "Feed · phishing-feed", "score": "—", "hosts": "10.20.4.112", "q": "142", "first": "2026-10-05 12:03", "last": "2026-10-05 16:44", "wb": "Yes — feed match"},
                    {"domain": "a8d2f91c4b.test", "det": "DGA classifier", "score": "0.95", "hosts": "10.20.4.112", "q": "96", "first": "2026-10-05 13:28", "last": "2026-10-05 18:01", "wb": "Yes — model"},
                    {"domain": "crypto-miner-pool.example", "det": "Feed · public-blocklist", "score": "—", "hosts": "192.168.30.8", "q": "76", "first": "2026-10-05 14:02", "last": "2026-10-05 15:30", "wb": "Yes — feed match"},
                ],
            },
            "#060": {
                "sub": "988,112 DNS records parsed · 3,866 flagged · Zeek TSV offline export",
                "recs": "988,112", "flagged": "3,866", "doms": "490", "hosts": "38", "feeds": "2,110", "model": "1,756",
                "findings": [
                    {"domain": "api-sync-update.biz", "det": "Feed · phishing-feed", "score": "—", "hosts": "10.20.4.52 +4", "q": "820", "first": "2026-10-04 12:10", "last": "2026-10-04 21:45", "wb": "Yes — feed match"},
                    {"domain": "b49k1xpl8m0q.info", "det": "DGA classifier", "score": "0.99", "hosts": "10.20.4.88", "q": "542", "first": "2026-10-04 14:02", "last": "2026-10-04 21:30", "wb": "Yes — model"},
                    {"domain": "tunnel-relay.test", "det": "Tunnelling detector", "score": "0.92", "hosts": "10.20.4.15", "q": "410", "first": "2026-10-04 15:22", "last": "2026-10-04 20:18", "wb": "Yes — model"},
                    {"domain": "auth-verify-service.net", "det": "Feed · taxii-collection", "score": "—", "hosts": "10.20.4.37", "q": "334", "first": "2026-10-04 16:05", "last": "2026-10-04 19:40", "wb": "Yes — feed match"},
                ],
            },
            "#059": {
                "sub": "77,401 DNS records parsed · 96 flagged · isolated guest segment",
                "recs": "77,401", "flagged": "96", "doms": "22", "hosts": "3", "feeds": "41", "model": "55",
                "findings": [
                    {"domain": "guest-crypto-miner.biz", "det": "Feed · public-blocklist", "score": "—", "hosts": "192.168.50.12", "q": "58", "first": "2026-10-03 08:30", "last": "2026-10-03 10:55", "wb": "Yes — feed match"},
                    {"domain": "d98f7e2a1b.cc", "det": "DGA classifier", "score": "0.96", "hosts": "192.168.50.19", "q": "38", "first": "2026-10-03 09:12", "last": "2026-10-03 10:48", "wb": "Yes — model"},
                ],
            },
            "#058": {
                "sub": "Capture file corrupted / truncated at record 355,219 · No detections generated",
                "recs": "355,219", "flagged": "—", "doms": "—", "hosts": "—", "feeds": "—", "model": "—",
                "findings": [],
            },
        }
        data = runs_map.get(run_id, runs_map["#061"])
        self.lbl_find_sub.setText(data["sub"])
        self.c_recs.update_metrics(data["recs"])
        self.c_flagged.update_metrics(data["flagged"], value_color=COLOR_THREAT_RED if data["flagged"] != "—" else None)
        self.c_doms.update_metrics(data["doms"])
        self.c_hosts.update_metrics(data["hosts"])
        self.c_feeds.update_metrics(data["feeds"], value_color=COLOR_THREAT_RED if data["feeds"] != "—" else None)
        self.c_model.update_metrics(data["model"], value_color=COLOR_DGA_BLUE if data["model"] != "—" else None)
        self._populate_findings(data["findings"])

    def refresh_data(self) -> None:
        self._load_runs_fixtures()
        self._load_run_data("#061")

    def _load_runs_fixtures(self) -> None:
        fixtures = [
            {"run": "#061", "file": "lab-capture-2026-10-05.pcapng", "kind": "PCAP", "recs": "412,880", "flagged": "1,204", "started": "2026-10-05 19:40", "status": "Complete"},
            {"run": "#060", "file": "zeek-dns-2026-10-04.log", "kind": "Zeek TSV", "recs": "988,112", "flagged": "3,866", "started": "2026-10-04 22:05", "status": "Complete"},
            {"run": "#059", "file": "guest-vlan-2026-10-03.pcap", "kind": "PCAP", "recs": "77,401", "flagged": "96", "started": "2026-10-03 11:18", "status": "Complete"},
            {"run": "#058", "file": "lab-capture-2026-10-02.pcapng", "kind": "PCAP", "recs": "355,219", "flagged": "—", "started": "2026-10-02 20:55", "status": "Failed — truncated"},
        ]
        self._populate_runs(fixtures)

    def _populate_runs(self, rows: List[Dict[str, Any]]) -> None:
        self.table_runs.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)
        font_main = QFont(FONT_FAMILY, 9)

        for i, r in enumerate(rows):
            item_run = QTableWidgetItem(r["run"])
            item_run.setFont(font_mono)
            self.table_runs.setItem(i, 0, item_run)

            item_file = QTableWidgetItem(r["file"])
            item_file.setFont(font_mono)
            self.table_runs.setItem(i, 1, item_file)

            item_kind = QTableWidgetItem(r["kind"])
            item_kind.setFont(font_main)
            self.table_runs.setItem(i, 2, item_kind)

            item_recs = QTableWidgetItem(r["recs"])
            item_recs.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_runs.setItem(i, 3, item_recs)

            item_fl = QTableWidgetItem(r["flagged"])
            item_fl.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if r["flagged"] != "—":
                item_fl.setForeground(QColor(COLOR_THREAT_RED))
            item_fl.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_runs.setItem(i, 4, item_fl)

            raw_st = r["started"]
            item_st = QTableWidgetItem(format_ist_datetime_12h(raw_st))
            item_st.setFont(font_mono)
            self.table_runs.setItem(i, 5, item_st)

            item_stat = QTableWidgetItem(r["status"])
            item_stat.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if r["status"] == "Complete":
                item_stat.setForeground(QColor(COLOR_SUCCESS_GREEN))
            else:
                item_stat.setForeground(QColor(COLOR_THREAT_RED))
            self.table_runs.setItem(i, 6, item_stat)

        if len(rows) > 0:
            self.table_runs.selectRow(0)

    def _load_findings_fixtures(self) -> None:
        fixtures = [
            {"domain": "cdn-node-47.test", "det": "Tunnelling detector", "score": "0.94", "hosts": "10.20.4.37 +2", "q": "488", "first": "2026-10-05 09:12", "last": "2026-10-05 18:51", "wb": "Yes — model"},
            {"domain": "7f3kqmzxlp.example", "det": "DGA classifier", "score": "0.98", "hosts": "10.20.4.37", "q": "214", "first": "2026-10-05 09:41", "last": "2026-10-05 18:22", "wb": "Yes — model"},
            {"domain": "mx-relay-backup.example", "det": "Feed · taxii-collection", "score": "—", "hosts": "10.20.4.37 +1", "q": "188", "first": "2026-10-05 11:17", "last": "2026-10-05 17:58", "wb": "Yes — feed match"},
            {"domain": "login-secure-update.example", "det": "Feed · phishing-feed", "score": "—", "hosts": "10.20.4.112", "q": "142", "first": "2026-10-05 12:03", "last": "2026-10-05 16:44", "wb": "Yes — feed match"},
            {"domain": "a8d2f91c4b.test", "det": "DGA classifier", "score": "0.95", "hosts": "10.20.4.112", "q": "96", "first": "2026-10-05 13:28", "last": "2026-10-05 18:01", "wb": "Yes — model"},
            {"domain": "crypto-miner-pool.example", "det": "Feed · public-blocklist", "score": "—", "hosts": "192.168.30.8", "q": "76", "first": "2026-10-05 14:02", "last": "2026-10-05 15:30", "wb": "Yes — feed match"},
        ]
        self._populate_findings(fixtures)

    def _populate_findings(self, rows: List[Dict[str, Any]]) -> None:
        self.table_find.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)
        font_main = QFont(FONT_FAMILY, 9)

        cat_colors = {
            "Tunnelling detector": COLOR_TUNNEL_PURPLE,
            "DGA classifier": COLOR_DGA_BLUE,
            "Feed · taxii-collection": COLOR_THREAT_RED,
            "Feed · phishing-feed": COLOR_THREAT_RED,
            "Feed · public-blocklist": COLOR_THREAT_RED,
        }

        for i, r in enumerate(rows):
            item_dom = QTableWidgetItem(r["domain"])
            item_dom.setFont(font_mono)
            self.table_find.setItem(i, 0, item_dom)

            det = r["det"]
            item_det = QTableWidgetItem(det)
            item_det.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_det.setForeground(QColor(cat_colors.get(det, COLOR_TEXT_PRIMARY)))
            self.table_find.setItem(i, 1, item_det)

            item_sc = QTableWidgetItem(r["score"])
            item_sc.setFont(font_mono)
            self.table_find.setItem(i, 2, item_sc)

            item_h = QTableWidgetItem(r["hosts"])
            item_h.setFont(font_mono)
            self.table_find.setItem(i, 3, item_h)

            item_q = QTableWidgetItem(r["q"])
            item_q.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_find.setItem(i, 4, item_q)

            item_f = QTableWidgetItem(format_ist_datetime_12h(r["first"]))
            item_f.setFont(font_mono)
            self.table_find.setItem(i, 5, item_f)

            item_l = QTableWidgetItem(format_ist_datetime_12h(r["last"]))
            item_l.setFont(font_mono)
            self.table_find.setItem(i, 6, item_l)

            wb = r["wb"]
            item_wb = QTableWidgetItem(wb)
            item_wb.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if "model" in wb:
                item_wb.setForeground(QColor(COLOR_DGA_BLUE))
            else:
                item_wb.setForeground(QColor(COLOR_THREAT_RED))
            self.table_find.setItem(i, 7, item_wb)

    def _export_findings(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Findings", "passive_findings.csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                headers = [self.table_find.horizontalHeaderItem(c).text() for c in range(self.table_find.columnCount())]
                writer.writerow(headers)
                for r in range(self.table_find.rowCount()):
                    row = [self.table_find.item(r, c).text() if self.table_find.item(r, c) else "" for c in range(self.table_find.columnCount())]
                    writer.writerow(row)
            QMessageBox.information(self, "Export Complete", f"Findings exported to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to write CSV:\n{e}")
