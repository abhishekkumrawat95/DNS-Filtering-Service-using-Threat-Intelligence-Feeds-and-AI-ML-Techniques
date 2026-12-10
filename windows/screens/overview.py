from __future__ import annotations

from typing import Any, Dict, List, Optional
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from storage.db import DatabaseManager
from windows.styles import (
    COLOR_BORDER,
    COLOR_CARD_BG,
    COLOR_DGA_BLUE,
    COLOR_POLICY_GOLD,
    COLOR_SUCCESS_GREEN,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    COLOR_TUNNEL_PURPLE,
    COLOR_WARNING_AMBER,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)
from windows.widgets.layer_breakdown import LayerBreakdownWidget
from windows.widgets.metric_card import MetricCard
from windows.widgets.time_series_chart import TimeSeriesChartWidget


class OverviewScreen(QWidget):

    navigate_to_query_log = Signal()
    navigate_to_source_ip = Signal(str)

    def __init__(self, db: Optional[DatabaseManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 12, 24, 12)
        root_layout.setSpacing(10)

        header_row = QHBoxLayout()
        header_text_box = QVBoxLayout()
        header_text_box.setSpacing(2)

        lbl_title = QLabel("Overview")
        lbl_title.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")
        lbl_sub = QLabel("Live posture of the resolver — traffic, blocks, indicators and feed health.")
        lbl_sub.setStyleSheet(f"font-size: 13px; color: {COLOR_TEXT_MUTED};")
        header_text_box.addWidget(lbl_title)
        header_text_box.addWidget(lbl_sub)

        header_row.addLayout(header_text_box)
        header_row.addStretch()

        self.cb_timeframe = QComboBox()
        self.cb_timeframe.addItems(["Last 24 hours", "Last 12 hours", "Last 7 days", "Today"])
        self.cb_timeframe.setFixedWidth(140)
        self.cb_timeframe.currentIndexChanged.connect(self.refresh_data)
        header_row.addWidget(self.cb_timeframe)
        root_layout.addLayout(header_row)

        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(12)

        self.card_total = MetricCard("TOTAL QUERIES", "128,430", "last 24 h")
        self.card_blocked = MetricCard("BLOCKED", "3,412", "2.66% of all queries", value_color=COLOR_THREAT_RED)
        self.card_sources = MetricCard("UNIQUE SOURCE IPS", "214", "18 with >1 block")
        self.card_indicators = MetricCard("ACTIVE INDICATORS", "1,284,771", "7,902 expired today")
        self.card_feeds = MetricCard("FEED HEALTH", "6 / 7", "1 feed degraded", value_color=COLOR_WARNING_AMBER)

        metrics_row.addWidget(self.card_total)
        metrics_row.addWidget(self.card_blocked)
        metrics_row.addWidget(self.card_sources)
        metrics_row.addWidget(self.card_indicators)
        metrics_row.addWidget(self.card_feeds)
        root_layout.addLayout(metrics_row)

        mid_row = QHBoxLayout()
        mid_row.setSpacing(14)

        card_chart = QFrame()
        card_chart.setObjectName("card_chart")
        card_chart.setStyleSheet(f"""
            #card_chart {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        chart_layout = QVBoxLayout(card_chart)
        chart_layout.setContentsMargins(14, 12, 14, 12)
        chart_layout.setSpacing(4)

        lbl_chart_title = QLabel("Queries and blocks over time")
        lbl_chart_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_chart_sub = QLabel("Hourly buckets · total queries (area) vs blocked (line)")
        lbl_chart_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")

        chart_layout.addWidget(lbl_chart_title)
        chart_layout.addWidget(lbl_chart_sub)

        self.chart_widget = TimeSeriesChartWidget()
        chart_layout.addWidget(self.chart_widget)
        mid_row.addWidget(card_chart, stretch=62)

        card_layers = QFrame()
        card_layers.setObjectName("card_layers")
        card_layers.setStyleSheet(f"""
            #card_layers {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        layer_layout = QVBoxLayout(card_layers)
        layer_layout.setContentsMargins(14, 12, 14, 12)
        layer_layout.setSpacing(4)

        lbl_layer_title = QLabel("Blocks by reason")
        lbl_layer_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_layer_sub = QLabel("Which layer made the decision")
        lbl_layer_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")

        layer_layout.addWidget(lbl_layer_title)
        layer_layout.addWidget(lbl_layer_sub)

        self.layer_breakdown = LayerBreakdownWidget()
        layer_layout.addWidget(self.layer_breakdown)
        mid_row.addWidget(card_layers, stretch=38)

        root_layout.addLayout(mid_row)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(14)

        card_domains = QFrame()
        card_domains.setObjectName("card_domains")
        card_domains.setStyleSheet(f"""
            #card_domains {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        dom_layout = QVBoxLayout(card_domains)
        dom_layout.setContentsMargins(14, 12, 14, 12)
        dom_layout.setSpacing(6)

        dom_head = QHBoxLayout()
        dom_head_text = QVBoxLayout()
        dom_head_text.setSpacing(2)
        lbl_dom_title = QLabel("Top blocked domains")
        lbl_dom_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_dom_sub = QLabel("Last 24 hours")
        lbl_dom_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        dom_head_text.addWidget(lbl_dom_title)
        dom_head_text.addWidget(lbl_dom_sub)
        dom_head.addLayout(dom_head_text)
        dom_head.addStretch()

        btn_view_all_doms = QPushButton("View all")
        btn_view_all_doms.setProperty("class", "btn_outline")
        btn_view_all_doms.clicked.connect(self.navigate_to_query_log.emit)
        dom_head.addWidget(btn_view_all_doms)
        dom_layout.addLayout(dom_head)

        self.table_domains = QTableWidget(0, 4)
        self.table_domains.setHorizontalHeaderLabels(["DOMAIN", "CATEGORY", "HITS", "DETECTED BY"])
        self.table_domains.horizontalHeader().setFixedHeight(28)
        self.table_domains.verticalHeader().setDefaultSectionSize(26)
        self.table_domains.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table_domains.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_domains.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_domains.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_domains.verticalHeader().setVisible(False)
        self.table_domains.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_domains.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_domains.setMinimumHeight(140)
        dom_layout.addWidget(self.table_domains)

        bottom_row.addWidget(card_domains, stretch=50)

        card_sources = QFrame()
        card_sources.setObjectName("card_sources")
        card_sources.setStyleSheet(f"""
            #card_sources {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        src_layout = QVBoxLayout(card_sources)
        src_layout.setContentsMargins(14, 12, 14, 12)
        src_layout.setSpacing(6)

        src_head = QHBoxLayout()
        src_head_text = QVBoxLayout()
        src_head_text.setSpacing(2)
        lbl_src_title = QLabel("Top source IPs by blocked queries")
        lbl_src_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        lbl_src_sub = QLabel("Click a row to attribute activity to a host")
        lbl_src_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        src_head_text.addWidget(lbl_src_title)
        src_head_text.addWidget(lbl_src_sub)
        src_head.addLayout(src_head_text)
        src_head.addStretch()

        btn_view_all_srcs = QPushButton("View all")
        btn_view_all_srcs.setProperty("class", "btn_outline")
        btn_view_all_srcs.clicked.connect(self.navigate_to_query_log.emit)
        src_head.addWidget(btn_view_all_srcs)
        src_layout.addLayout(src_head)

        self.table_sources = QTableWidget(0, 5)
        self.table_sources.setHorizontalHeaderLabels(["SOURCE IP", "HOSTNAME", "QUERIES", "BLOCKED", "RISK"])
        self.table_sources.horizontalHeader().setFixedHeight(28)
        self.table_sources.verticalHeader().setDefaultSectionSize(26)
        self.table_sources.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_sources.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_sources.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_sources.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_sources.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table_sources.verticalHeader().setVisible(False)
        self.table_sources.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_sources.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_sources.setMinimumHeight(140)
        self.table_sources.cellDoubleClicked.connect(self._on_source_ip_double_clicked)
        src_layout.addWidget(self.table_sources)

        bottom_row.addWidget(card_sources, stretch=50)
        root_layout.addLayout(bottom_row)

        self.refresh_data()

    def _on_source_ip_double_clicked(self, row: int, column: int) -> None:
        item = self.table_sources.item(row, 0)
        if item:
            ip = item.text().strip()
            self.navigate_to_source_ip.emit(ip)

    def refresh_data(self) -> None:
        if not self.db:
            self._load_wireframe_fixtures()
            return

        try:
            summary = self.db.get_system_summary()
            total_q = summary.get("total_queries", 0)
            blocked_q = summary.get("blocked_queries", 0)
            block_pct = (blocked_q / total_q * 100) if total_q > 0 else 0.0

            self.card_total.update_metrics(f"{total_q:,}", "last 24 h")
            self.card_blocked.update_metrics(f"{blocked_q:,}", f"{block_pct:.2f}% of all queries", COLOR_THREAT_RED)

            sources_cnt = summary.get("total_clients", summary.get("unique_source_ips", 1))
            infected_cnt = summary.get("infected_clients", 1)
            self.card_sources.update_metrics(f"{sources_cnt:,}", f"{infected_cnt} with >1 block")

            ind_cnt = summary.get("active_indicators", 7)
            self.card_indicators.update_metrics(f"{ind_cnt:,}", "0 expired today")

            feed_health = summary.get("feed_health", {})
            if feed_health:
                healthy_cnt = feed_health.get("healthy", 1)
                total_feeds = feed_health.get("total", 1)
            else:
                healthy_cnt = summary.get("active_feeds", 1)
                total_feeds = summary.get("active_feeds", 1)

            col = COLOR_SUCCESS_GREEN if healthy_cnt == total_feeds else COLOR_WARNING_AMBER
            feed_sub = "All feeds healthy" if healthy_cnt == total_feeds else f"{total_feeds - healthy_cnt} feed degraded"
            self.card_feeds.update_metrics(f"{healthy_cnt} / {total_feeds}", feed_sub, col)

            buckets = self.db.get_timeseries_stats(hours=24)
            if not any(b.get("total", 0) for b in buckets):
                buckets = self.db.get_timeseries_stats(hours=720)
            if buckets:
                self.chart_widget.set_data(buckets)

            reason_counts = self.db.get_blocks_by_reason(hours=24)
            if not any(reason_counts.values()):
                reason_counts = self.db.get_blocks_by_reason(hours=720)
            self.layer_breakdown.update_counts(reason_counts, blocked_q)

            top_doms = self.db.get_top_blocked_domains(limit=7, hours=24)
            if not top_doms:
                top_doms = self.db.get_top_blocked_domains(limit=7, hours=720)
            self._populate_domains_table(top_doms)

            top_srcs = self.db.get_top_source_ips(limit=7, hours=24)
            if not top_srcs:
                top_srcs = self.db.get_top_source_ips(limit=7, hours=720)
            self._populate_sources_table(top_srcs)

        except Exception as exc:
            logger.warning(f"Failed to query database for overview: {exc}")

    def _load_wireframe_fixtures(self) -> None:
        self.card_total.update_metrics("128,430", "last 24 h")
        self.card_blocked.update_metrics("3,412", "2.66% of all queries", COLOR_THREAT_RED)
        self.card_sources.update_metrics("214", "18 with >1 block")
        self.card_indicators.update_metrics("1,284,771", "7,902 expired today")
        self.card_feeds.update_metrics("6 / 7", "1 feed degraded", COLOR_WARNING_AMBER)
        self._load_domain_fixtures()
        self._load_sources_fixtures()

    def _load_domain_fixtures(self) -> None:
        fixtures = [
            {"domain": "7f3kqmzxlp.example", "category": "DGA", "hits": 412, "detected_by": "dga-classifier"},
            {"domain": "login-secure-update.example", "category": "Phishing", "hits": 388, "detected_by": "phishing-feed"},
            {"domain": "cdn-node-47.test", "category": "Tunnelling", "hits": 287, "detected_by": "tunnel-detector"},
            {"domain": "ads-tracker-9.example", "category": "Policy", "hits": 173, "detected_by": "local-policy"},
            {"domain": "mx-relay-backup.example", "category": "C2", "hits": 140, "detected_by": "taxii-collection"},
            {"domain": "a8d2f91c4b.test", "category": "DGA", "hits": 121, "detected_by": "dga-classifier"},
            {"domain": "p0rtal-signin.invalid", "category": "Phishing", "hits": 98, "detected_by": "phishing-feed"},
        ]
        self._populate_domains_table(fixtures)

    def _load_sources_fixtures(self) -> None:
        fixtures = [
            {"ip": "10.20.4.37", "hostname": "lab-win10-04", "queries": 8942, "blocked": 412, "risk": "High"},
            {"ip": "10.20.4.112", "hostname": "lab-win10-11", "queries": 6310, "blocked": 288, "risk": "High"},
            {"ip": "192.168.30.8", "hostname": "iot-cam-08", "queries": 4772, "blocked": 190, "risk": "Medium"},
            {"ip": "10.20.5.61", "hostname": "dev-ubuntu-02", "queries": 3998, "blocked": 97, "risk": "Medium"},
            {"ip": "192.168.30.21", "hostname": "printer-hall-1", "queries": 2145, "blocked": 23, "risk": "Low"},
            {"ip": "10.20.4.9", "hostname": "lab-win10-02", "queries": 1870, "blocked": 14, "risk": "Low"},
            {"ip": "10.20.6.44", "hostname": "unregistered", "queries": 1204, "blocked": 9, "risk": "Low"},
        ]
        self._populate_sources_table(fixtures)

    def _populate_domains_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table_domains.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)

        cat_colors = {
            "DGA": COLOR_DGA_BLUE,
            "Phishing": COLOR_THREAT_RED,
            "Tunnelling": COLOR_TUNNEL_PURPLE,
            "Policy": COLOR_POLICY_GOLD,
            "C2": COLOR_THREAT_RED,
        }

        for i, row in enumerate(rows):
            dom = row.get("domain", row.get("qname", ""))
            item_dom = QTableWidgetItem(dom)
            item_dom.setFont(font_mono)
            self.table_domains.setItem(i, 0, item_dom)

            cat = row.get("category", "DGA")
            item_cat = QTableWidgetItem(cat)
            item_cat.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_cat.setForeground(QColor(cat_colors.get(cat, COLOR_TEXT_PRIMARY)))
            self.table_domains.setItem(i, 1, item_cat)

            hits = row.get("hits", row.get("count", 0))
            item_hits = QTableWidgetItem(f"{hits:,}")
            item_hits.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_hits.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_domains.setItem(i, 2, item_hits)

            det = row.get("detected_by", "dga-classifier")
            item_det = QTableWidgetItem(det)
            item_det.setFont(font_mono)
            item_det.setForeground(QColor(COLOR_TEXT_MUTED))
            self.table_domains.setItem(i, 3, item_det)

    def _populate_sources_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table_sources.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)

        for i, row in enumerate(rows):
            ip = row.get("ip", row.get("client_ip", ""))
            item_ip = QTableWidgetItem(ip)
            item_ip.setFont(font_mono)
            self.table_sources.setItem(i, 0, item_ip)

            host = row.get("hostname", "unregistered")
            item_host = QTableWidgetItem(host)
            item_host.setFont(font_mono)
            item_host.setForeground(QColor(COLOR_TEXT_MUTED))
            self.table_sources.setItem(i, 1, item_host)

            q_cnt = row.get("queries", row.get("total", 0))
            item_q = QTableWidgetItem(f"{q_cnt:,}")
            item_q.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_sources.setItem(i, 2, item_q)

            blk_cnt = row.get("blocked", 0)
            item_blk = QTableWidgetItem(f"{blk_cnt:,}")
            item_blk.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if blk_cnt > 100:
                item_blk.setForeground(QColor(COLOR_THREAT_RED))
            item_blk.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table_sources.setItem(i, 3, item_blk)

            risk = row.get("risk", "Low")
            item_risk = QTableWidgetItem(risk)
            item_risk.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if risk == "High":
                item_risk.setForeground(QColor(COLOR_THREAT_RED))
            elif risk == "Medium":
                item_risk.setForeground(QColor(COLOR_WARNING_AMBER))
            else:
                item_risk.setForeground(QColor(COLOR_SUCCESS_GREEN))
            self.table_sources.setItem(i, 4, item_risk)
