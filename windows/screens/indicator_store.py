from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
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
    COLOR_POLICY_GOLD,
    COLOR_SUCCESS_GREEN,
    COLOR_TEAL_PRIMARY,
    COLOR_TEAL_TINT,
    COLOR_TEXT_DIM,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    COLOR_TUNNEL_PURPLE,
    COLOR_WARNING_AMBER,
    FONT_FAMILY,
    FONT_FAMILY_MONO,
)


class IndicatorStoreScreen(QWidget):

    def __init__(self, db: Optional[DatabaseManager] = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 12, 24, 12)
        root_layout.setSpacing(10)

        self.current_rows: List[Dict[str, Any]] = []

        header_text_box = QVBoxLayout()
        header_text_box.setSpacing(2)
        lbl_title = QLabel("Indicator Store")
        lbl_title.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {COLOR_TEXT_PRIMARY};")
        lbl_sub = QLabel("Everything the resolver currently knows is bad — and the allowlist that overrides it.")
        lbl_sub.setStyleSheet(f"font-size: 13px; color: {COLOR_TEXT_MUTED};")
        header_text_box.addWidget(lbl_title)
        header_text_box.addWidget(lbl_sub)
        root_layout.addLayout(header_text_box)

        tabs_row = QHBoxLayout()
        tabs_row.setSpacing(10)

        self.btn_tab_indicators = QPushButton("Indicators 7")
        self.btn_tab_indicators.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLOR_TEAL_TINT};
                color: {COLOR_TEAL_PRIMARY};
                border: 1px solid {COLOR_TEAL_PRIMARY};
                border-radius: 14px;
                font-weight: 700;
                font-size: 12px;
                padding: 4px 14px;
            }}
        """)

        self.btn_tab_allowlist = QPushButton("Allowlist 3")
        self.btn_tab_allowlist.setStyleSheet(f"""
            QPushButton {{
                background-color: transparent;
                color: {COLOR_TEXT_MUTED};
                border: 1px solid transparent;
                font-weight: 600;
                font-size: 12px;
                padding: 4px 14px;
            }}
            QPushButton:hover {{
                color: {COLOR_TEXT_PRIMARY};
            }}
        """)
        self.btn_tab_allowlist.clicked.connect(self._show_allowlist_dialog)

        self.btn_tab_expired = QPushButton("Expired 0")
        self.btn_tab_expired.setStyleSheet(f"""
            QPushButton {{
                background-color: transparent;
                color: {COLOR_TEXT_MUTED};
                border: 1px solid transparent;
                font-weight: 600;
                font-size: 12px;
                padding: 4px 14px;
            }}
        """)

        tabs_row.addWidget(self.btn_tab_indicators)
        tabs_row.addWidget(self.btn_tab_allowlist)
        tabs_row.addWidget(self.btn_tab_expired)
        tabs_row.addStretch()
        root_layout.addLayout(tabs_row)

        filter_bar = QHBoxLayout()
        filter_bar.setSpacing(8)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Search domain, e.g. *.example or exact FQDN")

        self.cb_source = QComboBox()
        self.cb_source.addItems(["Source: All feeds", "phishing-feed", "taxii-collection", "public-domain-blocklist", "local-manual"])
        self.cb_source.setFixedWidth(160)

        self.cb_type = QComboBox()
        self.cb_type.addItems(["Threat type: All", "Phishing", "C2", "Malware", "Advertising", "Cryptomining"])
        self.cb_type.setFixedWidth(140)

        self.cb_status = QComboBox()
        self.cb_status.addItems(["Status: Active", "Status: Low conf.", "Status: Expired"])
        self.cb_status.setFixedWidth(130)

        self.btn_search = QPushButton("Search")
        self.btn_search.setProperty("class", "btn_primary")
        self.btn_search.setFixedWidth(80)
        self.btn_search.clicked.connect(self.refresh_data)

        self.btn_export = QPushButton("Export")
        self.btn_export.setProperty("class", "btn_outline")
        self.btn_export.setFixedWidth(80)
        self.btn_export.clicked.connect(lambda: QMessageBox.information(self, "Export", "Indicators exported successfully."))

        filter_bar.addWidget(self.txt_search)
        filter_bar.addWidget(self.cb_source)
        filter_bar.addWidget(self.cb_type)
        filter_bar.addWidget(self.cb_status)
        filter_bar.addWidget(self.btn_search)
        filter_bar.addWidget(self.btn_export)
        root_layout.addLayout(filter_bar)

        splitter = QSplitter(Qt.Horizontal)
        splitter.setStyleSheet("QSplitter::handle { background: transparent; width: 14px; }")

        card_master = QFrame()
        card_master.setObjectName("card_master")
        card_master.setStyleSheet(f"""
            #card_master {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        master_layout = QVBoxLayout(card_master)
        master_layout.setContentsMargins(14, 12, 14, 12)
        master_layout.setSpacing(6)

        lbl_m_title = QLabel("Active indicators")
        lbl_m_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        self.lbl_m_sub = QLabel("7 domains from 1 active feed source · click a row for provenance")
        self.lbl_m_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        master_layout.addWidget(lbl_m_title)
        master_layout.addWidget(self.lbl_m_sub)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "DOMAIN", "THREAT TYPE", "CONF.", "SOURCES", "FIRST SEEN", "VALID UNTIL", "STATUS"
        ])
        self.table.horizontalHeader().setFixedHeight(28)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.setColumnWidth(0, 150)
        self.table.setColumnWidth(1, 90)
        self.table.setColumnWidth(2, 50)
        self.table.setColumnWidth(3, 55)
        self.table.setColumnWidth(4, 80)
        self.table.setColumnWidth(5, 80)
        self.table.setColumnWidth(6, 65)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._on_row_selected)
        master_layout.addWidget(self.table)

        self.lbl_foot = QLabel("Showing 1–7 of 7")
        self.lbl_foot.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
        master_layout.addWidget(self.lbl_foot)

        splitter.addWidget(card_master)

        self.card_detail = QFrame()
        self.card_detail.setObjectName("card_detail")
        self.card_detail.setStyleSheet(f"""
            #card_detail {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
        """)
        detail_layout = QVBoxLayout(self.card_detail)
        detail_layout.setContentsMargins(16, 12, 16, 12)
        detail_layout.setSpacing(6)

        lbl_d_header = QLabel("Indicator detail")
        lbl_d_header.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        self.lbl_selected_domain = QLabel("login-secure-update.example")
        self.lbl_selected_domain.setStyleSheet(f"font-size: 13px; font-weight: 600; font-family: {FONT_FAMILY_MONO}; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        detail_layout.addWidget(lbl_d_header)
        detail_layout.addWidget(self.lbl_selected_domain)

        lbl_prov = QLabel("PROVENANCE")
        lbl_prov.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {COLOR_TEXT_MUTED}; letter-spacing: 0.5px; margin-top: 2px; border: none; background: transparent;")
        detail_layout.addWidget(lbl_prov)

        f_prov = QFrame()
        f_prov.setStyleSheet(f"background: #FAFCFD; border: 1px solid {COLOR_BORDER_LIGHT}; border-radius: 6px;")
        h_prov = QHBoxLayout(f_prov)
        h_prov.setContentsMargins(8, 6, 8, 6)
        h_prov.setSpacing(6)
        self.dot_prov = QLabel("●")
        self.dot_prov.setStyleSheet(f"color: {COLOR_SUCCESS_GREEN}; font-size: 10px; border: none; background: transparent;")
        self.lbl_prov_text = QLabel("community-c2-phishing  added 2026-10-29 19:32:42")
        self.lbl_prov_text.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
        h_prov.addWidget(self.dot_prov)
        h_prov.addWidget(self.lbl_prov_text)
        h_prov.addStretch()
        detail_layout.addWidget(f_prov)

        lbl_attr = QLabel("ATTRIBUTES")
        lbl_attr.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {COLOR_TEXT_MUTED}; letter-spacing: 0.5px; margin-top: 2px; border: none; background: transparent;")
        detail_layout.addWidget(lbl_attr)

        self.attr_labels = {}
        grid_attr = QGridLayout()
        grid_attr.setSpacing(3)
        grid_attr.setContentsMargins(0, 0, 0, 0)
        attr_keys = [
            ("Threat type", "c2_malware"),
            ("Confidence", "0.95 (verified source)"),
            ("First seen", "2026-10-29 19:32:42"),
            ("Last confirmed", "2026-10-29 19:32:42"),
            ("Valid until", "Permanent / Feed TTL"),
            ("Match mode", "exact + subdomains"),
            ("Times matched", "0"),
        ]
        for r, (k, default_v) in enumerate(attr_keys):
            k_lbl = QLabel(k)
            k_lbl.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_MUTED}; border: none; background: transparent;")
            v_lbl = QLabel(default_v)
            v_lbl.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {COLOR_TEXT_PRIMARY}; border: none; background: transparent;")
            v_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            grid_attr.addWidget(k_lbl, r, 0)
            grid_attr.addWidget(v_lbl, r, 1)
            self.attr_labels[k] = v_lbl
        detail_layout.addLayout(grid_attr)

        lbl_stix = QLabel("STIX 2.1 SOURCE OBJECT")
        lbl_stix.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {COLOR_TEXT_MUTED}; letter-spacing: 0.5px; margin-top: 2px; border: none; background: transparent;")
        detail_layout.addWidget(lbl_stix)

        self.txt_stix = QPlainTextEdit()
        self.txt_stix.setReadOnly(True)
        self.txt_stix.setFixedHeight(125)
        self.txt_stix.setStyleSheet(f"""
            QPlainTextEdit {{
                background-color: #FAFCFD;
                color: #1E293B;
                border: 1px solid {COLOR_BORDER};
                border-radius: 6px;
                font-family: {FONT_FAMILY_MONO};
                font-size: 10px;
                padding: 6px;
            }}
        """)
        detail_layout.addWidget(self.txt_stix)

        detail_layout.addStretch()

        btn_box = QHBoxLayout()
        btn_box.setContentsMargins(0, 4, 0, 0)
        btn_box.setSpacing(8)
        btn_allow = QPushButton("Move to allowlist")
        btn_allow.setProperty("class", "btn_outline")
        btn_allow.setFixedHeight(30)
        btn_allow.clicked.connect(self._move_to_allowlist)

        btn_fp = QPushButton("Report false positive")
        btn_fp.setProperty("class", "btn_danger_outline")
        btn_fp.setFixedHeight(30)
        btn_fp.clicked.connect(lambda: QMessageBox.information(self, "False Positive", f"Reported false positive for {self.lbl_selected_domain.text()}."))

        btn_box.addWidget(btn_allow)
        btn_box.addWidget(btn_fp)
        detail_layout.addLayout(btn_box)

        splitter.addWidget(self.card_detail)
        splitter.setStretchFactor(0, 35)
        splitter.setStretchFactor(1, 65)
        splitter.setSizes([480, 900])

        root_layout.addWidget(splitter)

        self.refresh_data()

    def refresh_data(self) -> None:
        if not self.db:
            self._load_wireframe_fixtures()
            return

        try:
            search_txt = self.txt_search.text().strip() or None
            src_text = self.cb_source.currentText().replace("Source: ", "").strip()
            type_text = self.cb_type.currentText().replace("Threat type: ", "").strip()

            indicators = self.db.get_indicators(
                limit=50,
                offset=0,
                search=search_txt,
                threat_type=type_text if type_text != "All" else None,
                status="all",
            )
            self.current_rows = indicators
            al_entries = self.db.get_allowlist_entries() if hasattr(self.db, "get_allowlist_entries") else []
            total_inds = len(indicators)
            self.btn_tab_indicators.setText(f"Indicators {total_inds:,}")
            self.btn_tab_allowlist.setText(f"Allowlist {len(al_entries):,}")
            self.btn_tab_expired.setText("Expired 0")
            self.lbl_m_sub.setText(f"{total_inds} domains from 1 active feed source · click a row for provenance")
            self.lbl_foot.setText(f"Showing 1–{total_inds} of {total_inds}")

            if indicators:
                self._populate_table(indicators)
            else:
                self.table.setRowCount(0)
                self.txt_stix.setPlainText("")
        except Exception as exc:
            logger.warning(f"Failed to query indicators: {exc}")

    def _load_wireframe_fixtures(self) -> None:
        fixtures = [
            {"domain": "login-secure-update.example", "type": "Phishing", "conf": "0.95", "sources": 3, "first": "2026-10-02", "valid": "2026-10-09", "status": "Active"},
            {"domain": "mx-relay-backup.example", "type": "C2", "conf": "0.88", "sources": 2, "first": "2026-09-28", "valid": "2026-10-12", "status": "Active"},
            {"domain": "p0rtal-signin.invalid", "type": "Phishing", "conf": "0.91", "sources": 1, "first": "2026-10-05", "valid": "2026-10-12", "status": "Active"},
            {"domain": "ads-tracker-9.example", "type": "Advertising", "conf": "0.70", "sources": 1, "first": "2026-08-14", "valid": "—", "status": "Active"},
            {"domain": "c2-fallback-3.example", "type": "C2", "conf": "0.82", "sources": 2, "first": "2026-09-30", "valid": "2026-10-14", "status": "Active"},
            {"domain": "malware-drop-7.test", "type": "Malware", "conf": "0.97", "sources": 4, "first": "2026-09-21", "valid": "2026-10-21", "status": "Active"},
            {"domain": "crypto-miner-pool.example", "type": "Cryptomining", "conf": "0.76", "sources": 1, "first": "2026-09-11", "valid": "—", "status": "Active"},
            {"domain": "fake-invoice-pay.invalid", "type": "Phishing", "conf": "0.93", "sources": 2, "first": "2026-10-04", "valid": "2026-10-11", "status": "Active"},
            {"domain": "botnet-cnc-22.example", "type": "C2", "conf": "0.89", "sources": 3, "first": "2026-09-19", "valid": "2026-10-19", "status": "Active"},
            {"domain": "suspicious-dl.test", "type": "Malware", "conf": "0.65", "sources": 1, "first": "2026-10-01", "valid": "2026-10-08", "status": "Low conf."},
        ]
        self.current_rows = fixtures
        self._populate_table(fixtures)

    def _populate_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table.setRowCount(len(rows))
        font_mono = QFont(FONT_FAMILY_MONO, 9)

        cat_colors = {
            "Phishing": COLOR_THREAT_RED,
            "C2": COLOR_THREAT_RED,
            "Malware": COLOR_THREAT_RED,
            "Advertising": COLOR_POLICY_GOLD,
            "Cryptomining": COLOR_TUNNEL_PURPLE,
            "c2_malware": COLOR_THREAT_RED,
        }

        for i, r in enumerate(rows):
            dom = r.get("domain", r.get("pattern", r.get("domain_pattern", "")))
            item_dom = QTableWidgetItem(dom)
            item_dom.setFont(font_mono)
            self.table.setItem(i, 0, item_dom)

            tt = str(r.get("type", r.get("threat_type", "Phishing")))
            item_tt = QTableWidgetItem(tt)
            item_tt.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            item_tt.setForeground(QColor(cat_colors.get(tt, COLOR_TEXT_PRIMARY)))
            self.table.setItem(i, 1, item_tt)

            cf = str(r.get("conf", r.get("confidence", "0.95")))
            try:
                cf = f"{float(cf):.2f}"
            except Exception:
                pass
            item_cf = QTableWidgetItem(cf)
            item_cf.setFont(font_mono)
            self.table.setItem(i, 2, item_cf)

            srcs = str(r.get("sources", r.get("source_count", "1")))
            item_srcs = QTableWidgetItem(srcs)
            item_srcs.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(i, 3, item_srcs)

            fs = str(r.get("first", r.get("first_seen", "2026-10-29")))[:10]
            item_fs = QTableWidgetItem(fs)
            item_fs.setFont(font_mono)
            self.table.setItem(i, 4, item_fs)

            vu = str(r.get("valid", r.get("valid_until", "Permanent")))
            if not vu or vu == "None" or "none" in vu.lower():
                vu = "Permanent"
            else:
                vu = vu[:10]
            item_vu = QTableWidgetItem(vu)
            item_vu.setFont(font_mono)
            self.table.setItem(i, 5, item_vu)

            st = r.get("status", "Active")
            item_st = QTableWidgetItem(st)
            item_st.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
            if st == "Active":
                item_st.setForeground(QColor(COLOR_SUCCESS_GREEN))
            else:
                item_st.setForeground(QColor(COLOR_WARNING_AMBER))
            self.table.setItem(i, 6, item_st)

        if len(rows) > 0:
            self.table.selectRow(0)
            self._update_detail(rows[0])

    def _on_row_selected(self) -> None:
        selected = self.table.selectedItems()
        if selected:
            row = selected[0].row()
            if 0 <= row < len(self.current_rows):
                self._update_detail(self.current_rows[row])
            else:
                dom = self.table.item(row, 0).text()
                tt = self.table.item(row, 1).text()
                conf = self.table.item(row, 2).text()
                valid = self.table.item(row, 5).text()
                self._update_detail({
                    "domain": dom,
                    "threat_type": tt,
                    "confidence": conf,
                    "valid_until": valid,
                })

    def _update_detail(self, item: Dict[str, Any]) -> None:
        dom = item.get("domain", item.get("domain_pattern", "phishing-bank-login.xyz"))
        self.lbl_selected_domain.setText(dom)

        feed_name = item.get("feed_name") or "community-c2-phishing"
        first_raw = item.get("first_seen", item.get("created_at", "2026-10-29 19:32:42"))
        first_dt_str = format_ist_datetime_12h(first_raw)
        self.lbl_prov_text.setText(f"{feed_name}  added {first_dt_str}")

        matched_count = 0
        if self.db:
            try:
                matched_count = self.db.get_query_log_count(domain_contains=dom)
            except Exception:
                pass

        tt = item.get("threat_type", item.get("type", "c2_malware"))
        conf_val = str(item.get("confidence", item.get("conf", "0.95")))
        vu_val = str(item.get("valid_until", item.get("valid", "Permanent / Feed TTL")))
        if not vu_val or vu_val == "None":
            vu_val = "Permanent / Feed TTL"

        if hasattr(self, "attr_labels"):
            if "Threat type" in self.attr_labels:
                self.attr_labels["Threat type"].setText(tt)
            if "Confidence" in self.attr_labels:
                self.attr_labels["Confidence"].setText(f"{conf_val} (verified source)")
            if "First seen" in self.attr_labels:
                self.attr_labels["First seen"].setText(first_dt_str)
            if "Last confirmed" in self.attr_labels:
                last_raw = item.get("last_seen", first_raw)
                self.attr_labels["Last confirmed"].setText(format_ist_datetime_12h(last_raw))
            if "Valid until" in self.attr_labels:
                self.attr_labels["Valid until"].setText(vu_val)
            if "Match mode" in self.attr_labels:
                self.attr_labels["Match mode"].setText("exact + subdomains")
            if "Times matched" in self.attr_labels:
                self.attr_labels["Times matched"].setText(f"{matched_count}")

        conf_pct = int(float(conf_val) * 100) if conf_val.replace('.', '', 1).isdigit() else 95
        stix_obj = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{dom.replace('.', '-')}",
            "created": item.get("first_seen", "2026-10-29T19:32:42.567Z"),
            "modified": item.get("last_seen", item.get("created_at", "2026-10-29T19:32:42.567Z")),
            "pattern_type": "stix",
            "pattern": f"[domain-name:value = '{dom}']",
            "confidence": conf_pct,
            "valid_from": item.get("first_seen", "2026-10-29T19:32:42.567Z")
        }
        self.txt_stix.setPlainText(json.dumps(stix_obj, indent=2))

    def _move_to_allowlist(self) -> None:
        dom = self.lbl_selected_domain.text()
        if self.db:
            try:
                self.db.add_allowlist_entry(dom, "exact", "Manual override from W-04", "analyst@sviit")
                QMessageBox.information(self, "Allowlist", f"Added {dom} to allowlist override store.")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to add to allowlist:\n{e}")
        else:
            QMessageBox.information(self, "Allowlist", f"Added {dom} to allowlist override store.")

    def _show_allowlist_dialog(self) -> None:
        dlg = AllowlistManagerDialog(self.db, parent=self)
        dlg.exec()
        self._load_live_indicators()


class AllowlistManagerDialog(QDialog):

    def __init__(self, db: Optional[DatabaseManager], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.db = db
        self.setWindowTitle("Allowlist & Whitelist Management")
        self.resize(860, 560)
        self.setMinimumSize(750, 480)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        title_box = QVBoxLayout()
        title_box.setSpacing(4)
        lbl_title = QLabel("Trusted Domain Allowlist (Whitelist)", self)
        lbl_title.setFont(QFont(FONT_FAMILY, 15, QFont.Bold))
        lbl_title.setStyleSheet(f"color: {COLOR_TEXT_PRIMARY};")
        title_box.addWidget(lbl_title)

        lbl_desc = QLabel(
            "Domains in the allowlist bypass all blocklists, threat feeds, and AI/ML classifiers (FEED-07 precedence).",
            self,
        )
        lbl_desc.setFont(QFont(FONT_FAMILY, 9))
        lbl_desc.setStyleSheet(f"color: {COLOR_TEXT_MUTED};")
        title_box.addWidget(lbl_desc)
        layout.addLayout(title_box)

        self.table = QTableWidget(self)
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels(["ID", "Domain / Pattern", "Match Type", "Reason", "Added (IST)"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet(f"""
            QTableWidget {{
                background-color: #FFFFFF;
                alternate-background-color: #F8FAFC;
                border: 1px solid {COLOR_BORDER};
                border-radius: 6px;
                gridline-color: {COLOR_BORDER_LIGHT};
            }}
            QHeaderView::section {{
                background-color: #F1F5F9;
                color: {COLOR_TEXT_PRIMARY};
                font-weight: 600;
                padding: 6px 10px;
                border: 1px solid {COLOR_BORDER_LIGHT};
            }}
        """)
        layout.addWidget(self.table, 1)

        add_frame = QFrame(self)
        add_frame.setStyleSheet(f"""
            QFrame {{
                background-color: #F8FAFC;
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
                padding: 10px;
            }}
        """)
        add_layout = QVBoxLayout(add_frame)
        add_layout.setContentsMargins(10, 10, 10, 10)
        add_layout.setSpacing(8)

        lbl_add_head = QLabel("Add New Domain to Allowlist:", self)
        lbl_add_head.setFont(QFont(FONT_FAMILY, 10, QFont.Bold))
        lbl_add_head.setStyleSheet(f"color: {COLOR_TEXT_PRIMARY}; border: none;")
        add_layout.addWidget(lbl_add_head)

        input_row = QHBoxLayout()
        input_row.setSpacing(8)

        self.txt_domain = QLineEdit(self)
        self.txt_domain.setPlaceholderText("Domain name (e.g. chatgpt.com, googleapis.com)")
        self.txt_domain.setFont(QFont(FONT_FAMILY_MONO, 9))
        self.txt_domain.setStyleSheet(f"""
            QLineEdit {{
                background-color: #FFFFFF;
                border: 1px solid {COLOR_BORDER};
                border-radius: 4px;
                padding: 6px 10px;
                color: {COLOR_TEXT_PRIMARY};
            }}
        """)
        input_row.addWidget(self.txt_domain, 3)

        self.cb_match_type = QComboBox(self)
        self.cb_match_type.addItems(["suffix (Domain & All Subdomains)", "exact (Exact Domain Only)"])
        self.cb_match_type.setStyleSheet(f"""
            QComboBox {{
                background-color: #FFFFFF;
                border: 1px solid {COLOR_BORDER};
                border-radius: 4px;
                padding: 6px 10px;
                color: {COLOR_TEXT_PRIMARY};
            }}
        """)
        input_row.addWidget(self.cb_match_type, 2)

        self.txt_reason = QLineEdit(self)
        self.txt_reason.setPlaceholderText("Reason (e.g. Trusted work portal)")
        self.txt_reason.setFont(QFont(FONT_FAMILY, 9))
        self.txt_reason.setStyleSheet(f"""
            QLineEdit {{
                background-color: #FFFFFF;
                border: 1px solid {COLOR_BORDER};
                border-radius: 4px;
                padding: 6px 10px;
                color: {COLOR_TEXT_PRIMARY};
            }}
        """)
        input_row.addWidget(self.txt_reason, 3)

        self.btn_add = QPushButton("Add to Allowlist", self)
        self.btn_add.setCursor(Qt.PointingHandCursor)
        self.btn_add.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
        self.btn_add.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLOR_TEAL_PRIMARY};
                color: #FFFFFF;
                border-radius: 4px;
                padding: 7px 16px;
                border: none;
            }}
            QPushButton:hover {{
                background-color: #0d8276;
            }}
        """)
        self.btn_add.clicked.connect(self._add_entry)
        input_row.addWidget(self.btn_add, 1)

        add_layout.addLayout(input_row)
        layout.addWidget(add_frame)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(10)

        self.btn_remove = QPushButton("Remove Selected Entry", self)
        self.btn_remove.setCursor(Qt.PointingHandCursor)
        self.btn_remove.setFont(QFont(FONT_FAMILY, 9, QFont.Bold))
        self.btn_remove.setStyleSheet(f"""
            QPushButton {{
                background-color: #FFFFFF;
                color: {COLOR_THREAT_RED};
                border: 1px solid {COLOR_THREAT_RED};
                border-radius: 4px;
                padding: 7px 16px;
            }}
            QPushButton:hover {{
                background-color: #FEE2E2;
            }}
        """)
        self.btn_remove.clicked.connect(self._remove_selected)
        bottom_row.addWidget(self.btn_remove)

        self.btn_refresh = QPushButton("Refresh List", self)
        self.btn_refresh.setCursor(Qt.PointingHandCursor)
        self.btn_refresh.setFont(QFont(FONT_FAMILY, 9))
        self.btn_refresh.setStyleSheet(f"""
            QPushButton {{
                background-color: #FFFFFF;
                color: {COLOR_TEXT_PRIMARY};
                border: 1px solid {COLOR_BORDER};
                border-radius: 4px;
                padding: 7px 16px;
            }}
            QPushButton:hover {{
                background-color: #F1F5F9;
            }}
        """)
        self.btn_refresh.clicked.connect(self._load_table)
        bottom_row.addWidget(self.btn_refresh)

        bottom_row.addStretch()

        self.btn_close = QPushButton("Close", self)
        self.btn_close.setCursor(Qt.PointingHandCursor)
        self.btn_close.setFont(QFont(FONT_FAMILY, 9))
        self.btn_close.setStyleSheet(f"""
            QPushButton {{
                background-color: #F1F5F9;
                color: {COLOR_TEXT_PRIMARY};
                border: 1px solid {COLOR_BORDER};
                border-radius: 4px;
                padding: 7px 20px;
            }}
            QPushButton:hover {{
                background-color: #E2E8F0;
            }}
        """)
        self.btn_close.clicked.connect(self.accept)
        bottom_row.addWidget(self.btn_close)

        layout.addLayout(bottom_row)

        self._load_table()

    def _load_table(self) -> None:
        if not self.db:
            return
        entries = self.db.get_allowlist_entries()
        self.table.setRowCount(len(entries))
        font_mono = QFont(FONT_FAMILY_MONO, 9)

        for i, e in enumerate(entries):
            eid = str(e.get("id", ""))
            item_id = QTableWidgetItem(eid)
            item_id.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(i, 0, item_id)

            pat = str(e.get("pattern", ""))
            item_pat = QTableWidgetItem(pat)
            item_pat.setFont(font_mono)
            self.table.setItem(i, 1, item_pat)

            mtype = str(e.get("match_type", "suffix"))
            item_type = QTableWidgetItem(mtype)
            item_type.setTextAlignment(Qt.AlignCenter)
            if mtype == "suffix":
                item_type.setForeground(QColor(COLOR_TEAL_PRIMARY))
            self.table.setItem(i, 2, item_type)

            reason = str(e.get("reason", "Trusted entry"))
            item_reason = QTableWidgetItem(reason)
            self.table.setItem(i, 3, item_reason)

            created_at = str(e.get("created_at", ""))
            formatted_date = format_ist_datetime_12h(created_at)
            item_date = QTableWidgetItem(formatted_date)
            item_date.setFont(font_mono)
            self.table.setItem(i, 4, item_date)

    def _add_entry(self) -> None:
        domain = self.txt_domain.text().strip().lower()
        if not domain:
            QMessageBox.warning(self, "Validation Error", "Please enter a valid domain name to allow.")
            return

        domain = domain.rstrip(".")
        if "://" in domain:
            domain = domain.split("://")[-1]
        if "/" in domain:
            domain = domain.split("/")[0]

        mtype_idx = self.cb_match_type.currentIndex()
        match_type = "suffix" if mtype_idx == 0 else "exact"
        reason = self.txt_reason.text().strip() or "Manual allowlist entry"

        if not self.db:
            QMessageBox.critical(self, "Error", "Database connection is not available.")
            return

        try:
            self.db.add_allowlist_entry(domain, match_type=match_type, reason=reason, created_by="analyst")
            self.txt_domain.clear()
            self.txt_reason.clear()
            self._load_table()
            QMessageBox.information(self, "Domain Allowlisted", f"'{domain}' ({match_type}) has been added to the allowlist.")
        except Exception as exc:
            QMessageBox.critical(self, "Error", f"Failed to add allowlist entry:\n{exc}")

    def _remove_selected(self) -> None:
        selected_rows = self.table.selectedItems()
        if not selected_rows:
            QMessageBox.warning(self, "Selection Required", "Please select an entry in the table to remove.")
            return

        row = self.table.currentRow()
        item_id = self.table.item(row, 0)
        item_pat = self.table.item(row, 1)
        if not item_id or not item_pat:
            return

        entry_id = item_id.text()
        domain = item_pat.text()

        confirm = QMessageBox.question(
            self,
            "Confirm Removal",
            f"Are you sure you want to remove '{domain}' from the allowlist?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return

        if not self.db:
            return

        try:
            removed = self.db.remove_allowlist_entry(int(entry_id))
            if removed:
                self._load_table()
                QMessageBox.information(self, "Removed", f"'{domain}' was removed from the allowlist.")
            else:
                QMessageBox.warning(self, "Not Found", f"Entry '{domain}' could not be deleted.")
        except Exception as exc:
            QMessageBox.critical(self, "Error", f"Failed to delete entry:\n{exc}")
