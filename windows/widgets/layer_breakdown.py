from __future__ import annotations

from typing import Dict, Optional
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from windows.styles import (
    COLOR_BORDER_LIGHT,
    COLOR_DGA_BLUE,
    COLOR_POLICY_GOLD,
    COLOR_SUCCESS_GREEN,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
    COLOR_THREAT_RED,
    COLOR_TUNNEL_PURPLE,
)


class LayerBarItem(QWidget):

    def __init__(
        self,
        label: str,
        count: int,
        percent: int,
        color_hex: str,
        is_override: bool = False,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(0, 3, 0, 3)
        vbox.setSpacing(2)

        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)

        self.lbl_name = QLabel(label)
        self.lbl_name.setStyleSheet(f"font-size: 12px; color: {COLOR_TEXT_PRIMARY}; font-weight: 500;")

        val_col = COLOR_SUCCESS_GREEN if is_override else COLOR_TEXT_PRIMARY
        self.lbl_val = QLabel(f"{count:,}" if count else "0")
        self.lbl_val.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {val_col};")

        header.addWidget(self.lbl_name)
        header.addStretch()
        header.addWidget(self.lbl_val)
        vbox.addLayout(header)

        if not is_override:
            self.bar = QProgressBar()
            self.bar.setTextVisible(False)
            self.bar.setFixedHeight(7)
            self.bar.setRange(0, 100)
            self.bar.setValue(percent)
            self.bar.setStyleSheet(f"""
                QProgressBar {{
                    background-color: {COLOR_BORDER_LIGHT};
                    border: none;
                    border-radius: 3px;
                }}
                QProgressBar::chunk {{
                    background-color: {color_hex};
                    border-radius: 3px;
                }}
            """)
            vbox.addWidget(self.bar)

    def set_data(self, count: int, percent: int) -> None:
        self.lbl_val.setText(f"{count:,}")
        if hasattr(self, "bar"):
            self.bar.setValue(percent)


class LayerBreakdownWidget(QWidget):

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 6, 0, 0)
        layout.setSpacing(10)

        self.item_feed = LayerBarItem("Threat-intel feed / blocklist", 2140, 75, COLOR_THREAT_RED)
        self.item_dga = LayerBarItem("DGA classifier", 812, 35, COLOR_DGA_BLUE)
        self.item_tunnel = LayerBarItem("Tunnelling detector", 287, 18, COLOR_TUNNEL_PURPLE)
        self.item_policy = LayerBarItem("Local policy category", 173, 10, COLOR_POLICY_GOLD)
        self.item_allow = LayerBarItem("Allowlist overrides (allowed)", 46, 0, COLOR_SUCCESS_GREEN, is_override=True)

        layout.addWidget(self.item_feed)
        layout.addWidget(self.item_dga)
        layout.addWidget(self.item_tunnel)
        layout.addWidget(self.item_policy)
        layout.addWidget(self.item_allow)
        layout.addStretch()

    def update_counts(self, counts: Dict[str, int], total_blocked: int) -> None:
        tot = max(1, total_blocked)
        feed_cnt = counts.get("threat_feed", 0) + counts.get("feed_match", 0) + counts.get("blocklist", 0)
        dga_cnt = counts.get("dga_classifier", 0) + counts.get("dga", 0) + counts.get("dga_model", 0)
        tunnel_cnt = counts.get("tunnel_detector", 0) + counts.get("tunneling", 0) + counts.get("tunnel", 0)
        policy_cnt = counts.get("policy_block", 0) + counts.get("policy", 0)
        allow_cnt = counts.get("allowlist", 0) + counts.get("allowlist_overrides", 0)

        self.item_feed.set_data(feed_cnt, min(100, int((feed_cnt / tot) * 100)))
        self.item_dga.set_data(dga_cnt, min(100, int((dga_cnt / tot) * 100)))
        self.item_tunnel.set_data(tunnel_cnt, min(100, int((tunnel_cnt / tot) * 100)))
        self.item_policy.set_data(policy_cnt, min(100, int((policy_cnt / tot) * 100)))
        self.item_allow.set_data(allow_cnt, 0)
