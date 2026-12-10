from __future__ import annotations

from typing import Optional
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget

from windows.styles import (
    COLOR_BORDER,
    COLOR_CARD_BG,
    COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY,
)


class MetricCard(QFrame):

    def __init__(
        self,
        label: str,
        value: str,
        subtext: str = "",
        value_color: Optional[str] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setMinimumHeight(84)
        self.setFixedHeight(88)
        self.setStyleSheet(f"""
            QFrame {{
                background-color: {COLOR_CARD_BG};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
            }}
            QLabel {{
                border: none;
                background: transparent;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 8, 14, 8)
        layout.setSpacing(2)

        self.lbl_title = QLabel(label.upper())
        self.lbl_title.setStyleSheet(f"""
            font-size: 11px;
            font-weight: 700;
            color: {COLOR_TEXT_MUTED};
            letter-spacing: 0.5px;
            border: none;
            background: transparent;
        """)

        val_col = value_color if value_color else COLOR_TEXT_PRIMARY
        self.lbl_value = QLabel(value)
        self.lbl_value.setMinimumHeight(28)
        self.lbl_value.setStyleSheet(f"""
            font-size: 24px;
            font-weight: 700;
            color: {val_col};
            margin: 0px;
            padding: 0px;
            border: none;
            background: transparent;
        """)

        self.lbl_subtext = QLabel(subtext)
        self.lbl_subtext.setStyleSheet(f"""
            font-size: 11px;
            color: {COLOR_TEXT_MUTED};
            border: none;
            background: transparent;
        """)
        if not subtext:
            self.lbl_subtext.setVisible(False)

        layout.addWidget(self.lbl_title)
        layout.addWidget(self.lbl_value)
        layout.addWidget(self.lbl_subtext)
        layout.addStretch()

    def update_metrics(self, value: str, subtext: Optional[str] = None, value_color: Optional[str] = None) -> None:
        self.lbl_value.setText(value)
        if value_color:
            self.lbl_value.setStyleSheet(f"""
                font-size: 24px;
                font-weight: 700;
                color: {value_color};
                margin: 0px;
                padding: 0px;
                border: none;
                background: transparent;
            """)
        if subtext is not None:
            self.lbl_subtext.setText(subtext)
            self.lbl_subtext.setVisible(bool(subtext))
