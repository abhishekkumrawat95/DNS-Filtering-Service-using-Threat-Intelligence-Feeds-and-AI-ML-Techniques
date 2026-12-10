from __future__ import annotations

from typing import List, Optional
from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QWidget

from windows.styles import (
    COLOR_BORDER,
    COLOR_BORDER_LIGHT,
    COLOR_TEXT_DIM,
    COLOR_THREAT_RED,
    FONT_FAMILY,
)


class BarcodeTimelineWidget(QWidget):

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(58)
        self.ticks: List[float] = [
            0.03, 0.08, 0.09, 0.12, 0.20, 0.21, 0.22, 0.35,
            0.43, 0.45, 0.46, 0.57, 0.58, 0.64,
            0.71, 0.72, 0.725, 0.73, 0.735, 0.84, 0.92, 0.96
        ]

    def set_ticks(self, raw_ticks: List[Any]) -> None:
        norm_ticks: List[float] = []
        for t in raw_ticks:
            if isinstance(t, (int, float)):
                norm_ticks.append(float(t))
            elif isinstance(t, str):
                try:
                    if "T" in t:
                        time_part = t.split("T")[1][:8]
                    else:
                        time_part = t[:8]
                    parts = time_part.split(":")
                    if len(parts) >= 2:
                        h = int(parts[0])
                        m = int(parts[1])
                        s = int(parts[2]) if len(parts) > 2 else 0
                        sec = h * 3600 + m * 60 + s
                        norm_ticks.append(max(0.0, min(1.0, sec / 86400.0)))
                except Exception:
                    pass
        self.ticks = norm_ticks if norm_ticks else [0.1, 0.25, 0.4, 0.6, 0.75, 0.9]
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        pad_left = 20.0
        pad_right = 20.0
        axis_y = 28.0
        plot_w = max(10.0, w - pad_left - pad_right)

        painter.setPen(QPen(QColor(COLOR_BORDER), 1, Qt.SolidLine))
        painter.drawLine(int(pad_left), int(axis_y), int(pad_left + plot_w), int(axis_y))

        tick_pen = QPen(QColor(COLOR_THREAT_RED), 1.8, Qt.SolidLine)
        painter.setPen(tick_pen)

        for frac in self.ticks:
            x = pad_left + (frac * plot_w)
            painter.drawLine(int(x), int(axis_y - 12), int(x), int(axis_y + 4))

        labels = ["00:00", "06:00", "12:00", "18:00", "24:00"]
        painter.setFont(QFont(FONT_FAMILY, 8))
        painter.setPen(QColor(COLOR_TEXT_DIM))

        num_labels = len(labels)
        for i, lbl in enumerate(labels):
            frac = i / (num_labels - 1)
            x = pad_left + (frac * plot_w)
            rect = QRectF(x - 22, axis_y + 8, 44, 16)
            align = Qt.AlignLeft if i == 0 else (Qt.AlignRight if i == num_labels - 1 else Qt.AlignCenter)
            painter.drawText(rect, align, lbl)
