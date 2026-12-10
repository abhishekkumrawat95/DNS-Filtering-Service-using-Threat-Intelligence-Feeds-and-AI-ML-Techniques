from __future__ import annotations

import math
from typing import Dict, List, Optional
from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget

from windows.styles import (
    COLOR_BORDER_LIGHT,
    COLOR_TEAL_PRIMARY,
    COLOR_TEAL_TINT,
    COLOR_TEXT_DIM,
    COLOR_TEXT_MUTED,
    COLOR_THREAT_RED,
    FONT_FAMILY,
)
from common.time_utils import format_ist_hour_bucket_12h


class TimeSeriesChartWidget(QWidget):

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(190)
        self.total_data: List[float] = [
            4200, 3100, 2400, 2000, 2300, 3400, 5200, 6800, 7600, 7400, 7000,
            7500, 7300, 7000, 6400, 5800, 5200, 5600, 6200, 5800, 4800, 4200, 3800, 3500
        ]
        self.blocked_data: List[float] = [
            180, 120, 100, 90, 110, 160, 240, 310, 390, 320, 300,
            340, 310, 280, 250, 230, 210, 310, 380, 290, 240, 210, 190, 170
        ]
        self.time_labels: List[str] = ["12:00 AM", "04:00 AM", "08:00 AM", "12:00 PM", "04:00 PM", "08:00 PM"]

    def set_data(self, buckets: List[Dict[str, float]], labels: Optional[List[str]] = None) -> None:
        if not buckets:
            return
        self.total_data = [float(b.get("total", 0)) for b in buckets]
        self.blocked_data = [float(b.get("blocked", 0)) for b in buckets]
        if labels:
            self.time_labels = labels
        elif len(buckets) >= 6:
            step = max(1, (len(buckets) - 1) // 5)
            self.time_labels = []
            for i in range(0, len(buckets), step):
                if len(self.time_labels) >= 6:
                    break
                b_str = str(buckets[i].get("hour_bucket", buckets[i].get("hour", "")))
                time_part = format_ist_hour_bucket_12h(b_str)
                self.time_labels.append(time_part)
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = float(self.width())
        h = float(self.height())

        pad_left = 52.0
        pad_right = 24.0
        pad_top = 32.0
        pad_bottom = 28.0

        plot_w = max(10.0, w - pad_left - pad_right)
        plot_h = max(10.0, h - pad_top - pad_bottom)

        painter.setFont(QFont(FONT_FAMILY, 9))
        legend_x = max(pad_left + 40.0, w - 210.0)
        painter.fillRect(int(legend_x), 10, 10, 10, QColor(COLOR_TEAL_PRIMARY))
        painter.setPen(QColor(COLOR_TEXT_MUTED))
        painter.drawText(int(legend_x + 15), 19, "Total queries")
        painter.fillRect(int(legend_x + 105), 10, 10, 10, QColor(COLOR_THREAT_RED))
        painter.drawText(int(legend_x + 120), 19, "Blocked")

        raw_max = max(self.total_data) if self.total_data else 10.0
        if raw_max <= 20:
            max_val = 20.0
        elif raw_max <= 50:
            max_val = 50.0
        elif raw_max <= 200:
            max_val = float(math.ceil(raw_max / 40.0) * 40.0)
        elif raw_max <= 1000:
            max_val = float(math.ceil(raw_max / 200.0) * 200.0)
        elif raw_max <= 5000:
            max_val = float(math.ceil(raw_max / 1000.0) * 1000.0)
        else:
            max_val = float(math.ceil(raw_max / 2000.0) * 2000.0)

        grid_pen = QPen(QColor(COLOR_BORDER_LIGHT), 1, Qt.SolidLine)
        axis_font = QFont(FONT_FAMILY, 8)
        painter.setFont(axis_font)

        y_steps = [0.0, 0.25, 0.5, 0.75, 1.0]
        for step in y_steps:
            val = step * max_val
            y_pos = pad_top + plot_h - (step * plot_h)
            painter.setPen(grid_pen)
            painter.drawLine(int(pad_left), int(y_pos), int(pad_left + plot_w), int(y_pos))

            if val >= 1000:
                label = f"{val/1000:.1f}k" if (val % 1000 != 0) else f"{int(val/1000)}k"
            else:
                label = f"{int(val)}"
            painter.setPen(QColor(COLOR_TEXT_DIM))
            painter.drawText(QRectF(0, y_pos - 8, pad_left - 8, 16), Qt.AlignRight | Qt.AlignVCenter, label)

        n = len(self.total_data)
        if n < 2:
            return

        dx = plot_w / (n - 1)

        total_path = QPainterPath()
        first_y = pad_top + plot_h - ((self.total_data[0] / max_val) * plot_h)
        total_path.moveTo(pad_left, first_y)

        for i in range(1, n):
            xi = pad_left + i * dx
            yi = pad_top + plot_h - ((self.total_data[i] / max_val) * plot_h)
            total_path.lineTo(xi, yi)

        area_path = QPainterPath(total_path)
        area_path.lineTo(pad_left + (n - 1) * dx, pad_top + plot_h)
        area_path.lineTo(pad_left, pad_top + plot_h)
        area_path.closeSubpath()

        area_gradient = QLinearGradient(0, pad_top, 0, pad_top + plot_h)
        area_gradient.setColorAt(0.0, QColor(COLOR_TEAL_TINT))
        area_gradient.setColorAt(1.0, QColor("#F8FCFC"))
        painter.fillPath(area_path, QBrush(area_gradient))

        painter.setPen(QPen(QColor(COLOR_TEAL_PRIMARY), 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        painter.drawPath(total_path)

        blocked_path = QPainterPath()
        first_b = min(max_val, self.blocked_data[0])
        first_by = pad_top + plot_h - ((first_b / max_val) * plot_h)
        blocked_path.moveTo(pad_left, first_by)

        for i in range(1, n):
            xi = pad_left + i * dx
            bi = min(max_val, self.blocked_data[i])
            by = pad_top + plot_h - ((bi / max_val) * plot_h)
            blocked_path.lineTo(xi, by)

        painter.setPen(QPen(QColor(COLOR_THREAT_RED), 2.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        painter.drawPath(blocked_path)

        painter.setBrush(QBrush(QColor(COLOR_THREAT_RED)))
        painter.setPen(Qt.NoPen)
        for i in range(n):
            if self.blocked_data[i] > 0:
                xi = pad_left + i * dx
                bi = min(max_val, self.blocked_data[i])
                by = pad_top + plot_h - ((bi / max_val) * plot_h)
                painter.drawEllipse(QPointF(xi, by), 3.0, 3.0)

        painter.setFont(QFont(FONT_FAMILY, 8))
        painter.setPen(QColor(COLOR_TEXT_DIM))
        num_x = len(self.time_labels)
        for idx, lbl in enumerate(self.time_labels):
            frac = idx / (num_x - 1) if num_x > 1 else 0
            x_pos = pad_left + frac * plot_w
            painter.drawText(QRectF(x_pos - 32, pad_top + plot_h + 6, 64, 16), Qt.AlignCenter, lbl)
