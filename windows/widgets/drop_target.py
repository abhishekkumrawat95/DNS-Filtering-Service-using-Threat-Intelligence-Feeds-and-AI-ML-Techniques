from __future__ import annotations

from typing import Optional
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import QFileDialog, QFrame, QLabel, QVBoxLayout, QWidget

from windows.styles import (
    COLOR_BORDER,
    COLOR_CARD_BG,
    COLOR_TEAL_PRIMARY,
    COLOR_TEAL_TINT,
    COLOR_TEXT_DIM,
    COLOR_TEXT_PRIMARY,
)


class DropTargetWidget(QFrame):

    file_selected = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setFixedHeight(115)
        self.setCursor(Qt.PointingHandCursor)

        self._normal_style = f"""
            DropTargetWidget {{
                background-color: #FAFCFD;
                border: 2px dashed #CBD5E1;
                border-radius: 8px;
            }}
            DropTargetWidget:hover {{
                border-color: {COLOR_TEAL_PRIMARY};
                background-color: {COLOR_TEAL_TINT};
            }}
            QLabel {{
                border: none;
                background: transparent;
            }}
        """
        self._hover_style = f"""
            DropTargetWidget {{
                background-color: {COLOR_TEAL_TINT};
                border: 2px dashed {COLOR_TEAL_PRIMARY};
                border-radius: 8px;
            }}
            QLabel {{
                border: none;
                background: transparent;
            }}
        """
        self.setStyleSheet(self._normal_style)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(4)

        self.lbl_main = QLabel("Drop a .pcap / .pcapng / Zeek dns.log here")
        self.lbl_main.setAlignment(Qt.AlignCenter)
        self.lbl_main.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {COLOR_TEXT_PRIMARY};")

        self.lbl_sub = QLabel("or click to browse · max 2 GB")
        self.lbl_sub.setAlignment(Qt.AlignCenter)
        self.lbl_sub.setStyleSheet(f"font-size: 11px; color: {COLOR_TEXT_DIM};")

        layout.addWidget(self.lbl_main)
        layout.addWidget(self.lbl_sub)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            path, _ = QFileDialog.getOpenFileName(
                self,
                "Select Capture File",
                "",
                "Capture Files (*.pcap *.pcapng *.log *.tsv);;All Files (*.*)",
            )
            if path:
                self.file_selected.emit(path)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            self.setStyleSheet(self._hover_style)
            event.acceptProposedAction()

    def dragLeaveEvent(self, event) -> None:
        self.setStyleSheet(self._normal_style)

    def dropEvent(self, event: QDropEvent) -> None:
        self.setStyleSheet(self._normal_style)
        urls = event.mimeData().urls()
        if urls:
            path = urls[0].toLocalFile()
            if path:
                self.file_selected.emit(path)
                event.acceptProposedAction()
