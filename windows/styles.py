from __future__ import annotations

COLOR_CANVAS = "#F0F4F6"
COLOR_CANVAS_LEGACY = "#F8F6F0"
COLOR_CARD_BG = "#FFFFFF"
COLOR_TOPBAR_BG = "#FFFFFF"
COLOR_BORDER = "#DFE3EA"
COLOR_BORDER_LIGHT = "#E8EBF0"
COLOR_TEXT_PRIMARY = "#1D2A3A"
COLOR_NAVY_GRADIENT = "#2D3E53"
COLOR_TEXT_MUTED = "#596472"
COLOR_TEXT_DIM = "#8993A1"

COLOR_TEAL_PRIMARY = "#0FA3A3"
COLOR_TEAL_HOVER = "#0D8A8A"
COLOR_TEAL_TINT = "#DEF2F2"
COLOR_TEAL_LIGHT = "#D5EAEC"

COLOR_THREAT_RED = "#EF523D"
COLOR_RED_CORAL = "#F0523D"
COLOR_RED_TINT = "#FCE8E6"
COLOR_DGA_BLUE = "#3D7BE9"
COLOR_SKY_BLUE = "#3D7BEA"
COLOR_BLUE_TINT = "#EBF2FD"
COLOR_TUNNEL_PURPLE = "#7C3AED"
COLOR_PURPLE_TINT = "#F3E8FF"
COLOR_POLICY_GOLD = "#D97706"
COLOR_GOLD_TINT = "#FEF3C7"

COLOR_SUCCESS_GREEN = "#16A34A"
COLOR_GREEN_TINT = "#DEF0E7"
COLOR_WARNING_AMBER = "#D97706"
COLOR_AMBER_BG = "#F0ECD9"
COLOR_AMBER_BORDER = "#F2CD64"

FONT_FAMILY = "Segoe UI, Arial, sans-serif"
FONT_FAMILY_MONO = "Consolas, 'Courier New', monospace"

APPLICATION_STYLESHEET = f"""
/* Approved Presentation II Slide 06 Palette: #F8F6F0, #1E2A3A, #2D3E53, #0FA3A3, #F0523D, #3D7BEA */
QMainWindow, QWidget#central_widget {{
    background-color: {COLOR_CANVAS};
    color: {COLOR_TEXT_PRIMARY};
    font-family: {FONT_FAMILY};
}}

QLabel {{
    border: none;
    background: transparent;
}}

/* Top Navigation Bar */
QFrame#topbar {{
    background-color: {COLOR_TOPBAR_BG};
    border-bottom: 1px solid {COLOR_BORDER};
    padding: 0px 24px;
}}

QLabel#brand_title {{
    font-size: 15px;
    font-weight: 700;
    color: {COLOR_TEXT_PRIMARY};
    letter-spacing: -0.2px;
}}

QPushButton.nav_tab {{
    background: transparent;
    color: {COLOR_TEXT_MUTED};
    font-size: 13px;
    font-weight: 600;
    padding: 18px 14px;
    border: none;
    border-bottom: 3px solid transparent;
}}

QPushButton.nav_tab:hover {{
    color: {COLOR_TEXT_PRIMARY};
}}

QPushButton.nav_tab:checked {{
    color: {COLOR_TEXT_PRIMARY};
    font-weight: 700;
    border-bottom: 3px solid {COLOR_TEAL_PRIMARY};
}}

/* Surface Card Container */
QFrame.card {{
    background-color: {COLOR_CARD_BG};
    border: 1px solid {COLOR_BORDER};
    border-radius: 8px;
    padding: 16px;
}}

/* Screen Headers */
QLabel.screen_title {{
    font-size: 22px;
    font-weight: 700;
    color: {COLOR_TEXT_PRIMARY};
    margin: 0px;
    padding: 0px;
}}

QLabel.screen_subtitle {{
    font-size: 13px;
    color: {COLOR_TEXT_MUTED};
    margin-top: 2px;
    margin-bottom: 12px;
}}

/* Metric Card Elements */
QLabel.metric_label {{
    font-size: 11px;
    font-weight: 700;
    color: {COLOR_TEXT_MUTED};
    text-transform: uppercase;
    letter-spacing: 0.5px;
}}

QLabel.metric_value {{
    font-size: 26px;
    font-weight: 700;
    color: {COLOR_TEXT_PRIMARY};
}}

QLabel.metric_subtext {{
    font-size: 12px;
    color: {COLOR_TEXT_MUTED};
}}

/* Buttons */
QPushButton.btn_primary {{
    background-color: {COLOR_TEAL_PRIMARY};
    color: #FFFFFF;
    font-weight: 600;
    font-size: 13px;
    padding: 7px 16px;
    border-radius: 6px;
    border: none;
}}

QPushButton.btn_primary:hover {{
    background-color: {COLOR_TEAL_HOVER};
}}

QPushButton.btn_outline {{
    background-color: #FFFFFF;
    color: {COLOR_TEAL_PRIMARY};
    font-weight: 600;
    font-size: 13px;
    padding: 6px 14px;
    border-radius: 6px;
    border: 1px solid {COLOR_TEAL_PRIMARY};
}}

QPushButton.btn_outline:hover {{
    background-color: {COLOR_TEAL_TINT};
}}

QPushButton.btn_neutral {{
    background-color: #FFFFFF;
    color: {COLOR_TEXT_PRIMARY};
    font-weight: 600;
    font-size: 13px;
    padding: 6px 14px;
    border-radius: 6px;
    border: 1px solid {COLOR_BORDER};
}}

QPushButton.btn_neutral:hover {{
    background-color: #F8FAFC;
}}

QPushButton.btn_danger_outline {{
    background-color: #FFFFFF;
    color: {COLOR_THREAT_RED};
    font-weight: 600;
    font-size: 13px;
    padding: 6px 14px;
    border-radius: 6px;
    border: 1px solid {COLOR_THREAT_RED};
}}

QPushButton.btn_danger_outline:hover {{
    background-color: {COLOR_RED_TINT};
}}

/* Form Inputs & Dropdowns */
QLineEdit {{
    background-color: #FFFFFF;
    color: {COLOR_TEXT_PRIMARY};
    border: 1px solid {COLOR_BORDER};
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 13px;
}}

QLineEdit:focus {{
    border: 1px solid {COLOR_TEAL_PRIMARY};
}}

QComboBox {{
    background-color: #FFFFFF;
    color: {COLOR_TEXT_PRIMARY};
    border: 1px solid {COLOR_BORDER};
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 13px;
    min-height: 18px;
}}

QComboBox:focus {{
    border: 1px solid {COLOR_TEAL_PRIMARY};
}}

QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 20px;
    border-left: none;
}}

QComboBox QAbstractItemView {{
    background-color: #FFFFFF;
    color: {COLOR_TEXT_PRIMARY};
    border: 1px solid {COLOR_BORDER};
    selection-background-color: {COLOR_TEAL_TINT};
    selection-color: {COLOR_TEXT_PRIMARY};
    padding: 4px;
}}

/* Tables */
QTableWidget {{
    background-color: #FFFFFF;
    border: none;
    gridline-color: {COLOR_BORDER_LIGHT};
    color: {COLOR_TEXT_PRIMARY};
    font-size: 13px;
    selection-background-color: #F1F5F9;
    selection-color: {COLOR_TEXT_PRIMARY};
}}

QTableWidget::item {{
    padding: 8px 10px;
    border-bottom: 1px solid {COLOR_BORDER_LIGHT};
}}

QHeaderView::section {{
    background-color: #FFFFFF;
    color: {COLOR_TEXT_MUTED};
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.5px;
    border: none;
    border-bottom: 1px solid {COLOR_BORDER};
    padding: 8px 10px;
    text-align: left;
}}

/* ScrollBars */
QScrollBar:vertical {{
    border: none;
    background: #F1F5F9;
    width: 8px;
    border-radius: 4px;
}}

QScrollBar::handle:vertical {{
    background: #CBD5E1;
    min-height: 24px;
    border-radius: 4px;
}}

QScrollBar::handle:vertical:hover {{
    background: #94A3B8;
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}
"""
