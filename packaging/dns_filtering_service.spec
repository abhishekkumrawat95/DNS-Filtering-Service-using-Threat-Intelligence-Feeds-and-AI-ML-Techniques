"""
PyInstaller Multi-Binary Specification for DNS Filtering Service.

Produces:
1. dns_filter_gui.exe      (Windowed PySide6 Desktop GUI Shell)
2. dns_filter_service.exe  (Independent Background DNS Resolver & Web Dashboard)
3. dns_filter_watchdog.exe (Independent Watchdog Process)
4. dns_filter_recovery.exe (Windows Startup & Crash Recovery Helper)
"""
import os
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules

block_cipher = None
project_root = os.path.abspath(os.path.join(SPECPATH, ".."))

sklearn_datas, sklearn_binaries, sklearn_hidden = collect_all("sklearn")
joblib_datas, joblib_binaries, joblib_hidden = collect_all("joblib")

binaries = sklearn_binaries + joblib_binaries

datas = [
    (os.path.join(project_root, "dashboard", "templates"), os.path.join("dashboard", "templates")),
    (os.path.join(project_root, "detection", "models"), os.path.join("detection", "models")),
    (os.path.join(project_root, "assets"), "assets"),
] + collect_data_files("tzdata") + sklearn_datas + joblib_datas

if os.path.exists(os.path.join(project_root, "dns_filtering.db")):
    datas.append((os.path.join(project_root, "dns_filtering.db"), "."))

hidden_imports = [
    "tzdata",
    "dns",
    "dns.resolver",
    "dns.message",
    "dns.rcode",
    "dns.flags",
    "scipy",
    "sklearn",
    "sklearn.ensemble",
    "sklearn.ensemble._forest",
    "sklearn.tree",
    "sklearn.tree._classes",
    "sklearn.tree._tree",
    "joblib",
    "Flask",
    "PySide6",
    "PySide6.QtCore",
    "PySide6.QtGui",
    "PySide6.QtWidgets",
    "common",
    "common.domain",
    "common.models",
    "common.time_utils",
    "storage",
    "storage.db",
    "windows",
    "windows.styles",
    "windows.dns_manager",
    "windows.models",
    "windows.executor",
    "windows.watchdog",
    "windows.watchdog_process",
    "windows.startup_recovery",
    "windows.task_scheduler",
    "windows.gui",
    "windows.screens",
    "windows.screens.overview",
    "windows.screens.query_log",
    "windows.screens.source_attribution",
    "windows.screens.indicator_store",
    "windows.screens.threat_feeds",
    "windows.screens.passive_analysis",
    "windows.widgets",
    "windows.widgets.metric_card",
    "windows.widgets.activity_chart",
    "windows.widgets.reason_bars",
    "windows.widgets.barcode_timeline",
    "windows.widgets.drop_target",
] + sklearn_hidden + joblib_hidden

app_icon_path = os.path.join(project_root, "assets", "app_icon.ico")

a_gui = Analysis(
    [os.path.join(project_root, "windows", "gui.py")],
    pathex=[project_root],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz_gui = PYZ(a_gui.pure, a_gui.zipped_data, cipher=block_cipher)
exe_gui = EXE(
    pyz_gui,
    a_gui.scripts,
    [],
    exclude_binaries=True,
    name="dns_filter_gui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
    icon=app_icon_path,
)

a_srv = Analysis(
    [os.path.join(project_root, "service.py")],
    pathex=[project_root],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    cipher=block_cipher,
    noarchive=False,
)
pyz_srv = PYZ(a_srv.pure, a_srv.zipped_data, cipher=block_cipher)
exe_srv = EXE(
    pyz_srv,
    a_srv.scripts,
    [],
    exclude_binaries=True,
    name="dns_filter_service",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=app_icon_path,
)

a_wdg = Analysis(
    [os.path.join(project_root, "windows", "watchdog_process.py")],
    pathex=[project_root],
    binaries=[],
    datas=[],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    cipher=block_cipher,
    noarchive=False,
)
pyz_wdg = PYZ(a_wdg.pure, a_wdg.zipped_data, cipher=block_cipher)
exe_wdg = EXE(
    pyz_wdg,
    a_wdg.scripts,
    [],
    exclude_binaries=True,
    name="dns_filter_watchdog",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=app_icon_path,
)

a_rec = Analysis(
    [os.path.join(project_root, "windows", "startup_recovery.py")],
    pathex=[project_root],
    binaries=[],
    datas=[],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    cipher=block_cipher,
    noarchive=False,
)
pyz_rec = PYZ(a_rec.pure, a_rec.zipped_data, cipher=block_cipher)
exe_rec = EXE(
    pyz_rec,
    a_rec.scripts,
    [],
    exclude_binaries=True,
    name="dns_filter_recovery",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    uac_admin=True,
    icon=app_icon_path,
)

coll = COLLECT(
    exe_gui,
    a_gui.binaries,
    a_gui.zipfiles,
    a_gui.datas,
    exe_srv,
    a_srv.binaries,
    a_srv.zipfiles,
    a_srv.datas,
    exe_wdg,
    a_wdg.binaries,
    a_wdg.zipfiles,
    a_wdg.datas,
    exe_rec,
    a_rec.binaries,
    a_rec.zipfiles,
    a_rec.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="DNSFilteringService",
)
