# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build definition for the CyberShield AI desktop app.

Build with ``.\\build_app.ps1`` or::

    python -m PyInstaller --noconfirm --clean CyberShieldAI.spec
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH)

# Read-only resources are unpacked next to the app at runtime (_MEIPASS).
datas = [
    (str(ROOT / "frontend" / "dist"), "frontend/dist"),
    (str(ROOT / "data" / "synthetic_events.csv"), "data"),
    (str(ROOT / "data" / "sample_ai_era_events.csv"), "data"),
    (str(ROOT / "assets" / "cybershield.ico"), "assets"),
    (str(ROOT / "assets" / "cybershield.png"), "assets"),
]

# Native WebView2 window support (pywebview + pythonnet).
webview_datas, webview_binaries, webview_hidden = collect_all("webview")
pythonnet_datas, pythonnet_binaries, pythonnet_hidden = collect_all("pythonnet")
clr_datas, clr_binaries, clr_hidden = collect_all("clr_loader")

datas += webview_datas + pythonnet_datas + clr_datas
binaries = webview_binaries + pythonnet_binaries + clr_binaries

hiddenimports = (
    collect_submodules("uvicorn")
    + webview_hidden
    + pythonnet_hidden
    + clr_hidden
    + [
        "app",
        "app.main",
        "app.api.routes",
        "app.core.config",
        "app.db.session",
        "app.models",
        "app.models.event",
        "app.models.finding",
        "app.models.incident",
        "app.rules.base",
        "app.schemas",
        "app.services.ai",
        "app.services.detection",
        "app.services.normalization",
        "webview.platforms.winforms",
        "webview.platforms.edgechromium",
    ]
)

a = Analysis(
    ["desktop.py"],
    pathex=[str(ROOT / "backend")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CyberShieldAI",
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
    icon=str(ROOT / "assets" / "cybershield.ico"),
    version=str(ROOT / "assets" / "version_info.txt"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="CyberShieldAI",
)
