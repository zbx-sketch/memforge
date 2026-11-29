# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

hidden = []
for pkg in ("volatility3", "fastapi", "uvicorn", "starlette", "pydantic", "anyio"):
    try:
        hidden += collect_submodules(pkg)
    except Exception:
        pass

import os as _os

datas = [("web", "web")]
# 想一起打包 MemProcFS（注意 AGPL 分发义务）：设 MEMPROCFS_DIR 指向它的安装目录
_mp = _os.environ.get("MEMPROCFS_DIR", "")
if _mp and _os.path.isdir(_mp):
    datas.append((_mp, "MemProcFS"))
# 关键：Vol3 靠扫描目录 import 插件，PyInstaller 把 .py 编进 PYZ 后目录里没有文件，
# 会导致 "invalid choice windows.info (choose from )"，所以把源码一并作为数据带上
datas += collect_data_files("volatility3", include_py_files=True,
                            includes=["**/*.py", "**/*.json", "**/*.xz", "**/*.txt"])

a = Analysis(
    ["app.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "scipy", "PyQt5", "PIL", "yara"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True,
    name="MemForge", debug=False, bootloader_ignore_signals=False,
    strip=False, upx=False, console=True,
)
coll = COLLECT(
    exe, a.binaries, a.datas,
    strip=False, upx=False, name="MemForge",
)
