# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

hidden = []
for pkg in ("volatility3", "fastapi", "uvicorn", "starlette", "pydantic", "anyio",
            # lsass 凭据提取：pypykatz 及其依赖链（实测 import 会用到的第三方顶层模块）
            "pypykatz", "minikerberos", "minidump", "asn1crypto", "winacl",
            "unicrypto", "aiowinreg",
            # 文件选择对话框走 ctypes.wintypes；延迟 import，PyInstaller 扫不到，
            # 打包后 from ctypes import wintypes 直接失败 -> 双击无反应（静默退出）
            "ctypes.wintypes"):
    try:
        hidden += collect_submodules(pkg)
    except Exception:
        pass

# collect_submodules 内部要 import 每个子模块，unicrypto.backends.pycryptodomex 有循环 import
# 会抛 AttributeError，导致整包被跳过 → 运行时 ModuleNotFoundError。改用 walk_packages 枚举文件系统。
import pkgutil as _pkgutil
import importlib as _importlib


def _walk_modules(pkgname):
    try:
        pkg = _importlib.import_module(pkgname)
    except Exception:
        return []
    out = []
    for info in _pkgutil.walk_packages(getattr(pkg, "__path__", []), pkgname + "."):
        out.append(info.name)
    return out


for _p in ("unicrypto", "winacl", "minidump", "pypykatz", "minikerberos", "aiowinreg"):
    hidden += _walk_modules(_p)

# pypykatz 有运行时数据文件（模板 / json），编进 PYZ 后读不到，得按数据带上
for pkg in ("pypykatz", "minikerberos", "minidump", "winacl", "unicrypto"):
    try:
        datas_pkgs = collect_data_files(pkg)
    except Exception:
        datas_pkgs = []
    globals().setdefault("_extra_datas", []).extend(datas_pkgs)

import os as _os

datas = [("web", "web")] + globals().get("_extra_datas", [])
# 内置词表：rockyou.txt.gz（50.9 MB → 解压 133 MB / 1434 万条）
if _os.path.isdir("data"):
    datas.append(("data", "data"))
# Volatility 2.6 standalone：Vol3 读不了的老内核（XP/2003）和缺 .vmss 的
# VMware .vmem 都靠它兜底。15 MB，GPLv2，随包分发。
_vol2_exe = _os.path.join("vol2", "volatility_2.6_win64_standalone.exe")
if _os.path.isfile(_vol2_exe):
    datas.append((_vol2_exe, "vol2"))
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
