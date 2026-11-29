"""MemProcFS 挂载视图：把内存镜像挂成盘符，像资源管理器一样翻文件。

只做「浏览 + 读取」，不做解析（解析交给 Vol3）。-forensic 0 是刻意的：
-forensic 1 会跑 NTFS MFT + timeline，2GB 镜像 40 分钟都跑不完，日常取证用不上。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time

def _bundled() -> list[str]:
    """打包后：MemProcFS 目录随 exe 一起分发，放在 _internal/MemProcFS 或 exe 同级。"""
    out = []
    for root in (getattr(sys, "_MEIPASS", None), os.path.dirname(sys.executable)):
        if root:
            out.append(os.path.join(root, "MemProcFS", "MemProcFS.exe"))
    return out


CANDIDATE_EXES = [
    os.environ.get("MEMFORGE_MEMPROCFS"),
    *_bundled(),
    os.path.join(os.getcwd(), "MemProcFS", "MemProcFS.exe"),
    r"C:\Tools\MemProcFS\MemProcFS.exe",
    r"D:\tools\MemProcFS\MemProcFS.exe",
]

# 只暴露这些顶层目录，避免把整盘都摊开（memprocfs 根目录还有 misc/registry 等）
ROOT_VIEW = ["pid", "name", "sys", "misc", "registry", "forensic"]


def find_exe() -> str | None:
    for c in CANDIDATE_EXES:
        if c and os.path.isfile(c):
            return c
    return shutil.which("MemProcFS.exe") or shutil.which("MemProcFS")


def _free_drive() -> str | None:
    for letter in "MNOPQRSTUVWXYZ":
        if not os.path.exists(letter + ":\\"):
            return letter + ":"
    return None


def _clean_env() -> dict:
    """只给 MemProcFS 白名单环境变量。

    PyInstaller 打包后父进程环境里有 PYTHONHOME/PYTHONPATH 一类变量，
    MemProcFS 自带 Python 插件解释器会因为它们跑去错误的根目录，
    报 ModuleNotFoundError: No module named 'encodings' 后直接退出。
    """
    keep = ("SYSTEMROOT", "SystemRoot", "windir", "PATH", "TEMP", "TMP",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "COMSPEC",
            "PATHEXT", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS")
    env = {k: os.environ[k] for k in keep if os.environ.get(k)}
    env.setdefault("PATH", "C:\\Windows\\System32;C:\\Windows")
    return env


class MemProcMounter:
    def __init__(self, image: str, exe: str | None = None, forensic: int = 0):
        self.image = image
        self.exe = exe or find_exe()
        self.forensic = forensic
        self.proc: subprocess.Popen | None = None
        self.drive: str | None = None
        self.log: list[str] = []
        self.lock = threading.Lock()
        self._reader: threading.Thread | None = None

    # ---------- 生命周期 ----------
    def status(self) -> dict:
        mounted = bool(self.drive and os.path.isdir(self.drive + "\\sys"))
        return {
            "available": bool(self.exe),
            "exe": self.exe,
            "mounted": mounted,
            "drive": self.drive,
            "pid": self.proc.pid if self.proc else None,
            "forensic": self.forensic,
            "log_tail": "".join(self.log[-12:]),
        }

    def start(self, wait: int = 90) -> dict:
        if not self.exe:
            return {"ok": False, "error": "未找到 MemProcFS.exe（可用环境变量 MEMFORGE_MEMPROCFS 指定）"}
        with self.lock:
            if self.drive and os.path.isdir(self.drive + "\\sys"):
                return {"ok": True, "drive": self.drive, "already": True}
            drive = _free_drive()
            if not drive:
                return {"ok": False, "error": "没有空闲盘符可用"}
            self.drive = drive
            # -disable-python：MemProcFS 会去链一个外部 Python 3 来做插件；
            # 打包环境下它找到的解释器不完整会直接 ModuleNotFoundError 退出。
            # 我们只用它的文件系统视图，插件子系统关掉最稳。
            argv = [self.exe, "-device", self.image, "-mount", drive,
                    "-forensic", str(self.forensic), "-disable-python"]
            try:
                self.proc = subprocess.Popen(
                    argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace",
                    env=_clean_env(), cwd=os.path.dirname(os.path.abspath(self.exe)),
                    creationflags=0x08000000)
            except OSError as exc:
                self.drive = None
                return {"ok": False, "error": f"启动 MemProcFS 失败：{exc}"}

        def pump():
            try:
                for line in self.proc.stdout:  # type: ignore[union-attr]
                    self.log.append(line)
                    del self.log[:-80]
            except Exception:  # noqa: BLE001
                pass

        self._reader = threading.Thread(target=pump, daemon=True)
        self._reader.start()

        # 等挂载就绪：sys\proc\proc.txt 出现才算真的好了
        probe = os.path.join(drive + "\\", "sys", "proc", "proc.txt")
        deadline = time.time() + wait
        while time.time() < deadline:
            if os.path.isfile(probe):
                return {"ok": True, "drive": drive, "elapsed": round(wait - (deadline - time.time()), 1)}
            if self.proc.poll() is not None:
                return {"ok": False, "drive": drive,
                        "error": "MemProcFS 进程已退出：" + "".join(self.log[-6:])[-600:]}
            time.sleep(0.5)
        return {"ok": False, "drive": drive, "error": f"挂载超时（{wait}s），检查 Dokan 服务与镜像格式",
                "log_tail": "".join(self.log[-8:])}

    def stop(self) -> dict:
        p = self.proc
        if p and p.poll() is None:
            try:
                subprocess.run(["taskkill", "/F", "/PID", str(p.pid)],
                               capture_output=True, timeout=15)
            except Exception:  # noqa: BLE001
                pass
        self.proc = None
        drive = self.drive
        self.drive = None
        return {"ok": True, "drive": drive}

    # ---------- 浏览 ----------
    def _resolve(self, rel: str) -> str | None:
        """把相对路径解析成挂载根下的绝对路径，拒绝目录穿越。"""
        if not self.drive:
            return None
        rel = (rel or "").strip().replace("/", "\\").lstrip("\\")
        root = os.path.abspath(self.drive + "\\")
        full = os.path.abspath(os.path.join(root, rel)) if rel else root
        if not full.startswith(root):
            return None
        return full

    def listdir(self, rel: str = "") -> dict:
        full = self._resolve(rel)
        if not full:
            return {"ok": False, "error": "未挂载或路径非法"}
        if not os.path.isdir(full):
            return {"ok": False, "error": "不是目录：" + rel}
        if not rel:
            entries = [{"name": n, "dir": True, "size": 0} for n in ROOT_VIEW
                       if os.path.isdir(os.path.join(full, n))]
        else:
            entries = []
            try:
                with os.scandir(full) as it:
                    for e in it:
                        try:
                            size = e.stat().st_size if e.is_file() else 0
                        except OSError:
                            size = 0
                        entries.append({"name": e.name, "dir": e.is_dir(), "size": size})
            except OSError as exc:
                return {"ok": False, "error": f"列目录失败：{exc}"}
        entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
        return {"ok": True, "path": rel, "drive": self.drive, "entries": entries[:4000],
                "truncated": len(entries) > 4000}

    def read(self, rel: str, max_bytes: int = 1024 * 1024) -> tuple[bytes, str] | dict:
        full = self._resolve(rel)
        if not full:
            return {"ok": False, "error": "未挂载或路径非法"}
        if not os.path.isfile(full):
            return {"ok": False, "error": "不是文件：" + rel}
        try:
            size = os.path.getsize(full)
            with open(full, "rb") as f:
                data = f.read(max_bytes)
        except OSError as exc:
            return {"ok": False, "error": f"读取失败：{exc}"}
        name = os.path.basename(full)
        return {"data": data, "name": name, "size": size, "truncated": size > len(data)}
