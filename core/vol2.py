"""Volatility 2.6 后端：老内核镜像（XP / Server 2003）Vol3 拿不到 PDB 时的替代引擎。

Vol2 用 profile（内置内核结构定义）而不是从微软下 PDB，所以这些老系统它是能解的。
本模块只负责：找 vol2、探 profile、跑插件、把 JSON 输出转成和 Vol3 一样的 rows。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time

PROFILE_RE = re.compile(r"Suggested Profile\(s\)\s*:\s*(.+)")
SP_RE = re.compile(r"Image Type \(Service Pack\)\s*:\s*(\w+)")

# 老内核上实测可用的 profile 名字（按优先级）
PROFILE_PRIORITY = [
    "Win2003SP2x86", "Win2003SP1x86", "Win2003SP0x86",
    "WinXPSP3x86", "WinXPSP2x86", "WinXPSP1x86", "WinXPSP0x86",
    "Win2003SP2x64", "WinXPSP2x64",
]


def _env() -> dict:
    env = dict(os.environ)
    env.setdefault("SYSTEMROOT", r"C:\Windows")
    env.setdefault("SystemRoot", env.get("SYSTEMROOT", r"C:\Windows"))
    env.setdefault("PATH", r"C:\Windows\System32;C:\Windows")
    env.setdefault("TEMP", env.get("TEMP") or r"C:\Windows\Temp")
    return env


ENV = _env()


def find_vol2() -> str:
    """找 Volatility 2.6 的可执行文件。"""
    cands: list[str] = [os.environ.get("MEMFORGE_VOL2") or ""]
    here = os.path.dirname(os.path.abspath(getattr(sys, "executable", "") or "."))
    for root in (getattr(sys, "_MEIPASS", None), here):
        if root:
            for n in ("volatility_2.6_win64_standalone.exe", "volatility_2.6_win32_standalone.exe",
                      "volatility.exe"):
                cands.append(os.path.join(root, "vol2", n))
                cands.append(os.path.join(root, n))
    cands += [
        r"D:\tools\vol2\volatility_2.6_win64_standalone.exe",
        r"D:\tools\vol2\volatility_2.6_win32_standalone.exe",
        r"C:\Tools\vol2\volatility_2.6_win64_standalone.exe",
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("找不到 Volatility 2.6（设 MEMFORGE_VOL2 指向 standalone exe）")


class Vol2Runner:
    """和 VolRunner 的 run() 签名保持一致，JobManager 可以直接换着用。"""

    backend = "vol2"

    def __init__(self, image: str, vol2_exe: str | None = None, profile: str | None = None):
        self.image = image
        self.vol2 = vol2_exe or find_vol2()
        self.profile = profile
        self.imageinfo_text = ""

    # ---------- profile ----------
    def detect_profile(self, timeout: int = 420) -> str | None:
        """跑 imageinfo 拿 Suggested Profile。结果自己缓存。"""
        if self.profile:
            return self.profile
        argv = [self.vol2, "-f", self.image, "imageinfo"]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=timeout, env=ENV,
                                  creationflags=0x08000000)
        except Exception:  # noqa: BLE001
            return None
        blob = (proc.stdout or "") + (proc.stderr or "")
        self.imageinfo_text = blob
        m = PROFILE_RE.search(blob)
        if not m:
            return None
        names = [x.strip() for x in m.group(1).split(",") if x.strip()]
        sp = (SP_RE.search(blob).group(1) if SP_RE.search(blob) else "").upper()
        # 1) 建议列表里精确匹配 Service Pack 的
        if sp:
            for n in names:
                if re.search(r"SP" + re.escape(sp) + r"x", n, re.I):
                    self.profile = n
                    return n
        # 2) 否则取 Vol2 自己推荐顺序的第一个
        if names:
            self.profile = names[0]
            return self.profile
        return None

    # ---------- 跑插件 ----------
    def run(self, plugin: str, extra=None, on_progress=None, timeout: int = 3600,
            global_args=None) -> dict:
        """跑一个 Vol2 插件，返回 {rows, rc, stderr, elapsed}。

        Vol2 的 JSON renderer 输出 {"rows": [[v1,v2,...], ...], "columns": [名1,名2,...]}，
        这里转成 [{列名: 值}] —— 和 Vol3 的 rows 结构对齐，上层无需区分后端。
        """
        if not self.profile:
            self.detect_profile()
        if not self.profile:
            return {"rows": [], "rc": 3, "stderr": "无法确定 Volatility 2 profile", "elapsed": 0.0}

        fd, out_path = tempfile.mkstemp(prefix="mf2-", suffix=".json", dir=os.path.dirname(self.vol2))
        os.close(fd)
        os.remove(out_path)   # Vol2 会拒绝覆盖已存在的文件（Cowardly refusing to overwrite it）
        argv = [self.vol2, "-f", self.image, "--profile=" + self.profile, plugin,
                "--output=json", "--output-file=" + out_path]
        argv += list(extra or [])
        t0 = time.time()
        rc = 0
        stderr = ""
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env=ENV, text=True, encoding="utf-8", errors="replace",
                                    creationflags=0x08000000)
            if on_progress:
                on_progress(5.0)
            try:
                out, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                return {"rows": [], "rc": 124, "stderr": "Vol2 超时", "elapsed": time.time() - t0}
            rc = proc.returncode
            stderr = err or ""
            if on_progress:
                on_progress(95.0)
            rows = self._parse_json(out_path, stdout=out)
        except Exception as exc:  # noqa: BLE001
            return {"rows": [], "rc": 1, "stderr": f"{exc}", "elapsed": time.time() - t0}
        finally:
            try:
                os.remove(out_path)
            except OSError:
                pass
        if on_progress:
            on_progress(100.0)
        return {"rows": rows, "rc": rc, "stderr": stderr, "elapsed": time.time() - t0}

    # ---------- 单文件 dump ----------
    def dump_files(self, physaddrs: list[str], outdir: str, timeout: int = 900,
                   with_name: bool = True) -> dict:
        """按物理地址把 FILE_OBJECT 的内容 dump 到 outdir。

        对应 Vol2 的 dumpfiles -Q <physoffset> -D <dir> [-n]，filescan 的 Offset(P) 就是它要的物理地址。
        输出文件名形如 file.<PID|None>.<虚拟地址>.<原文件名>.img，加 -n 才有原文件名。
        """
        if not self.profile:
            self.detect_profile()
        if not self.profile:
            return {"rc": 3, "stdout": "", "stderr": "无法确定 Volatility 2 profile"}
        os.makedirs(outdir, exist_ok=True)
        argv = [self.vol2, "-f", self.image, "--profile=" + self.profile, "dumpfiles",
                "-Q", ",".join(physaddrs), "-D", outdir]
        if with_name:
            argv.append("-n")
        t0 = time.time()
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=timeout, env=ENV,
                                  creationflags=0x08000000)
        except subprocess.TimeoutExpired:
            return {"rc": 124, "stdout": "", "stderr": "Vol2 dumpfiles 超时", "elapsed": time.time() - t0}
        except Exception as exc:  # noqa: BLE001
            return {"rc": 1, "stdout": "", "stderr": str(exc), "elapsed": time.time() - t0}
        return {"rc": proc.returncode, "stdout": proc.stdout or "",
                "stderr": proc.stderr or "", "elapsed": time.time() - t0}

    @staticmethod
    def _parse_json(path: str, stdout: str = "") -> list[dict]:
        raw = ""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            raw = ""
        if not raw.strip():
            return []
        try:
            obj = json.loads(raw)
        except ValueError:
            return []
        cols = obj.get("columns") or []
        rows = obj.get("rows") or obj.get("data") or []
        if not isinstance(rows, list):
            return []
        norm_cols = [_col_name(c) for c in cols]
        out: list[dict] = []
        for r in rows:
            if isinstance(r, dict):
                out.append({str(k): v for k, v in r.items()})
            elif isinstance(r, list):
                out.append({norm_cols[i] if i < len(norm_cols) else f"col{i}": v
                            for i, v in enumerate(r)})
        return out


def _col_name(c) -> str:
    """Vol2 的 columns 可能是字符串，也可能是 {name, type, is_addr} 这种 dict。"""
    if isinstance(c, str):
        return c
    if isinstance(c, dict):
        for k in ("name", "Name", "column_name", "title"):
            if k in c:
                return str(c[k])
    return str(c)
