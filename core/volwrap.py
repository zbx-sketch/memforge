"""Volatility3 子进程封装：跑插件、解析 JSON、回报进度。"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

PROGRESS_RE = re.compile(r"Progress:\s*([0-9.]+)")

def _base_env() -> dict:
    """给 Vol3 子进程的环境：继承当前进程，缺关键项时补默认值。

    不要写死 C:\\Users\\xxx 之类的路径——换台机器就是错的。
    """
    env = dict(os.environ)
    env.setdefault("SYSTEMROOT", r"C:\Windows")
    env.setdefault("SystemRoot", env.get("SYSTEMROOT", r"C:\Windows"))
    env.setdefault("PATH", r"C:\Windows\System32;C:\Windows")
    env.setdefault("TEMP", env.get("TEMP") or r"C:\Windows\Temp")
    return env


ENV = _base_env()


def find_vol() -> str:
    """按顺序找 Volatility3 的 vol 可执行文件。"""
    if getattr(sys, "frozen", False):
        # 打包后的 exe 自带 --vol-worker 模式，直接把自己当引擎
        return sys.executable

    cands: list[str] = [os.environ.get("MEMFORGE_VOL") or "", shutil.which("vol") or ""]

    # 与当前解释器同一环境（venv / 系统 Python）
    here = os.path.dirname(sys.executable)
    for d in (here, os.path.join(here, "Scripts"), os.path.join(os.path.dirname(here), "Scripts")):
        for name in ("vol.exe", "vol"):
            cands.append(os.path.join(d, name))

    # pip install --user 的常见落点
    for key in ("APPDATA", "LOCALAPPDATA"):
        root = os.environ.get(key)
        if not root:
            continue
        for ver in ("Python314", "Python313", "Python312", "Python311", "Python310"):
            cands += [
                os.path.join(root, "Python", ver, "Scripts", "vol.exe"),
                os.path.join(root, "Programs", "Python", ver, "Scripts", "vol.exe"),
            ]

    for c in cands:
        if c and os.path.isfile(c):
            return c
    raise RuntimeError(
        "找不到 vol.exe：请 pip install volatility3，或用环境变量 MEMFORGE_VOL / --vol 指定路径")


class VolRunner:
    def __init__(self, image: str, vol_exe: str | None = None, symbols_dir: str | None = None,
                 parallelism: str = "off"):
        self.image = image
        self.vol = vol_exe or find_vol()
        self.symbols_dir = symbols_dir
        self.parallelism = parallelism
        self.self_mode = os.path.normcase(os.path.abspath(self.vol)) == \
            os.path.normcase(os.path.abspath(getattr(sys, "executable", "")))

    def _argv(self, plugin: str, extra: list[str], timeout: int,
              global_args: list[str] | None = None) -> list[str]:
        # 注意：本机实测 --parallelism threads/processes 会让插件需求验证失败
        # (Unable to validate ... kernel.layer_name)，必须保持 off；并发由上层多进程实现。
        a = [self.vol]
        if self.self_mode:
            a.append("--vol-worker")
        a += ["-f", self.image, "-r", "json", "-q"]
        if self.parallelism and self.parallelism != "off":
            a += ["--parallelism", self.parallelism]
        if self.symbols_dir:
            a += ["-s", self.symbols_dir]
        # 全局参数（如 -o 输出目录）必须在插件名之前，放后面 Vol3 会报 unrecognized arguments
        a += list(global_args or [])
        a.append(plugin)
        a += list(extra or [])
        return a

    def run(self, plugin: str, extra=None, on_progress=None, timeout: int = 3600,
            global_args=None) -> dict:
        """跑一个插件，返回 {rows, rc, stderr, elapsed}。"""
        argv = self._argv(plugin, extra or [], timeout, global_args)
        t0 = time.time()
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=ENV, text=True, encoding="utf-8", errors="replace",
                                bufsize=1, creationflags=0x08000000)
        chunks: list[str] = []
        errbuf: list[str] = []

        def read_out():
            for line in proc.stdout:
                chunks.append(line)

        def read_err():
            last_t = 0.0
            last_p = -5.0
            for line in proc.stderr:
                errbuf.append(line)
                if on_progress:
                    m = PROGRESS_RE.search(line)
                    if m:
                        try:
                            pct = min(float(m.group(1)), 99.0)
                        except ValueError:
                            continue
                        now = time.time()
                        # 节流：>=1.5s 或进度变化 >=5% 才写库，避免上千次 commit 拖死
                        if now - last_t >= 1.5 or abs(pct - last_p) >= 5.0:
                            last_t, last_p = now, pct
                            on_progress(pct)

        to = threading.Thread(target=read_out, daemon=True)
        te = threading.Thread(target=read_err, daemon=True)
        to.start(); te.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            return {"rows": [], "rc": -1, "stderr": "timeout", "elapsed": time.time() - t0}
        to.join(5); te.join(5)
        out = "".join(chunks)
        rows = parse_json_output(out)
        return {"rows": rows, "rc": proc.returncode, "stderr": "".join(errbuf)[-4000:],
                "elapsed": time.time() - t0, "raw_len": len(out)}


def parse_json_output(text: str) -> list[dict]:
    """Vol3 的 -r json 输出：正常是数组；某些插件是单个对象或带日志前缀。"""
    t = (text or "").strip()
    if not t:
        return []
    for candidate in (t, t[t.find("["):], t[t.find("{"):]):
        if not candidate:
            continue
        try:
            v = json.loads(candidate)
        except (TypeError, ValueError):
            continue
        return _normalize(v)
    # 兜底：逐行 JSON（jsonl）
    rows = []
    for line in t.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                rows.append(json.loads(line))
            except (TypeError, ValueError):
                pass
    return rows


def _normalize(v) -> list[dict]:
    if isinstance(v, list):
        return [x for x in v if isinstance(x, dict)]
    if isinstance(v, dict):
        # info 之类返回 {"Variable":..., "Value":...} 的键值对
        if "rows" in v and isinstance(v["rows"], list):
            return [x for x in v["rows"] if isinstance(x, dict)]
        return [v]
    return []


def flatten_tree(rows: list[dict], depth: int = 0, out: list[dict] | None = None) -> list[dict]:
    """把 pstree 的 __children 嵌套摊成扁平行，补 _depth。"""
    if out is None:
        out = []
    for r in rows:
        kids = r.get("__children") or []
        row = {k: v for k, v in r.items() if k != "__children"}
        row["_depth"] = depth
        out.append(row)
        if kids:
            flatten_tree(kids, depth + 1, out)
    return out
