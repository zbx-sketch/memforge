"""任务调度：先快后全两阶段 + 并发跑 Vol3 插件 + 进度落库。"""
from __future__ import annotations

import concurrent.futures
import threading
import time
import json
import traceback

from .plugins import plugin_table
from .volwrap import flatten_tree


def build_tree(rows: list) -> list:
    """按 PID/PPID 把扁平进程表重建为树，返回带 _depth 的行（父在前、子紧随）。

    Vol2 的 pstree 不支持 JSON 输出，所以在 Vol2 后端跑完 pslist 后用这个合成一份。
    """
    if not rows:
        return []
    norm = []
    for r in rows:
        def _i(v):
            try:
                return int(v) if v is not None else None
            except (TypeError, ValueError):
                return None
        norm.append((r, _i(r.get("PID")), _i(r.get("PPID"))))
    pids = {p for _, p, _ in norm if p is not None}
    kids: dict = {}
    roots: list = []
    for r, pid, ppid in norm:
        if pid is None or ppid is None or ppid == pid or ppid not in pids:
            roots.append((r, pid))
        else:
            kids.setdefault(ppid, []).append((r, pid))
    out: list = []
    seen: set = set()

    def walk(node, depth):
        r, pid = node
        if pid is not None and pid in seen:
            return
        if pid is not None:
            seen.add(pid)
        row = dict(r)
        row["_depth"] = depth
        out.append(row)
        for ch in kids.get(pid, []):
            walk(ch, depth + 1)

    for node in roots:
        walk(node, 1)                      # root = depth 1，与 Vol3 的 flatten_tree 一致
    for node in norm:                      # 环里漏掉的补平铺
        if node[1] is None or node[1] not in seen:
            walk(node, 1)
    return out


class JobManager:
    def __init__(self, store, runner, os_name, max_workers: int = 4, table=None):
        self.store = store
        self.runner = runner
        self.os_name = os_name
        self.max_workers = max_workers
        # table 允许外部注入（Vol2 用 core.plugins.vol2_table()）
        self.table = table if table is not None else plugin_table(os_name)
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers,
                                                          thread_name_prefix="vol")
        self.lock = threading.Lock()
        self.running: set[str] = set()
        self.futures: dict[str, concurrent.futures.Future] = {}
        self.cancelled = threading.Event()

    # ---------- 调度 ----------
    def start_phase(self, phase: int) -> list[str]:
        started = []
        for plugin, (tab, label, ph, args, _desc) in self.table.items():
            if ph != phase:
                continue
            if self.is_running(plugin):
                continue
            seen = self.store.job_get(plugin)
            if seen is not None:
                # 跑过就不自动再跑（失败也算跑过），手动「重跑本插件」不受影响
                if seen["status"] != "done" and self.store.count(plugin=plugin) > 0:
                    self.store.job_end(plugin, "done", self.store.count(plugin=plugin),
                                       tab=tab, label=label)
                continue
            self.start(plugin)
            started.append(plugin)
        return started

    def start(self, plugin: str, extra=None) -> bool:
        if plugin not in self.table:
            return False
        with self.lock:
            if plugin in self.running:
                return False
            self.running.add(plugin)
        tab, label, phase, fixed_args, _ = self.table[plugin]
        args = list(fixed_args) + list(extra or [])
        self.store.job_start(plugin, tab, label)
        fut = self.pool.submit(self._work, plugin, tab, args)
        self.futures[plugin] = fut
        return True

    def _work(self, plugin: str, tab: str, args: list) -> None:
        t0 = time.time()
        try:
            def prog(pct):
                self.store.job_progress(plugin, pct)

            res = self.runner.run(plugin, args, on_progress=prog, timeout=3600)
            rows = res["rows"]
            if plugin.endswith("pstree"):
                rows = flatten_tree(rows)
            if res["rc"] != 0 and not rows:
                self.store.job_end(plugin, "error", 0, (res["stderr"] or "")[-1500:])
            else:
                n = self.store.replace_plugin_rows(tab, plugin, rows)
                self.store.job_end(plugin, "done", n)
                if plugin == "pslist":
                    self._build_tree(rows, tab)
        except Exception as exc:  # noqa: BLE001
            self.store.job_end(plugin, "error", 0, f"{exc}\n{traceback.format_exc()[-1200:]}")
        finally:
            with self.lock:
                self.running.discard(plugin)
            _ = t0

    def _pid_names(self) -> dict:
        """从库里已有的 pslist 建 PID → 进程名 映射。"""
        try:
            rows, _ = self.store.rows(None, "pslist", 0, 5000, None, "id", False)
        except Exception:  # noqa: BLE001
            return {}
        out = {}
        for r in rows:
            raw = r.get("raw")
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except (TypeError, ValueError):
                    continue
            if not isinstance(raw, dict):
                continue
            try:
                out[int(raw.get("PID"))] = raw.get("Name") or ""
            except (TypeError, ValueError):
                continue
        return out

    def _enrich_pid(self, rows: list, plugin: str) -> list:
        """网络 / 注入 / 杂项的行只有 PID，补上进程名，省得来回翻进程表。"""
        if not rows or plugin == "pslist" or "PID" not in rows[0]:
            return rows
        if "Name" in rows[0] or "Process" in rows[0]:
            return rows
        mapping = self._pid_names()
        if not mapping:
            return rows
        for r in rows:
            try:
                name = mapping.get(int(r.get("PID")))
            except (TypeError, ValueError):
                continue
            if name:
                r["Process"] = name
        return rows

    def _build_tree(self, rows: list, tab: str) -> None:
        """Vol2 后端没有可用的 pstree，用 pslist 的 PPID 现算一份。"""
        try:
            if self.store.get_meta("backend") != "vol2":
                return
            tree = build_tree(rows)
            if not tree:
                return
            n = self.store.replace_plugin_rows(tab, "pstree", tree)
            self.store.job_end("pstree", "done", n, tab=tab, label="进程树")
        except Exception:  # noqa: BLE001
            pass

    def is_running(self, plugin: str) -> bool:
        with self.lock:
            return plugin in self.running

    # ---------- 状态 ----------
    def status(self) -> dict:
        with self.lock:
            running = sorted(self.running)
        jobs = self.store.jobs()
        total = len(self.table)
        done = sum(1 for j in jobs if j["status"] == "done")
        errors = [j["plugin"] for j in jobs if j["status"] in ("error", "aborted")]
        pending = [p for p in self.table if p not in {j["plugin"] for j in jobs}]
        return {
            "os": self.os_name,
            "running": running,
            "done_count": done,
            "total_plugins": total,
            "errors": errors,
            "pending": pending,
            "jobs": jobs,
        }

    def shutdown(self) -> None:
        self.pool.shutdown(wait=False, cancel_futures=True)
