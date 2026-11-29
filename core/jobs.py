"""任务调度：先快后全两阶段 + 并发跑 Vol3 插件 + 进度落库。"""
from __future__ import annotations

import concurrent.futures
import threading
import time
import traceback

from .plugins import plugin_table
from .volwrap import flatten_tree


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
        except Exception as exc:  # noqa: BLE001
            self.store.job_end(plugin, "error", 0, f"{exc}\n{traceback.format_exc()[-1200:]}")
        finally:
            with self.lock:
                self.running.discard(plugin)
            _ = t0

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
